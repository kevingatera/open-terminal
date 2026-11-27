import json

import httpx
import pytest
from fastapi.testclient import TestClient

from open_terminal.router.common import LABEL_MANAGED, LABEL_TEMPLATE, LABEL_USER, user_hash
from open_terminal.router.gate import Docker, GateConfig, create_app, split_image

TOKEN = "g" * 40
KEY = "a" * 64
H = user_hash("user-a")


class FakeDocker:
    """In-memory Docker Engine API covering the calls the gate makes."""

    def __init__(self):
        self.containers: dict[str, dict] = {}
        self.networks: dict[str, dict] = {}
        self.volumes: dict[str, dict] = {}
        self.images = {"ghcr.io/example/open-terminal:test"}
        self.calls: list[tuple[str, str, dict | None]] = []
        self.router = {"Id": "router-id", "NetworkSettings": {"Networks": {"openwebui_default": {}}}}

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/v1.45")
        body = json.loads(request.content) if request.content else None
        self.calls.append((request.method, path, body))
        m = request.method
        if m == "GET" and path.startswith("/images/") and path.endswith("/json"):
            ref = path[len("/images/") : -len("/json")]
            return httpx.Response(200, json={}) if ref in self.images else httpx.Response(404, json={"message": "no"})
        if m == "GET" and path == "/networks":
            return httpx.Response(200, json=list(self.networks.values()))
        if m == "GET" and path.startswith("/networks/"):
            n = self.networks.get(path.split("/")[2])
            return httpx.Response(200, json=n) if n else httpx.Response(404, json={"message": "no"})
        if m == "POST" and path == "/networks/create":
            self.networks[body["Name"]] = {"Name": body["Name"], "Labels": body["Labels"]}
            return httpx.Response(201, json={"Id": body["Name"]})
        if m == "POST" and path.endswith("/connect"):
            self.router["NetworkSettings"]["Networks"][path.split("/")[2]] = {}
            return httpx.Response(200)
        if m == "GET" and path.startswith("/volumes/"):
            v = self.volumes.get(path.split("/")[2])
            return httpx.Response(200, json=v) if v else httpx.Response(404, json={"message": "no"})
        if m == "POST" and path == "/volumes/create":
            self.volumes[body["Name"]] = body
            return httpx.Response(201, json=body)
        if m == "GET" and path == "/containers/json":
            return httpx.Response(
                200,
                json=[
                    {"Labels": c["Config"]["Labels"], "State": "running" if c["State"]["Running"] else "exited"}
                    for c in self.containers.values()
                ],
            )
        if m == "GET" and path == "/containers/open-terminal-router/json":
            return httpx.Response(200, json=self.router)
        if m == "GET" and path.startswith("/containers/") and path.endswith("/json"):
            c = self.containers.get(path.split("/")[2])
            return httpx.Response(200, json=c) if c else httpx.Response(404, json={"message": "no"})
        if m == "POST" and path == "/containers/create":
            name = request.url.params["name"]
            self.containers[name] = {"Id": name, "Config": {"Labels": body["Labels"]}, "State": {"Running": False}, "Spec": body}
            return httpx.Response(201, json={"Id": name})
        if m == "POST" and path.endswith("/start"):
            self.containers[path.split("/")[2]]["State"]["Running"] = True
            return httpx.Response(204)
        if m == "POST" and path.endswith("/stop"):
            self.containers[path.split("/")[2]]["State"]["Running"] = False
            return httpx.Response(204)
        if m == "DELETE" and path.startswith("/containers/"):
            self.containers.pop(path.split("/")[2], None)
            return httpx.Response(204)
        return httpx.Response(500, json={"message": f"unexpected {m} {path}"})


@pytest.fixture
def env(tmp_path, monkeypatch):
    marker = tmp_path / "active"
    marker.write_text("1")
    homes = tmp_path / "homes"
    monkeypatch.setattr("os.chown", lambda *a: None)
    config = GateConfig(
        token=TOKEN,
        image="ghcr.io/example/open-terminal:test",
        homes_dir=str(homes),
        isolation_marker=str(marker),
        quota_interval=3600,
    )
    fake = FakeDocker()
    docker = Docker(httpx.AsyncClient(transport=httpx.MockTransport(fake.handler), base_url="http://docker/v1.45"))
    client = TestClient(create_app(config, docker))
    return client, fake, marker, homes


def auth():
    return {"Authorization": f"Bearer {TOKEN}"}


def test_requires_token(env):
    client, fake, *_ = env
    assert client.post(f"/users/{H}/ensure", json={"key": KEY}).status_code == 401
    assert client.post(f"/users/{H}/ensure", json={"key": KEY}, headers={"Authorization": "Bearer nope"}).status_code == 401
    assert client.get("/users").status_code == 401
    assert fake.calls == []


@pytest.mark.parametrize("bad", ["../etc", "ABCDEF0123456789", "0123", "0123456789abcdef0"])
def test_rejects_invalid_user_hash(env, bad):
    client, fake, *_ = env
    assert client.post(f"/users/{bad}/ensure", json={"key": KEY}, headers=auth()).status_code in (400, 404)
    assert not any(c[0] == "POST" for c in fake.calls)


@pytest.mark.parametrize("key", [None, "short", "A" * 64, "a" * 63])
def test_rejects_invalid_key(env, key):
    client, *_ = env
    assert client.post(f"/users/{H}/ensure", json={"key": key}, headers=auth()).status_code == 400


def test_ensure_builds_fixed_isolated_container(env):
    client, fake, _, homes = env
    r = client.post(f"/users/{H}/ensure", json={"key": KEY}, headers=auth())
    assert r.status_code == 200, r.text
    assert r.json() == {"host": f"ot-u-{H}", "port": 8000}

    spec = fake.containers[f"ot-u-{H}"]["Spec"]
    host = spec["HostConfig"]
    assert spec["Image"] == "ghcr.io/example/open-terminal:test"
    assert host["Privileged"] is False
    assert host["CapDrop"] == ["ALL"]
    assert not {"SYS_ADMIN", "NET_ADMIN", "NET_RAW", "SYS_PTRACE", "MKNOD"} & set(host["CapAdd"])
    assert "Binds" not in host
    assert host["Mounts"] == [{"Type": "volume", "Source": f"ot-home-{H}", "Target": "/home/user"}]
    assert host["NetworkMode"] == f"ot-net-{H}"
    assert host["Memory"] == host["MemorySwap"] > 0
    assert host["PidsLimit"] > 0 and host["NanoCpus"] > 0
    assert "docker.sock" not in json.dumps(spec)
    assert f"OPEN_TERMINAL_API_KEY={KEY}" in spec["Env"]
    assert not any(e.startswith("OPEN_TERMINAL_MULTI_USER") for e in spec["Env"])
    labels = fake.containers[f"ot-u-{H}"]["Config"]["Labels"]
    assert labels[LABEL_MANAGED] == "1" and labels[LABEL_USER] == H and labels[LABEL_TEMPLATE]
    assert fake.containers[f"ot-u-{H}"]["State"]["Running"]

    network = next(c[2] for c in fake.calls if c[1] == "/networks/create")
    assert network["Options"]["com.docker.network.bridge.name"] == f"otu{H[:12]}"
    assert network["IPAM"]["Config"][0]["Subnet"].startswith("10.231.")
    assert network["EnableIPv6"] is False
    volume = fake.volumes[f"ot-home-{H}"]
    assert volume["DriverOpts"]["device"] == str(homes / H)
    assert f"ot-net-{H}" in fake.router["NetworkSettings"]["Networks"]


def test_ensure_is_idempotent_and_recreates_on_new_template(env):
    client, fake, *_ = env
    client.post(f"/users/{H}/ensure", json={"key": KEY}, headers=auth())
    creates = sum(1 for c in fake.calls if c[1] == "/containers/create")
    client.post(f"/users/{H}/ensure", json={"key": KEY}, headers=auth())
    assert sum(1 for c in fake.calls if c[1] == "/containers/create") == creates
    client.post(f"/users/{H}/ensure", json={"key": "b" * 64}, headers=auth())
    assert sum(1 for c in fake.calls if c[1] == "/containers/create") == creates + 1
    assert any(c[0] == "DELETE" for c in fake.calls)
    assert len(fake.volumes) == 1  # data survives recreation


def test_users_get_separate_networks_and_volumes(env):
    client, fake, *_ = env
    other = user_hash("user-b")
    client.post(f"/users/{H}/ensure", json={"key": KEY}, headers=auth())
    client.post(f"/users/{other}/ensure", json={"key": "b" * 64}, headers=auth())
    subnets = [c[2]["IPAM"]["Config"][0]["Subnet"] for c in fake.calls if c[1] == "/networks/create"]
    assert len(set(subnets)) == 2
    assert fake.containers[f"ot-u-{other}"]["Spec"]["HostConfig"]["NetworkMode"] == f"ot-net-{other}"
    assert set(fake.volumes) == {f"ot-home-{H}", f"ot-home-{other}"}


def test_refuses_without_isolation_marker(env):
    client, fake, marker, _ = env
    marker.unlink()
    r = client.post(f"/users/{H}/ensure", json={"key": KEY}, headers=auth())
    assert r.status_code == 503
    assert not fake.containers


def test_refuses_unmanaged_container_with_same_name(env):
    client, fake, *_ = env
    fake.containers[f"ot-u-{H}"] = {"Id": "x", "Config": {"Labels": {}}, "State": {"Running": True}}
    r = client.post(f"/users/{H}/ensure", json={"key": KEY}, headers=auth())
    assert r.status_code == 409
    assert not any(c[0] == "DELETE" for c in fake.calls)


def test_refuses_unmanaged_network_with_same_name(env):
    client, fake, *_ = env
    fake.networks[f"ot-net-{H}"] = {"Name": f"ot-net-{H}", "Labels": {}}
    assert client.post(f"/users/{H}/ensure", json={"key": KEY}, headers=auth()).status_code == 409


def test_stop_and_list(env):
    client, fake, *_ = env
    client.post(f"/users/{H}/ensure", json={"key": KEY}, headers=auth())
    assert client.get("/users", headers=auth()).json() == [{"user": H, "state": "running"}]
    assert client.post(f"/users/{H}/stop", headers=auth()).status_code == 200
    assert client.get("/users", headers=auth()).json() == [{"user": H, "state": "exited"}]
    assert f"ot-home-{H}" in fake.volumes


def test_over_quota_home_is_stopped_and_refused(env):
    import asyncio

    client, fake, _, homes = env
    gate = client.app.state.gate
    gate.config.home_limit = 16 * 1024
    assert client.post(f"/users/{H}/ensure", json={"key": KEY}, headers=auth()).status_code == 200
    (homes / H / "big").write_bytes(b"x" * 65536)
    asyncio.run(gate.enforce_quotas())
    assert not fake.containers[f"ot-u-{H}"]["State"]["Running"]
    r = client.post(f"/users/{H}/ensure", json={"key": KEY}, headers=auth())
    assert r.status_code == 507
    (homes / H / "big").unlink()
    assert client.post(f"/users/{H}/ensure", json={"key": KEY}, headers=auth()).status_code == 200


def test_split_image():
    assert split_image("ghcr.io/a/b:tag") == ("ghcr.io/a/b", "tag")
    assert split_image("localhost:5000/a/b") == ("localhost:5000/a/b", "latest")
    assert split_image("ghcr.io/a/b@sha256:abc") == ("ghcr.io/a/b", "sha256:abc")
