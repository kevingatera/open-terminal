import json

import httpx
import pytest
from fastapi.testclient import TestClient

from open_terminal.router.common import LABEL_MANAGED, LABEL_TEMPLATE, LABEL_USER, user_hash, user_key
from open_terminal.router.gate import Docker, GateConfig, create_app, split_image

TOKEN = "g" * 40
SECRET = "s" * 40
H = user_hash("user-a")
H2 = user_hash("user-b")
OUTSIDER = user_hash("user-z")


class FakeDocker:
    """In-memory Docker Engine API covering the calls the gate makes."""

    def __init__(self):
        self.containers: dict[str, dict] = {}
        self.networks: dict[str, dict] = {}
        self.volumes: dict[str, dict] = {}
        self.images = {"ghcr.io/example/open-terminal:test"}
        self.calls: list[tuple[str, str, dict | None]] = []
        self.taken: set[str] = set()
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
            subnet = body["IPAM"]["Config"][0]["Subnet"]
            if any(n["IPAM"]["Config"][0]["Subnet"] == subnet for n in self.networks.values()) or subnet in self.taken:
                return httpx.Response(403, json={"message": "Pool overlaps with other one on this address space"})
            self.networks[body["Name"]] = {k: body[k] for k in ("Name", "Labels", "Options", "IPAM", "EnableIPv6", "Internal")}
            return httpx.Response(201, json={"Id": body["Name"]})
        if m == "POST" and path.endswith("/connect"):
            self.router["NetworkSettings"]["Networks"][path.split("/")[2]] = {}
            return httpx.Response(200)
        if m == "GET" and path.startswith("/volumes/"):
            v = self.volumes.get(path.split("/")[2])
            return httpx.Response(200, json=v) if v else httpx.Response(404, json={"message": "no"})
        if m == "POST" and path == "/volumes/create":
            self.volumes[body["Name"]] = {"Name": body["Name"], "Labels": body["Labels"], "Options": body["DriverOpts"]}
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
    for h in (H, H2, OUTSIDER):
        (homes / h).mkdir(parents=True)
    mounted = {str(homes / H), str(homes / H2), str(homes / OUTSIDER)}
    monkeypatch.setattr("os.path.ismount", lambda p: str(p) in mounted)
    config = GateConfig(
        token=TOKEN,
        image="ghcr.io/example/open-terminal:test",
        secret=SECRET,
        users={H: "user-a", H2: "user-b"},
        homes_dir=str(homes),
        isolation_marker=str(marker),
        watch_interval=3600,
    )
    fake = FakeDocker()
    docker = Docker(httpx.AsyncClient(transport=httpx.MockTransport(fake.handler), base_url="http://docker/v1.45"))
    client = TestClient(create_app(config, docker))
    return client, fake, marker, homes, mounted


def auth():
    return {"Authorization": f"Bearer {TOKEN}"}


def ensure(client, h=H):
    return client.post(f"/users/{h}/ensure", headers=auth())


def test_requires_token(env):
    client, fake, *_ = env
    assert client.post(f"/users/{H}/ensure").status_code == 401
    assert client.post(f"/users/{H}/ensure", headers={"Authorization": "Bearer nope"}).status_code == 401
    assert client.get("/users").status_code == 401
    assert fake.calls == []


@pytest.mark.parametrize("bad", ["../etc", "ABCDEF0123456789", "0123", "0123456789abcdef0"])
def test_rejects_invalid_user_hash(env, bad):
    client, fake, *_ = env
    assert client.post(f"/users/{bad}/ensure", headers=auth()).status_code in (400, 404)
    assert not any(c[0] == "POST" for c in fake.calls)


def test_rejects_users_not_on_gate_allowlist(env):
    client, fake, *_ = env
    assert ensure(client, OUTSIDER).status_code == 403
    assert not any(c[0] == "POST" for c in fake.calls)


def test_ensure_builds_fixed_isolated_container(env):
    client, fake, _, homes, _ = env
    r = ensure(client)
    assert r.status_code == 200, r.text
    assert r.json() == {"host": f"ot-u-{H}", "port": 8000}

    spec = fake.containers[f"ot-u-{H}"]["Spec"]
    host = spec["HostConfig"]
    assert spec["Image"] == "ghcr.io/example/open-terminal:test"
    assert spec["User"] == "1000:1000"
    assert host["Privileged"] is False
    assert host["CapDrop"] == ["ALL"] and "CapAdd" not in host
    assert "no-new-privileges:true" in host["SecurityOpt"]
    assert host["ReadonlyRootfs"] is True
    assert all("size=" in opts for opts in host["Tmpfs"].values())
    assert "Binds" not in host
    assert host["Mounts"] == [{"Type": "volume", "Source": f"ot-home-{H}", "Target": "/home/user"}]
    assert host["NetworkMode"] == f"ot-net-{H}"
    assert host["Memory"] == host["MemorySwap"] > 0
    assert host["PidsLimit"] > 0 and host["NanoCpus"] > 0
    assert "docker.sock" not in json.dumps(spec)
    assert f"OPEN_TERMINAL_API_KEY={user_key(SECRET, 'user-a')}" in spec["Env"]
    assert not any(e.startswith("OPEN_TERMINAL_MULTI_USER") for e in spec["Env"])
    labels = fake.containers[f"ot-u-{H}"]["Config"]["Labels"]
    assert labels[LABEL_MANAGED] == "1" and labels[LABEL_USER] == H and labels[LABEL_TEMPLATE]
    assert fake.containers[f"ot-u-{H}"]["State"]["Running"]

    network = next(c[2] for c in fake.calls if c[1] == "/networks/create")
    assert network["Options"]["com.docker.network.bridge.name"] == f"otu{H[:12]}"
    assert network["IPAM"]["Config"][0]["Subnet"].startswith("10.231.")
    assert network["EnableIPv6"] is False
    assert fake.volumes[f"ot-home-{H}"]["Options"]["device"] == str(homes / H)
    assert f"ot-net-{H}" in fake.router["NetworkSettings"]["Networks"]


def test_refuses_home_that_is_not_a_mount(env):
    client, fake, _, homes, mounted = env
    mounted.discard(str(homes / H))
    assert ensure(client).status_code == 503
    assert not fake.containers


def test_refuses_symlinked_home(env, tmp_path):
    client, fake, _, homes, mounted = env
    (homes / H).rmdir()
    (homes / H).symlink_to(tmp_path)
    mounted.add(str(homes / H))
    assert ensure(client).status_code == 503


def test_ensure_is_idempotent_and_recreates_on_new_template(env):
    client, fake, *_ = env
    ensure(client)
    creates = sum(1 for c in fake.calls if c[1] == "/containers/create")
    ensure(client)
    assert sum(1 for c in fake.calls if c[1] == "/containers/create") == creates
    client.app.state.gate.config.memory = 1 << 30
    ensure(client)
    assert sum(1 for c in fake.calls if c[1] == "/containers/create") == creates + 1
    assert any(c[0] == "DELETE" for c in fake.calls)
    assert len(fake.volumes) == 1  # data survives recreation


def test_users_get_separate_networks_and_volumes(env):
    client, fake, *_ = env
    ensure(client, H)
    ensure(client, H2)
    subnets = [c[2]["IPAM"]["Config"][0]["Subnet"] for c in fake.calls if c[1] == "/networks/create"]
    assert len(set(subnets)) == 2
    assert fake.containers[f"ot-u-{H2}"]["Spec"]["HostConfig"]["NetworkMode"] == f"ot-net-{H2}"
    assert set(fake.volumes) == {f"ot-home-{H}", f"ot-home-{H2}"}
    keys = {e for c in fake.containers.values() for e in c["Spec"]["Env"]}
    assert len(keys) == 2


def test_skips_subnets_taken_by_other_networks(env):
    client, fake, *_ = env
    fake.taken.add("10.231.2.0/24")
    assert ensure(client).status_code == 200
    assert fake.networks[f"ot-net-{H}"]["IPAM"]["Config"][0]["Subnet"] == "10.231.3.0/24"


def test_refuses_without_isolation_marker(env):
    client, fake, marker, *_ = env
    marker.unlink()
    assert ensure(client).status_code == 503
    assert not fake.containers


def test_watchdog_stops_workspaces_when_isolation_disappears(env):
    import asyncio

    client, fake, marker, *_ = env
    ensure(client)
    marker.unlink()
    asyncio.run(client.app.state.gate.enforce())
    assert not fake.containers[f"ot-u-{H}"]["State"]["Running"]


def test_watchdog_stops_users_removed_from_allowlist(env):
    import asyncio

    client, fake, *_ = env
    ensure(client, H2)
    del client.app.state.gate.config.users[H2]
    asyncio.run(client.app.state.gate.enforce())
    assert not fake.containers[f"ot-u-{H2}"]["State"]["Running"]


def test_refuses_unmanaged_container_with_same_name(env):
    client, fake, *_ = env
    fake.containers[f"ot-u-{H}"] = {"Id": "x", "Config": {"Labels": {}}, "State": {"Running": True}}
    assert ensure(client).status_code == 409
    assert not any(c[0] == "DELETE" for c in fake.calls)


def test_refuses_container_labelled_for_another_user(env):
    client, fake, *_ = env
    fake.containers[f"ot-u-{H}"] = {"Id": "x", "Config": {"Labels": {LABEL_MANAGED: "1", LABEL_USER: H2}}, "State": {"Running": True}}
    assert ensure(client).status_code == 409


@pytest.mark.parametrize(
    "network",
    [
        {"Labels": {}},
        {"Labels": {LABEL_MANAGED: "1", LABEL_USER: H}, "Options": {"com.docker.network.bridge.name": "docker0"},
         "IPAM": {"Config": [{"Subnet": "10.231.9.0/24"}]}},
        {"Labels": {LABEL_MANAGED: "1", LABEL_USER: H}, "Options": {"com.docker.network.bridge.name": f"otu{H[:12]}"},
         "IPAM": {"Config": [{"Subnet": "192.168.1.0/24"}]}},
    ],
)
def test_refuses_network_with_unexpected_settings(env, network):
    client, fake, *_ = env
    fake.networks[f"ot-net-{H}"] = {"Name": f"ot-net-{H}", **network}
    assert ensure(client).status_code == 409


def test_refuses_volume_pointing_elsewhere(env):
    client, fake, *_ = env
    fake.volumes[f"ot-home-{H}"] = {"Labels": {LABEL_MANAGED: "1", LABEL_USER: H}, "Options": {"o": "bind", "device": "/etc"}}
    assert ensure(client).status_code == 409


def test_stop_and_list(env):
    client, fake, *_ = env
    ensure(client)
    assert client.get("/users", headers=auth()).json() == [{"user": H, "state": "running"}]
    assert client.post(f"/users/{H}/stop", headers=auth()).status_code == 200
    assert client.get("/users", headers=auth()).json() == [{"user": H, "state": "exited"}]
    assert f"ot-home-{H}" in fake.volumes


def test_split_image():
    assert split_image("ghcr.io/a/b:tag") == ("ghcr.io/a/b", "tag")
    assert split_image("localhost:5000/a/b") == ("localhost:5000/a/b", "latest")
    assert split_image("ghcr.io/a/b@sha256:abc") == ("ghcr.io/a/b", "sha256:abc")


def test_config_requires_allowlist_and_secret():
    base = {"OT_GATE_TOKEN": TOKEN, "OT_ROUTER_SECRET": SECRET, "OT_GATE_IMAGE": "x", "OT_ROUTER_USERS": "user-a"}
    assert set(GateConfig.from_env(base).users) == {H}
    for missing in ("OT_ROUTER_SECRET", "OT_ROUTER_USERS", "OT_GATE_IMAGE"):
        with pytest.raises(SystemExit):
            GateConfig.from_env({k: v for k, v in base.items() if k != missing})
