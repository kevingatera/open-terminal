import json

import httpx
import pytest
from fastapi.testclient import TestClient

from open_terminal.router.common import LABEL_MANAGED, LABEL_TEMPLATE, LABEL_USER, gate_token, user_hash, user_key
from open_terminal.router.gate import Docker, GateConfig, create_app, split_image

API_KEY = "k" * 40
TOKEN = gate_token(API_KEY)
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
        self.spec = {"openapi": "3.1.0", "paths": {"/execute": {}}}
        self.spec_status = 0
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
            self.networks[body["Name"]]["Containers"] = {}
            return httpx.Response(201, json={"Id": body["Name"]})
        if m == "POST" and path.endswith("/connect"):
            self.router["NetworkSettings"]["Networks"][path.split("/")[2]] = body["EndpointConfig"]
            return httpx.Response(200)
        if m == "GET" and path.startswith("/volumes/"):
            v = self.volumes.get(path.split("/")[2])
            return httpx.Response(200, json=v) if v else httpx.Response(404, json={"message": "no"})
        if m == "POST" and path == "/volumes/create":
            self.volumes[body["Name"]] = {"Name": body["Name"], "Labels": body["Labels"], "Options": body.get("DriverOpts")}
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
        if m == "POST" and path.endswith("/wait"):
            return httpx.Response(200, json={"StatusCode": self.spec_status})
        if m == "GET" and path.endswith("/logs"):
            out = json.dumps(self.spec).encode()
            frame = lambda stream, data: bytes([stream, 0, 0, 0]) + len(data).to_bytes(4, "big") + data
            return httpx.Response(200, content=frame(2, b"warning\n") + frame(1, out[:10]) + frame(1, out[10:]))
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
def env():
    config = GateConfig(api_key=API_KEY, image="ghcr.io/example/open-terminal:test", max_workspaces=3)
    fake = FakeDocker()
    docker = Docker(httpx.AsyncClient(transport=httpx.MockTransport(fake.handler), base_url="http://docker/v1.45"))
    client = TestClient(create_app(config, docker))
    return client, fake


def auth():
    return {"Authorization": f"Bearer {TOKEN}"}


def ensure(client, h=H):
    return client.post(f"/users/{h}/ensure", headers=auth())


def test_requires_token(env):
    client, fake = env
    assert client.post(f"/users/{H}/ensure").status_code == 401
    assert client.post(f"/users/{H}/ensure", headers={"Authorization": f"Bearer {API_KEY}"}).status_code == 401
    assert client.get("/users").status_code == 401
    assert not any(c[0] == "POST" for c in fake.calls)


@pytest.mark.parametrize("bad", ["../etc", "ABCDEF0123456789", "0123", "0123456789abcdef0"])
def test_rejects_invalid_user_hash(env, bad):
    client, fake = env
    assert client.post(f"/users/{bad}/ensure", headers=auth()).status_code in (400, 404)
    assert not any(c[0] == "POST" for c in fake.calls)


def test_ensure_builds_fixed_isolated_container(env):
    client, fake = env
    r = ensure(client)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["host"] == f"ot-u-{H}" and body["port"] == 8000 and body["gateway"].startswith("10.231.")

    spec = fake.containers[f"ot-u-{H}"]["Spec"]
    host = spec["HostConfig"]
    assert spec["Image"] == "ghcr.io/example/open-terminal:test"
    assert spec["User"] == "1000:1000"
    assert spec["Entrypoint"] == ["python3", "-m", "open_terminal"] and spec["Cmd"] == ["run"]
    assert host["Privileged"] is False and host["Init"] is True
    assert host["CapDrop"] == ["ALL"] and "CapAdd" not in host
    assert "no-new-privileges:true" in host["SecurityOpt"]
    assert host["ReadonlyRootfs"] is True
    assert "exec" in host["Tmpfs"]["/tmp"].split(",") and all("size=" in o for o in host["Tmpfs"].values())
    assert "Binds" not in host and "PortBindings" not in host
    assert host["Mounts"] == [{"Type": "volume", "Source": f"ot-home-{H}", "Target": "/home/user"}]
    assert host["NetworkMode"] == f"ot-net-{H}"
    assert host["Memory"] == host["MemorySwap"] > 0
    assert host["PidsLimit"] > 0 and host["NanoCpus"] > 0
    assert "docker.sock" not in json.dumps(spec)
    assert f"OPEN_TERMINAL_API_KEY={user_key(API_KEY, H)}" in spec["Env"]
    assert "HTTPS_PROXY=http://egress:3128" in spec["Env"]
    assert any(e.startswith("OPEN_TERMINAL_INFO=") for e in spec["Env"])
    assert not any(e.startswith("OPEN_TERMINAL_MULTI_USER") for e in spec["Env"])
    labels = fake.containers[f"ot-u-{H}"]["Config"]["Labels"]
    assert labels[LABEL_MANAGED] == "1" and labels[LABEL_USER] == H and labels[LABEL_TEMPLATE]
    assert fake.containers[f"ot-u-{H}"]["State"]["Running"]

    network = fake.networks[f"ot-net-{H}"]
    assert network["Internal"] is True and network["EnableIPv6"] is False
    assert network["Options"]["com.docker.network.bridge.inhibit_ipv4"] == "true"
    assert network["IPAM"]["Config"][0]["Subnet"].endswith("/28")
    assert fake.volumes[f"ot-home-{H}"]["Options"] is None  # plain named volume by default
    assert fake.router["NetworkSettings"]["Networks"][f"ot-net-{H}"] == {"Aliases": ["egress"]}


def test_optional_runtime_and_homes_dir(env):
    client, fake = env
    client.app.state.gate.config.runtime = "runsc"
    client.app.state.gate.config.homes_dir = "/srv/homes/"
    assert ensure(client).status_code == 200
    assert fake.containers[f"ot-u-{H}"]["Spec"]["HostConfig"]["Runtime"] == "runsc"
    assert fake.volumes[f"ot-home-{H}"]["Options"] == {"type": "none", "o": "bind", "device": f"/srv/homes/{H}"}


def test_ensure_is_idempotent_and_recreates_on_new_template(env):
    client, fake = env
    ensure(client)
    creates = sum(1 for c in fake.calls if c[1] == "/containers/create")
    ensure(client)
    assert sum(1 for c in fake.calls if c[1] == "/containers/create") == creates
    client.app.state.gate.config.memory = 1 << 30
    ensure(client)
    assert sum(1 for c in fake.calls if c[1] == "/containers/create") == creates + 1
    assert any(c[0] == "DELETE" for c in fake.calls)
    assert len(fake.volumes) == 1  # data survives recreation


def test_users_get_separate_networks_volumes_and_keys(env):
    client, fake = env
    ensure(client, H)
    ensure(client, H2)
    subnets = {n["IPAM"]["Config"][0]["Subnet"] for n in fake.networks.values()}
    assert len(subnets) == 2
    assert fake.containers[f"ot-u-{H2}"]["Spec"]["HostConfig"]["NetworkMode"] == f"ot-net-{H2}"
    assert set(fake.volumes) == {f"ot-home-{H}", f"ot-home-{H2}"}
    keys = {e for c in fake.containers.values() for e in c["Spec"]["Env"] if e.startswith("OPEN_TERMINAL_API_KEY")}
    assert len(keys) == 2


def test_skips_subnets_taken_by_other_networks(env):
    client, fake = env
    fake.taken.add("10.231.0.0/28")
    assert ensure(client).status_code == 200
    assert fake.networks[f"ot-net-{H}"]["IPAM"]["Config"][0]["Subnet"] == "10.231.0.16/28"


def test_caps_number_of_workspaces(env):
    client, fake = env
    for i in range(3):
        assert ensure(client, user_hash(f"u{i}")).status_code == 200
    assert ensure(client, user_hash("u3")).status_code == 429
    assert ensure(client, user_hash("u0")).status_code == 200  # existing users keep working


def test_refuses_unmanaged_container_with_same_name(env):
    client, fake = env
    fake.containers[f"ot-u-{H}"] = {"Id": "x", "Config": {"Labels": {}}, "State": {"Running": True}}
    assert ensure(client).status_code == 409
    assert not any(c[0] == "DELETE" for c in fake.calls)


def test_refuses_container_labelled_for_another_user(env):
    client, fake = env
    fake.containers[f"ot-u-{H}"] = {"Id": "x", "Config": {"Labels": {LABEL_MANAGED: "1", LABEL_USER: H2}}, "State": {"Running": True}}
    assert ensure(client).status_code == 409


GOOD_NET = {"Labels": {LABEL_MANAGED: "1", LABEL_USER: H}, "Internal": True, "EnableIPv6": False,
            "Options": {"com.docker.network.bridge.inhibit_ipv4": "true"}, "IPAM": {"Config": [{"Subnet": "10.231.9.0/28"}]}}


@pytest.mark.parametrize(
    "change",
    [
        {"Labels": {}},
        {"Internal": False},
        {"Options": {}},
        {"IPAM": {"Config": [{"Subnet": "192.168.1.0/24"}]}},
    ],
)
def test_refuses_network_with_unexpected_settings(env, change):
    client, fake = env
    fake.networks[f"ot-net-{H}"] = {"Name": f"ot-net-{H}", **GOOD_NET, **change}
    assert ensure(client).status_code == 409


def test_reuses_matching_network(env):
    client, fake = env
    fake.networks[f"ot-net-{H}"] = {"Name": f"ot-net-{H}", **GOOD_NET}
    assert ensure(client).status_code == 200


def test_refuses_volume_pointing_elsewhere(env):
    client, fake = env
    fake.volumes[f"ot-home-{H}"] = {"Labels": {LABEL_MANAGED: "1", LABEL_USER: H}, "Options": {"o": "bind", "device": "/etc"}}
    assert ensure(client).status_code == 409


def test_stop_and_list(env):
    client, fake = env
    ensure(client)
    assert client.get("/users", headers=auth()).json() == [{"user": H, "state": "running"}]
    assert client.post(f"/users/{H}/stop", headers=auth()).status_code == 200
    assert client.get("/users", headers=auth()).json() == [{"user": H, "state": "exited"}]
    assert f"ot-home-{H}" in fake.volumes


def test_split_image():
    assert split_image("ghcr.io/a/b:tag") == ("ghcr.io/a/b", "tag")
    assert split_image("localhost:5000/a/b") == ("localhost:5000/a/b", "latest")
    assert split_image("ghcr.io/a/b@sha256:abc") == ("ghcr.io/a/b", "sha256:abc")


def test_config_needs_only_the_key():
    config = GateConfig.from_env({"OT_API_KEY": API_KEY})
    assert config.image.startswith("ghcr.io/open-webui/open-terminal")
    with pytest.raises(SystemExit):
        GateConfig.from_env({})


def test_spec_is_rendered_once_in_a_locked_down_throwaway_container(env):
    client, fake = env
    assert client.get("/spec").status_code == 401
    assert client.get("/spec", headers=auth()).json() == fake.spec
    assert client.get("/spec", headers=auth()).json() == fake.spec
    created = [c for c in fake.calls if c[:2] == ("POST", "/containers/create")]
    assert len(created) == 1
    body = created[0][2]
    host = body["HostConfig"]
    assert host["NetworkMode"] == "none" and host["Mounts"] == []
    assert host["CapDrop"] == ["ALL"] and host["ReadonlyRootfs"] and body["User"] == "1000:1000"
    assert "OPEN_TERMINAL_API_KEY=spec-render-only" in body["Env"]
    assert not any(API_KEY in e or "OPEN_TERMINAL_API_KEY=" + user_key(API_KEY, "0" * 16) == e for e in body["Env"])
    assert body["Labels"][LABEL_MANAGED] == "1" and LABEL_USER not in body["Labels"]
    assert fake.containers == {}
    assert client.get("/users", headers=auth()).json() == []


def test_failed_spec_render_is_not_cached(env):
    client, fake = env
    fake.spec_status = 1
    assert client.get("/spec", headers=auth()).status_code == 503
    assert fake.containers == {}
    fake.spec_status = 0
    assert client.get("/spec", headers=auth()).json() == fake.spec
