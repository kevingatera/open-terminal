import json
import socket
import threading
import time

import httpx
import pytest
import uvicorn
from fastapi import FastAPI, Request, WebSocket
from fastapi.responses import HTMLResponse, Response, StreamingResponse
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from open_terminal.router.app import SANDBOX_CSP, RouterConfig, create_app
from open_terminal.router.common import user_hash, user_key as _user_key

API_KEY = "k" * 40


def user_key(_unused, user_id):
    return _user_key(API_KEY, user_hash(user_id))


SECRET = None
ALICE = "11111111-1111-1111-1111-111111111111"
BOB = "22222222-2222-2222-2222-222222222222"
MALLORY = "33333333-3333-3333-3333-333333333333"


def fake_terminal() -> FastAPI:
    """Stands in for a user's Open Terminal: reports what it received."""
    app = FastAPI()
    valid = {user_key(SECRET, ALICE), user_key(SECRET, BOB)}

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    @app.api_route("/echo/{rest:path}", methods=["GET", "POST"])
    async def echo(request: Request, rest: str):
        auth = request.headers.get("authorization", "")
        if auth.removeprefix("Bearer ") not in valid:
            return {"error": "bad key"}
        return {
            "auth": auth,
            "user": request.headers.get("x-user-id"),
            "path": request.scope["raw_path"].decode(),
            "query": request.scope["query_string"].decode(),
            "body": (await request.body()).decode(),
        }

    @app.get("/page")
    async def page():
        response = HTMLResponse("<script>localStorage.token</script>")
        response.set_cookie("evil", "1", domain=".local")
        response.headers["Service-Worker-Allowed"] = "/"
        response.headers["Content-Security-Policy"] = "default-src *"
        return response

    @app.get("/doc.pdf")
    async def pdf():
        return Response(b"%PDF-1.4", media_type="application/pdf")

    @app.get("/redirect")
    async def http_redirect():
        return Response(status_code=302, headers={"location": "http://192.168.1.1/"})

    @app.websocket("/ws-redirect")
    async def ws_redirect(ws: WebSocket):
        port = ws.scope["server"][1]
        await ws.send_denial_response(Response(status_code=302, headers={"location": f"ws://127.0.0.1:{port}/events"}))

    @app.get("/stream")
    async def stream():
        async def chunks():
            for i in range(3):
                yield f"data: {i}\n\n".encode()

        return StreamingResponse(chunks(), media_type="text/event-stream")

    @app.websocket("/events")
    async def events(ws: WebSocket):
        await ws.accept()
        auth = await ws.receive_json()
        if auth.get("type") != "auth" or auth.get("token") not in valid:
            await ws.close(code=4001)
            return
        await ws.send_json({"token": auth["token"], "user": ws.headers.get("x-user-id"), "query": ws.scope["query_string"].decode()})
        async for text in ws.iter_text():
            await ws.send_text(f"echo:{text}")

    @app.websocket("/browser/view/s/cap/ws")
    async def browser(ws: WebSocket):
        if ws.headers.get("authorization", "").removeprefix("Bearer ") not in valid:
            await ws.close(code=4001)
            return
        await ws.accept()
        message = await ws.receive_text()
        await ws.send_json({"auth": ws.headers.get("authorization"), "first": message})

    return app


@pytest.fixture(scope="module")
def upstream_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    server = uvicorn.Server(uvicorn.Config(fake_terminal(), host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    yield port
    server.should_exit = True
    thread.join(5)


class FakeGate:
    def __init__(self, port):
        self.port = port
        self.calls = []
        self.state = {}

    def handler(self, request: httpx.Request) -> httpx.Response:
        from open_terminal.router.common import gate_token

        assert request.headers["authorization"] == f"Bearer {gate_token(API_KEY)}"
        self.calls.append((request.method, request.url.path, json.loads(request.content) if request.content else None))
        parts = request.url.path.strip("/").split("/")
        if parts[-1] == "ensure":
            self.state[parts[1]] = "running"
            return httpx.Response(200, json={"host": "evil.example", "port": 1, "gateway": "10.231.0.1"})
        if parts[-1] == "stop":
            self.state[parts[1]] = "exited"
            return httpx.Response(200, json={"status": True})
        if parts == ["spec"]:
            return httpx.Response(200, json={"openapi": "3.1.0", "paths": {"/execute": {}}})
        if parts == ["users"]:
            return httpx.Response(200, json=[{"user": h, "state": s} for h, s in self.state.items()])
        return httpx.Response(404)


@pytest.fixture
def setup(upstream_port):
    config = RouterConfig(
        api_key=API_KEY,
        users=frozenset({ALICE, BOB}),
        gate_url="http://gate",
        idle_seconds=1800,
        reap_interval=3600,
    )
    gate = FakeGate(upstream_port)
    app = create_app(config, gate=httpx.AsyncClient(transport=httpx.MockTransport(gate.handler)))
    app.state.router.workspace_url = lambda h: f"http://127.0.0.1:{upstream_port}"
    app.state.router.probes = []

    async def probe(gateway):
        app.state.router.probes.append(gateway)
        return app.state.router.host_is_absent

    app.state.router.host_is_absent = True
    app.state.router.probe = probe
    with TestClient(app) as client:
        yield client, gate


def headers(user=ALICE, key=API_KEY):
    h = {"Authorization": f"Bearer {key}"}
    if user:
        h["X-User-Id"] = user
    return h


def test_rejects_missing_or_wrong_key(setup):
    client, gate = setup
    assert client.get("/echo/x", headers={"X-User-Id": ALICE}).status_code == 401
    assert client.get("/echo/x", headers=headers(key="wrong" * 10)).status_code == 401
    assert gate.calls == []


@pytest.mark.parametrize("user", [None, "", MALLORY, "../../etc", "a" * 200, "x y"])
def test_rejects_missing_or_unknown_user(setup, user):
    client, gate = setup
    h = headers(user=None)
    if user is not None:
        h["X-User-Id"] = user
    assert client.get("/echo/x", headers=h).status_code == 403
    assert gate.calls == []


def test_routes_each_user_with_their_own_key(setup):
    client, gate = setup
    a = client.get("/echo/files?path=/home/user", headers=headers(ALICE)).json()
    b = client.post("/echo/run", headers=headers(BOB), content=b"ls").json()
    assert a["auth"] == f"Bearer {user_key(SECRET, ALICE)}"
    assert b["auth"] == f"Bearer {user_key(SECRET, BOB)}"
    assert API_KEY not in json.dumps([a, b])
    assert a["query"] == "path=/home/user" and b["body"] == "ls"
    ensured = [c[1] for c in gate.calls if c[1].endswith("/ensure")]
    assert ensured == [f"/users/{user_hash(ALICE)}/ensure", f"/users/{user_hash(BOB)}/ensure"]
    assert all(c[2] is None for c in gate.calls)  # the gate derives keys itself


def test_preserves_encoded_path(setup):
    client, _ = setup
    r = client.get("/echo/files/a%2Fb%20c", headers=headers()).json()
    assert r["path"] == "/echo/files/a%2Fb%20c"


def test_streams_sse(setup):
    client, _ = setup
    with client.stream("GET", "/stream", headers=headers()) as r:
        assert r.headers["content-type"].startswith("text/event-stream")
        assert b"".join(r.iter_raw()) == b"data: 0\n\ndata: 1\n\ndata: 2\n\n"


def test_ensures_once_while_ready(setup):
    client, gate = setup
    client.get("/echo/a", headers=headers())
    client.get("/echo/b", headers=headers())
    assert sum(1 for c in gate.calls if c[1].endswith("/ensure")) == 1


def test_websocket_first_message_auth_is_rewritten(setup):
    client, _ = setup
    with client.websocket_connect("/events?user_id=someone-else", headers={"X-User-Id": BOB}) as ws:
        ws.send_text(json.dumps({"type": "auth", "token": API_KEY, "chat_id": "c1"}))
        hello = ws.receive_json()
        assert hello["token"] == user_key(SECRET, BOB)
        assert hello["user"] == BOB
        ws.send_text("hi")
        assert ws.receive_text() == "echo:hi"


def test_websocket_rejects_bad_first_message(setup):
    client, gate = setup
    with client.websocket_connect("/events", headers={"X-User-Id": ALICE}) as ws:
        ws.send_text(json.dumps({"type": "auth", "token": "nope"}))
        with pytest.raises(WebSocketDisconnect) as info:
            ws.receive_text()
        assert info.value.code == 4001
    assert gate.calls == []


def test_websocket_rejects_unknown_user(setup):
    client, gate = setup
    with client.websocket_connect("/events", headers={"X-User-Id": MALLORY}) as ws:
        ws.send_text(json.dumps({"type": "auth", "token": API_KEY}))
        with pytest.raises(WebSocketDisconnect) as info:
            ws.receive_text()
        assert info.value.code == 4003
    assert gate.calls == []


def test_websocket_header_auth_is_rewritten(setup):
    client, _ = setup
    with client.websocket_connect("/browser/view/s/cap/ws", headers=headers(ALICE)) as ws:
        ws.send_text(json.dumps({"url": "https://example.com"}))
        reply = ws.receive_json()
        assert reply["auth"] == f"Bearer {user_key(SECRET, ALICE)}"
        assert json.loads(reply["first"]) == {"url": "https://example.com"}


def test_idle_reaper_stops_only_idle_users(setup):
    import asyncio

    client, gate = setup
    router = client.app.state.router
    client.get("/echo/a", headers=headers(ALICE))
    client.get("/echo/a", headers=headers(BOB))
    router.workspaces[user_hash(ALICE)].last_used -= 3600
    asyncio.run(router.reap())
    assert gate.state[user_hash(ALICE)] == "exited"
    assert gate.state[user_hash(BOB)] == "running"
    assert router.workspaces[user_hash(ALICE)].base is None
    client.get("/echo/a", headers=headers(ALICE))
    assert gate.state[user_hash(ALICE)] == "running"


def test_reaper_stops_containers_of_removed_users(setup):
    import asyncio

    client, gate = setup
    gate.state[user_hash(MALLORY)] = "running"
    asyncio.run(client.app.state.router.reap())
    assert gate.state[user_hash(MALLORY)] == "exited"


def test_config_needs_only_the_key():
    config = RouterConfig.from_env({"OT_API_KEY": API_KEY})
    assert config.users == frozenset() and config.egress_deny == ()
    with pytest.raises(SystemExit):
        RouterConfig.from_env({"OT_API_KEY": "short"})
    with pytest.raises(SystemExit):
        RouterConfig.from_env({"OT_API_KEY": API_KEY, "OT_USERS": "../x"})
    assert RouterConfig.from_env({"OT_API_KEY": API_KEY, "OT_USERS": f"{ALICE},{BOB}"}).users == {ALICE, BOB}


def test_without_allowlist_any_valid_user_is_routed(setup):
    client, gate = setup
    client.app.state.router.config.users = frozenset()
    r = client.get("/echo/x", headers=headers(MALLORY))
    assert r.status_code == 200
    assert client.get("/echo/x", headers=headers("../etc")).status_code == 403


def test_refuses_when_host_answers_on_workspace_network(setup):
    client, gate = setup
    router = client.app.state.router
    router.host_is_absent = False
    r = client.get("/echo/x", headers=headers())
    assert r.status_code == 503
    assert router.probes == ["10.231.0.1"]
    router.host_is_absent = True
    assert client.get("/echo/x", headers=headers()).status_code == 200


def test_probe_runs_once_per_network(setup):
    client, gate = setup
    router = client.app.state.router
    client.get("/echo/a", headers=headers())
    router.workspaces[user_hash(ALICE)].base = None  # e.g. after idle stop
    client.get("/echo/b", headers=headers())
    assert router.probes == ["10.231.0.1"]


def test_responses_are_sandboxed_and_cookieless(setup):
    client, _ = setup
    r = client.get("/page", headers=headers())
    assert "set-cookie" not in r.headers
    assert "service-worker-allowed" not in r.headers
    assert SANDBOX_CSP in r.headers.get_list("content-security-policy")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert not client.cookies
    assert "allow-same-origin" not in SANDBOX_CSP


def test_pdf_is_not_sandboxed(setup):
    client, _ = setup
    r = client.get("/doc.pdf", headers=headers())
    assert "content-security-policy" not in r.headers


def test_http_redirects_are_passed_back_not_followed(setup):
    client, _ = setup
    r = client.get("/redirect", headers=headers(), follow_redirects=False)
    assert r.status_code == 302


def test_upstream_address_never_comes_from_gate(setup):
    client, gate = setup
    assert client.get("/echo/x", headers=headers()).status_code == 200  # gate said evil.example:1


def test_websocket_redirects_are_not_followed(setup):
    client, _ = setup
    with client.websocket_connect("/ws-redirect", headers={"X-User-Id": ALICE}) as ws:
        ws.send_text(json.dumps({"type": "auth", "token": API_KEY}))
        with pytest.raises(WebSocketDisconnect) as info:
            ws.receive_text()
        assert info.value.code == 1011




def test_spec_is_served_without_a_user_only_with_the_key(setup):
    client, gate = setup
    assert client.get("/openapi.json", headers={"Authorization": "Bearer " + "wrong" * 10}).status_code == 401
    response = client.get("/openapi.json", headers=headers(user=None))
    assert response.status_code == 200 and response.json()["paths"] == {"/execute": {}}
    assert [c[1] for c in gate.calls] == ["/spec"]
    # Anything else without a user is still refused.
    assert client.post("/openapi.json", headers=headers(user=None)).status_code == 403
    assert client.get("/files/list", headers=headers(user=None)).status_code == 403
