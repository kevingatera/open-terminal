import json
import socket
import threading
import time

import httpx
import pytest
import uvicorn
from fastapi import FastAPI, Request, WebSocket
from fastapi.responses import StreamingResponse
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from open_terminal.router.app import RouterConfig, create_app
from open_terminal.router.common import user_hash, user_key

API_KEY = "k" * 40
SECRET = "s" * 40
GATE_TOKEN = "g" * 40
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
        assert request.headers["authorization"] == f"Bearer {GATE_TOKEN}"
        self.calls.append((request.method, request.url.path, json.loads(request.content) if request.content else None))
        parts = request.url.path.strip("/").split("/")
        if parts[-1] == "ensure":
            self.state[parts[1]] = "running"
            return httpx.Response(200, json={"host": "127.0.0.1", "port": self.port})
        if parts[-1] == "stop":
            self.state[parts[1]] = "exited"
            return httpx.Response(200, json={"status": True})
        if parts == ["users"]:
            return httpx.Response(200, json=[{"user": h, "state": s} for h, s in self.state.items()])
        return httpx.Response(404)


@pytest.fixture
def setup(upstream_port):
    config = RouterConfig(
        api_key=API_KEY,
        secret=SECRET,
        users=frozenset({ALICE, BOB}),
        gate_url="http://gate",
        gate_token=GATE_TOKEN,
        idle_seconds=1800,
        reap_interval=3600,
    )
    gate = FakeGate(upstream_port)
    app = create_app(config, gate=httpx.AsyncClient(transport=httpx.MockTransport(gate.handler)))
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
    keys = [c[2]["key"] for c in gate.calls if c[1].endswith("/ensure")]
    assert keys == [user_key(SECRET, ALICE), user_key(SECRET, BOB)]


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
    router.workspaces[ALICE].last_used -= 3600
    asyncio.run(router.reap())
    assert gate.state[user_hash(ALICE)] == "exited"
    assert gate.state[user_hash(BOB)] == "running"
    assert router.workspaces[ALICE].base is None
    client.get("/echo/a", headers=headers(ALICE))
    assert gate.state[user_hash(ALICE)] == "running"


def test_reaper_stops_containers_of_removed_users(setup):
    import asyncio

    client, gate = setup
    gate.state[user_hash(MALLORY)] = "running"
    asyncio.run(client.app.state.router.reap())
    assert gate.state[user_hash(MALLORY)] == "exited"


def test_config_requires_distinct_secrets(monkeypatch):
    env = {
        "OT_ROUTER_API_KEY": API_KEY,
        "OT_ROUTER_SECRET": API_KEY,
        "OT_GATE_TOKEN": GATE_TOKEN,
        "OT_ROUTER_USERS": ALICE,
    }
    with pytest.raises(SystemExit):
        RouterConfig.from_env(env)
    env["OT_ROUTER_SECRET"] = SECRET
    env["OT_ROUTER_USERS"] = ""
    with pytest.raises(SystemExit):
        RouterConfig.from_env(env)
    env["OT_ROUTER_USERS"] = f"{ALICE},{BOB}"
    assert RouterConfig.from_env(env).users == {ALICE, BOB}
