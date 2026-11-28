import base64
import shlex

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from fastapi.testclient import TestClient
from mcp.types import LATEST_PROTOCOL_VERSION

from open_terminal.router.app import RouterConfig, create_app
from open_terminal.router.common import gate_token, user_hash, user_key
from open_terminal.router.mcp import _preview_dir

API_KEY = "k" * 40
ALICE = "11111111-1111-1111-1111-111111111111"
BOB = "22222222-2222-2222-2222-222222222222"
MALLORY = "33333333-3333-3333-3333-333333333333"
ALICE_HASH = user_hash(ALICE)
BOB_HASH = user_hash(BOB)
FILE_URL = "https://files.example/api/v1/machines/workspace/files"
PNG = b"\x89PNG\r\n\x1a\nfakepng"
TOOLS = {"run_command", "check_command", "read_file", "write_file", "list_files", "share_file"}
ACCEPT = "application/json, text/event-stream"


class FakeWorkspace:
    """Stands in for each user's Open Terminal. Records every request it receives."""

    def __init__(self):
        self.seen = []
        self.commands = []
        self.removed = []
        self.files = {
            "/home/user/outputs/my deck.pptx": b"PPTX",
            "/home/user/outputs/my note.txt": b"hello\nworld\n",
            "/home/user/chart.png": PNG,
            "/home/user/huge.png": b"\0" * (5 * 1024 * 1024 + 1),
            "/home/user/big.csv": b"a,b\n" * (1024 * 1024),
            "/home/user/outputs/report.docx": b"DOCX",
            "/home/user/outputs/scan.pdf": b"%PDF",
            "/home/user/outputs/Q4 #1 [draft].txt": b"q4",
        }
        # Each user's workspace has its own files, even at the same paths.
        self.stores = {ALICE_HASH: self.files, BOB_HASH: {"/home/user/outputs/my note.txt": b"bob only\n"}}
        self.app = self._build()

    def _build(self) -> FastAPI:
        app = FastAPI()

        @app.api_route("/{path:path}", methods=["GET", "POST", "DELETE"])
        async def handle(path: str, request: Request):
            if request.url.path == "/health":  # unauthenticated, as in the real workspace
                return JSONResponse({"status": "ok"})
            host = request.url.hostname.split(".")[0]
            auth = request.headers.get("authorization")
            self.seen.append(
                {
                    "host": host,
                    "auth": auth,
                    "user": request.headers.get("x-user-id"),
                    "session": request.headers.get("x-session-id"),
                    "cookie": request.headers.get("cookie"),
                    "path": request.url.path,
                }
            )
            if auth != f"Bearer {user_key(API_KEY, host)}":
                return JSONResponse({"detail": "bad key"}, status_code=401)
            return await self._route(request, self.stores[host])

        return app

    async def _route(self, request: Request, files: dict):
        path = request.url.path
        query = request.query_params
        method = request.method
        if method == "GET" and path == "/health":
            return JSONResponse({"status": "ok"})
        if method == "POST" and path == "/execute":
            return JSONResponse(self._execute((await request.json())["command"], files))
        if method == "GET" and path == "/execute/p1/status":
            return JSONResponse(self._process("p1", "server", "exited", 0, "done\n"))
        if method == "DELETE" and path.startswith("/execute/"):
            return JSONResponse({"status": True})
        if method == "GET" and path == "/files/display":
            target = query["path"]
            return JSONResponse({"path": target, "exists": target in files})
        if method == "GET" and path == "/files/view":
            target = query["path"]
            if target not in files:
                return JSONResponse({"detail": "File not found"}, status_code=404)
            media = "image/png" if target.endswith(".png") else "application/octet-stream"
            return Response(files[target], media_type=media)
        if method == "GET" and path == "/files/read":
            return self._read(query["path"], files)
        if method == "POST" and path == "/files/write":
            body = await request.json()
            created = body["path"] not in files
            files[body["path"]] = body["content"].encode()
            return JSONResponse({"path": body["path"], "size": len(body["content"].encode()), "created": created})
        if method == "GET" and path == "/files/list":
            directory = query["directory"].rstrip("/") + "/"
            entries = [
                {"name": name[len(directory):], "type": "file", "size": len(data)}
                for name, data in sorted(files.items())
                if name.startswith(directory) and "/" not in name[len(directory):]
            ]
            return JSONResponse({"dir": directory.rstrip("/"), "writable": True, "entries": entries})
        return JSONResponse({"detail": "not faked"}, status_code=404)

    def _read(self, target: str, files: dict):
        if target not in files:
            return JSONResponse({"detail": "File not found"}, status_code=404)
        if target.endswith(".png"):
            return Response(files[target], media_type="image/png")
        if target.endswith(".pptx"):
            return JSONResponse({"detail": "Unsupported binary file type"}, status_code=415)
        text = files[target].decode()
        return JSONResponse({"path": target, "content": text, "total_lines": text.count("\n")})

    def _process(self, pid: str, command: str, status: str, exit_code, text: str) -> dict:
        return {
            "id": pid,
            "command": command,
            "cwd": "/home/user",
            "status": status,
            "exit_code": exit_code,
            "log_path": "/tmp/log",
            "output": [{"type": "stdout", "data": text}] if text else [],
            "next_offset": 1,
            "truncated": False,
        }

    def _execute(self, command: str, files: dict) -> dict:
        self.commands.append(command)
        if "pdftoppm" in command:
            out = command.split("out=", 1)[1].split(" ", 1)[0]
            for n in (1, 2, 3, 4):
                files[f"{out}/page-{n}.png"] = PNG
            return self._process("p0", command, "exited", 0, "page-1.png\npage-10.png\npage-2.png\npage-3.png\n")
        if command.startswith("rm -rf"):
            self.removed.append(command)
            return self._process("p0", command, "exited", 0, "")
        if command == "big":
            return self._process("p0", command, "exited", 0, "x" * 30_000 + "END")
        if command == "server":
            return self._process("p1", command, "running", None, "")
        return self._process("p0", command, "exited", 0, f"ran: {command}\n")

    def reached(self, user_hash_value: str) -> list[dict]:
        return [call for call in self.seen if call["host"] == user_hash_value]


class FakeGate:
    def __init__(self):
        self.calls = []
        self.fail = False

    def handler(self, request: httpx.Request) -> httpx.Response:
        assert request.headers["authorization"] == f"Bearer {gate_token(API_KEY)}"
        self.calls.append((request.method, request.url.path))
        if self.fail:
            return httpx.Response(503, json={"detail": "Workspace manager error"})
        if request.url.path.endswith("/ensure"):
            return httpx.Response(200, json={"gateway": "10.231.0.1"})
        return httpx.Response(200, json={"status": True})


@pytest.fixture
def env():
    workspace = FakeWorkspace()
    gate = FakeGate()
    config = RouterConfig(
        api_key=API_KEY,
        users=frozenset({ALICE, BOB}),
        gate_url="http://gate",
        idle_seconds=1800,
        reap_interval=3600,
        mcp_file_url=FILE_URL,
    )
    upstream = httpx.AsyncClient(transport=httpx.ASGITransport(app=workspace.app))
    app = create_app(config, gate=httpx.AsyncClient(transport=httpx.MockTransport(gate.handler)), upstream=upstream)
    router = app.state.router
    router.workspace_url = lambda h: f"http://{h}.ws"

    async def probe(gateway):
        return True

    router.probe = probe
    with TestClient(app) as client:
        yield client, workspace, gate


def auth(user=ALICE, key=API_KEY, session="chat-1"):
    headers = {"Authorization": f"Bearer {key}", "Accept": ACCEPT}
    if user is not None:
        headers["X-User-Id"] = user
    if session is not None:
        headers["X-Session-Id"] = session
    return headers


def rpc(client, method, params=None, *, path="/mcp", request_id=1, headers=None):
    body = {"jsonrpc": "2.0", "method": method}
    if request_id is not None:
        body["id"] = request_id
    if params is not None:
        body["params"] = params
    return client.post(path, json=body, headers={**auth(), **(headers or {})})


def call(client, name, arguments, headers=None, user=ALICE):
    response = rpc(client, "tools/call", {"name": name, "arguments": arguments}, headers={"X-User-Id": user, **(headers or {})})
    assert response.status_code == 200, response.text
    return response.json()["result"]


def text_of(result) -> str:
    return "\n".join(block["text"] for block in result["content"] if block["type"] == "text")


def images_of(result) -> list[dict]:
    return [block for block in result["content"] if block["type"] == "image"]


def test_rejects_missing_or_wrong_key(env):
    client, workspace, gate = env
    assert rpc(client, "tools/list", headers={"Authorization": ""}).status_code == 401
    assert rpc(client, "tools/list", headers={"Authorization": f"Bearer {'wrong' * 10}"}).status_code == 401
    assert workspace.seen == [] and gate.calls == []


@pytest.mark.parametrize("user", [None, MALLORY, "../../etc", "x y"])
@pytest.mark.parametrize("path", ["/mcp", "/mcp/"])
def test_rejects_missing_or_unknown_user(env, user, path):
    client, workspace, gate = env
    headers = {"Authorization": f"Bearer {API_KEY}", "Accept": ACCEPT}
    if user is not None:
        headers["X-User-Id"] = user
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    assert client.post(path, json=body, headers=headers).status_code == 403
    assert workspace.seen == [] and gate.calls == []


@pytest.mark.parametrize("path", ["/mcp", "/mcp/"])
def test_initialize_and_list_tools_on_both_spellings(env, path):
    client, _, _ = env
    response = rpc(
        client,
        "initialize",
        {"protocolVersion": LATEST_PROTOCOL_VERSION, "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}},
        path=path,
    )
    assert response.status_code == 200
    assert response.json()["result"]["instructions"].startswith("This user has a private, persistent Linux workspace")
    listed = rpc(client, "tools/list", path=path).json()["result"]["tools"]
    assert {tool["name"] for tool in listed} == TOOLS
    assert len(listed) == 6


def test_run_command_round_trip_uses_only_the_workspace_key(env):
    client, workspace, _ = env
    result = call(client, "run_command", {"command": "echo hi"}, headers={"Cookie": "session=secret"})
    assert not result.get("isError")
    assert "ran: echo hi" in text_of(result)
    assert "exit_code: 0" in text_of(result)
    call_seen = workspace.reached(ALICE_HASH)[-1]
    assert call_seen["auth"] == f"Bearer {user_key(API_KEY, ALICE_HASH)}"
    assert call_seen["user"] == ALICE
    assert call_seen["session"] == "chat-1"
    assert call_seen["cookie"] is None
    assert all(API_KEY not in str(value) for call_ in workspace.seen for value in call_.values())


def test_alice_never_reaches_bobs_workspace(env):
    client, workspace, _ = env
    call(client, "run_command", {"command": "echo a"})
    call(client, "list_files", {"directory": "/home/user"})
    assert workspace.reached(ALICE_HASH)
    assert workspace.reached(BOB_HASH) == []
    assert all(call_["user"] == ALICE for call_ in workspace.seen)


def test_output_is_truncated_to_the_last_characters(env):
    client, _, _ = env
    text = text_of(call(client, "run_command", {"command": "big"}))
    assert text.endswith("END")
    assert "showing the last 20000 characters" in text
    assert "x" * 19_000 in text and "x" * 20_001 not in text
    assert len(text) < 20_200


def test_still_running_command_returns_process_id(env):
    client, _, _ = env
    text = text_of(call(client, "run_command", {"command": "server"}))
    assert "status: running" in text
    assert "process_id: p1" in text
    assert "check_command" in text


def test_check_command_reads_the_process(env):
    client, _, _ = env
    text = text_of(call(client, "check_command", {"process_id": "p1", "wait_seconds": 1}))
    assert "status: exited" in text and "done" in text


def test_tilde_paths_map_to_the_home_directory(env):
    client, workspace, _ = env
    call(client, "write_file", {"path": "~/outputs/new.txt", "content": "abc"})
    assert workspace.files["/home/user/outputs/new.txt"] == b"abc"
    listing = text_of(call(client, "list_files", {"directory": "~/outputs"}))
    assert listing.startswith("/home/user/outputs (writable: yes)") and "new.txt  (3 bytes)" in listing


def test_share_file_builds_encoded_links(env):
    client, _, _ = env
    text = text_of(call(client, "share_file", {"path": "/home/user/outputs/my note.txt"}))
    assert text.startswith("Copy these lines into your reply exactly as written:")
    assert (
        "Download: [my note.txt](https://files.example/api/v1/machines/workspace/files/serve/home/user/outputs/my%20note.txt)"
        in text
    )
    assert "![" not in text and "Open as PDF" not in text

def test_office_file_embeds_rendered_pages_and_links(env):
    client, workspace, _ = env
    result = call(client, "share_file", {"path": "/home/user/outputs/my deck.pptx"})
    assert images_of(result) == []
    text = text_of(result)
    out = _preview_dir("/home/user/outputs/my deck.pptx")
    base = "https://files.example/api/v1/machines/workspace/files"
    for page in (1, 2, 3):
        assert f"![my deck.pptx, page {page}]({base}/serve{out}/page-{page}.png)" in text
    assert "page 4" not in text and "page-10" not in text
    assert f"Download: [my deck.pptx]({base}/serve/home/user/outputs/my%20deck.pptx)" in text
    assert f"Open as PDF: [my deck.pptx]({base}/view?path=%2Fhome%2Fuser%2Foutputs%2Fmy%20deck.pptx&preview=true)" in text
    assert out.startswith("/home/user/.previews/")

def test_office_preview_quotes_the_path_and_removes_scratch(env):
    client, workspace, _ = env
    call(client, "share_file", {"path": "/home/user/outputs/my deck.pptx"})
    conversion = next(c for c in workspace.commands if "pdftoppm" in c)
    assert shlex.quote("/home/user/outputs/my deck.pptx") in conversion
    assert "--convert-to pdf" in conversion and "pdftoppm -png -scale-to 800 -f 1 -l 3" in conversion
    assert 'rm -rf -- "$d"' in conversion

def test_missing_file_is_a_tool_error(env):
    client, _, _ = env
    result = call(client, "share_file", {"path": "/home/user/nope.txt"})
    assert result["isError"] is True
    assert "No file at /home/user/nope.txt" in text_of(result)


def test_share_image_embeds_it_in_the_reply(env):
    client, workspace, _ = env
    result = call(client, "share_file", {"path": "/home/user/chart.png"})
    text = text_of(result)
    url = "https://files.example/api/v1/machines/workspace/files/serve/home/user/chart.png"
    assert f"![chart.png]({url})" in text and f"Download: [chart.png]({url})" in text
    assert images_of(result) == []
    assert not any(c["path"] == "/files/view" for c in workspace.seen)

def test_failed_preview_still_returns_links(env):
    client, workspace, _ = env
    workspace.files["/home/user/outputs/broken.docx"] = b"x"
    original = workspace._execute

    def failing(command, files):
        if "pdftoppm" in command:
            return workspace._process("p0", command, "exited", 1, "")
        return original(command, files)

    workspace._execute = failing
    text = text_of(call(client, "share_file", {"path": "/home/user/outputs/broken.docx"}))
    assert "Preview images unavailable: conversion failed" in text
    assert "Download: [broken.docx](" in text and "![" not in text

def test_read_file_returns_image_content(env):
    client, _, _ = env
    result = call(client, "read_file", {"path": "/home/user/chart.png"})
    images = images_of(result)
    assert len(images) == 1 and images[0]["mimeType"] == "image/png"
    assert base64.b64decode(images[0]["data"]) == PNG


def test_read_file_text_and_binary(env):
    client, _, _ = env
    assert "hello" in text_of(call(client, "read_file", {"path": "/home/user/outputs/my note.txt"}))
    binary = call(client, "read_file", {"path": "/home/user/outputs/my deck.pptx"})
    assert binary["isError"] is True and "run_command" in text_of(binary)


def test_gate_failure_is_a_tool_error_not_a_crash(env):
    client, _, gate = env
    gate.fail = True
    result = call(client, "run_command", {"command": "echo hi"})
    assert result["isError"] is True
    assert "Workspace manager error" in text_of(result)


def test_session_header_is_not_invented_when_absent(env):
    client, workspace, _ = env
    headers = {"Authorization": f"Bearer {API_KEY}", "X-User-Id": ALICE, "Accept": ACCEPT}
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "run_command", "arguments": {"command": "echo x"}}}
    assert client.post("/mcp", json=body, headers=headers).status_code == 200
    assert workspace.reached(ALICE_HASH)[-1]["session"] is None


def test_each_user_gets_their_own_workspace(env):
    client, workspace, _ = env
    path = "/home/user/outputs/my note.txt"
    assert "hello" in text_of(call(client, "read_file", {"path": path}, user=ALICE))
    bob = text_of(call(client, "read_file", {"path": path}, user=BOB))
    assert "bob only" in bob and "hello" not in bob
    assert {c["auth"] for c in workspace.reached(ALICE_HASH)} == {f"Bearer {user_key(API_KEY, ALICE_HASH)}"}
    assert {c["auth"] for c in workspace.reached(BOB_HASH)} == {f"Bearer {user_key(API_KEY, BOB_HASH)}"}
    assert {c["user"] for c in workspace.reached(BOB_HASH)} == {BOB}


def test_tool_call_without_authorization_is_rejected(env):
    client, workspace, gate = env
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "run_command", "arguments": {"command": "id"}}}
    response = client.post("/mcp", json=body, headers={"X-User-Id": ALICE, "Accept": ACCEPT})
    assert response.status_code == 401
    assert workspace.seen == [] and gate.calls == []


@pytest.mark.parametrize("method", ["GET", "DELETE"])
def test_only_post_reaches_the_mcp_server(env, method):
    client, workspace, _ = env
    assert client.request(method, "/mcp", headers=auth()).status_code == 405
    assert client.request(method, "/mcp", headers={"Accept": ACCEPT}).status_code == 401
    assert workspace.seen == []


def test_oversized_request_is_refused(env):
    client, workspace, _ = env
    body = '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"pad":"' + "x" * (16 * 1024 * 1024) + '"}}'
    response = client.post("/mcp", content=body, headers={**auth(), "Content-Type": "application/json"})
    assert response.status_code == 413
    assert workspace.seen == []


def test_large_read_is_a_tool_error_not_a_buffer(env):
    client, _, _ = env
    result = call(client, "read_file", {"path": "/home/user/big.csv"})
    assert result["isError"] is True
    assert "line range" in text_of(result)


def test_docx_preview_renders_the_converted_pdf_without_renaming(env):
    client, workspace, _ = env
    call(client, "share_file", {"path": "/home/user/outputs/report.docx"})
    conversion = next(c for c in workspace.commands if "pdftoppm" in c)
    assert "mv " not in conversion
    assert '"$d"/report.pdf "$out"/page' in conversion

def test_pdf_preview_renders_the_file_directly(env):
    client, workspace, _ = env
    call(client, "share_file", {"path": "/home/user/outputs/scan.pdf"})
    conversion = next(c for c in workspace.commands if "pdftoppm" in c)
    assert "soffice" not in conversion and "cp " not in conversion
    assert "pdftoppm -png -scale-to 800 -f 1 -l 3 /home/user/outputs/scan.pdf" in conversion

def test_awkward_names_link_through_view_with_escaped_labels(env):
    client, _, _ = env
    text = text_of(call(client, "share_file", {"path": "/home/user/outputs/Q4 #1 [draft].txt"}))
    assert (
        "Download: [Q4 \\#1 \\[draft\\].txt](https://files.example/api/v1/machines/workspace/files/view"
        "?path=%2Fhome%2Fuser%2Foutputs%2FQ4%20%231%20%5Bdraft%5D.txt)"
    ) in text
    assert "/serve/" not in text

@pytest.fixture
def hostile():
    firehose = Firehose()
    gate = FakeGate()
    config = RouterConfig(api_key=API_KEY, users=frozenset({ALICE}), gate_url="http://gate", reap_interval=3600)
    app = create_app(
        config,
        gate=httpx.AsyncClient(transport=httpx.MockTransport(gate.handler)),
        upstream=httpx.AsyncClient(transport=httpx.MockTransport(firehose.handler)),
    )
    app.state.router.workspace_url = lambda h: f"http://{h}.ws"

    async def probe(gateway):
        return True

    app.state.router.probe = probe
    with TestClient(app) as client:
        yield client, firehose


class Firehose:
    """A hostile workspace on a mock transport: counts how much the router really pulls."""

    CHUNK = 64 * 1024

    def __init__(self):
        self.served = {"health": 0, "files": 0}
        self.gzip = False

    async def _endless(self, name):
        for _ in range(100_000):
            self.served[name] += 1
            yield b"x" * self.CHUNK

    async def handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/health":
            return httpx.Response(200, content=self._endless("health"))
        if self.gzip:
            async def gz():
                yield b"\x1f\x8b"

            return httpx.Response(200, headers={"content-encoding": "gzip"}, content=gz())
        assert request.headers.get("accept-encoding") == "identity"
        if request.url.path == "/files/display":
            # MockTransport pre-reads byte bodies, so serve JSON as a stream like a real transport.
            async def once():
                yield b'{"path": "/home/user/a.png", "exists": true}'

            return httpx.Response(200, headers={"content-type": "application/json"}, content=once())
        return httpx.Response(200, headers={"content-type": "image/png"}, content=self._endless("files"))


@pytest.fixture
def hostile():
    firehose = Firehose()
    gate = FakeGate()
    config = RouterConfig(api_key=API_KEY, users=frozenset({ALICE}), gate_url="http://gate", reap_interval=3600)
    app = create_app(
        config,
        gate=httpx.AsyncClient(transport=httpx.MockTransport(gate.handler)),
        upstream=httpx.AsyncClient(transport=httpx.MockTransport(firehose.handler)),
    )
    app.state.router.workspace_url = lambda h: f"http://{h}.ws"

    async def probe(gateway):
        return True

    app.state.router.probe = probe
    with TestClient(app) as client:
        yield client, firehose


def test_endless_responses_stop_at_the_cap(hostile):
    client, firehose = hostile
    result = call(client, "read_file", {"path": "/home/user/a.png"})
    assert result["isError"] is True and "too large" in text_of(result)
    assert firehose.served["files"] <= 5 * 1024 * 1024 // Firehose.CHUNK + 2

def test_health_check_reads_status_only(hostile):
    client, firehose = hostile
    call(client, "list_files", {})
    assert firehose.served["health"] <= 1


def test_encoded_workspace_responses_are_refused(hostile):
    client, firehose = hostile
    firehose.gzip = True
    result = call(client, "list_files", {})
    assert result["isError"] is True and "encoded" in text_of(result)


def test_body_longer_than_declared_is_cut_off():
    from open_terminal.router.mcp import McpEndpoint

    config = RouterConfig(api_key=API_KEY, users=frozenset({ALICE}), gate_url="http://gate")
    app = create_app(config, gate=httpx.AsyncClient(), upstream=httpx.AsyncClient())
    endpoint = McpEndpoint(app.state.router, FILE_URL)
    seen = []

    class Recorder:
        async def handle_request(self, scope, receive, send):
            while True:
                message = await receive()
                seen.append(message)
                if message["type"] == "http.disconnect" or not message.get("more_body"):
                    return

    endpoint.session_manager = Recorder()
    chunks = [{"type": "http.request", "body": b"x" * 10, "more_body": True} for _ in range(5)]

    async def receive():
        return chunks.pop(0)

    async def send(message):
        pass

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/mcp",
        "headers": [
            (b"authorization", f"Bearer {API_KEY}".encode()),
            (b"x-user-id", ALICE.encode()),
            (b"content-length", b"15"),
        ],
    }
    import asyncio

    asyncio.run(endpoint(scope, receive, send))
    bodies = sum(len(m.get("body", b"")) for m in seen if m["type"] == "http.request")
    assert bodies <= 15 + 10
    assert seen[-1]["type"] == "http.disconnect"
