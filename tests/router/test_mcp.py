import base64
import re
import shlex

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from fastapi.testclient import TestClient
from mcp.types import LATEST_PROTOCOL_VERSION

from open_terminal.router.app import RouterConfig, create_app
from open_terminal.router.common import gate_token, user_hash, user_key
import hashlib
import os
import subprocess
import sys
import urllib.parse

from open_terminal.router import mcp as mcp_module
from open_terminal.router.app import SHARE_ROOT, share_name
from open_terminal.router.mcp import _share_command

API_KEY = "k" * 40
ALICE = "11111111-1111-1111-1111-111111111111"
BOB = "22222222-2222-2222-2222-222222222222"
MALLORY = "33333333-3333-3333-3333-333333333333"
ALICE_HASH = user_hash(ALICE)
BOB_HASH = user_hash(BOB)
FILE_URL = "https://files.example/api/v1/machines/workspace/files"
PNG = b"\x89PNG\r\n\x1a\nfakepng"
TOOLS = {"run_command", "check_command", "read_file", "write_file", "list_files", "share_file", "import_attachments"}
USER_TOKEN = "owui-session-token-for-alice"
OWUI = "http://openwebui.test"
ACCEPT = "application/json, text/event-stream"


class FakeWorkspace:
    """Stands in for each user's Open Terminal. Records every request it receives."""

    def __init__(self):
        self.seen = []
        self.commands = []
        self.removed = []
        self.owui_seen = []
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
            if host == "openwebui":
                return self._owui(request, auth)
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
        if method == "GET" and path.startswith("/files/serve/"):
            target = path[len("/files/serve"):]
            if target not in files:
                return JSONResponse({"detail": "File not found"}, status_code=404)
            if target.endswith(".boom"):
                return JSONResponse({"detail": "boom"}, status_code=500)
            # The owner's server may send anything; the router must not pass it on.
            return Response(
                files[target],
                media_type="text/html",
                headers={"set-cookie": "a=b", "location": "https://evil.example/", "x-owner": "1"},
            )
        if method == "POST" and path == "/files/upload":
            try:
                form = await request.form()
                upload = form["file"]
            except Exception:
                return JSONResponse({"detail": "There was an error parsing the body"}, status_code=400)
            target = f"{query['directory']}/{upload.filename}"
            files[target] = await upload.read()
            return JSONResponse({"path": target, "size": len(files[target])})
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
        if command.startswith("set -- ") and "cmp -s" in command:
            return self._place(command, files)
        if command.startswith("set -- "):
            return self._share(command, files)
        if command.startswith("rm -rf"):
            self.removed.append(command)
            return self._process("p0", command, "exited", 0, "")
        if command == "big":
            return self._process("p0", command, "exited", 0, "x" * 30_000 + "END")
        if command == "server":
            return self._process("p1", command, "running", None, "")
        return self._process("p0", command, "exited", 0, f"ran: {command}\n")

    render_fails = False
    chat_files = [
        {"type": "file", "id": "f1", "name": "sales.csv"},
        {"type": "file", "file": {"id": "f2", "filename": "Café #1.xlsx"}},
        {"type": "collection", "id": "kb1", "name": "Knowledge"},
        {"type": "file", "id": "f1", "name": "sales.csv"},
        {"type": "file", "id": "../etc", "name": "evil"},
    ]
    attachments = {"f1": b"date,units\n" + b"2026-01-01,5\n" * 5000, "f2": b"XLSX"}

    def _owui(self, request: Request, auth):
        self.owui_seen.append((request.url.path, auth))
        if auth != f"Bearer {USER_TOKEN}":
            return JSONResponse({"detail": "Not authenticated"}, status_code=401)
        path = request.url.path
        if path == "/api/v1/chats/chat-1":
            history = {"messages": {"m1": {"files": self.chat_files[:3]}, "m2": {"files": self.chat_files[3:]}}}
            return JSONResponse({"id": "chat-1", "chat": {"history": history}})
        if path.startswith("/api/v1/files/") and path.endswith("/content"):
            file_id = path.split("/")[4]
            if file_id in self.attachments:
                return Response(self.attachments[file_id], media_type="application/octet-stream")
        return JSONResponse({"detail": "Not found"}, status_code=404)

    def _place(self, command: str, files: dict) -> dict:
        """Emulates _place_command: no overwrite, same content reused."""
        staged, name, stem, suffix = shlex.split(command.splitlines()[0])[2:6]
        n, dest = 1, f"/home/user/uploads/{name}"
        while dest in files and files[dest] != files[staged]:
            n += 1
            dest = f"/home/user/uploads/{stem} ({n}){suffix}"
        data = files.pop(staged)
        files.setdefault(dest, data)
        return self._process("p0", command, "exited", 0, f"dest={dest}\n")

    def _share(self, command: str, files: dict) -> dict:
        """Emulates _share_command: snapshot dir by content hash, four pages for documents."""
        src, name = shlex.split(command.splitlines()[0])[2:4]
        if src not in files:
            return self._process("p0", command, "exited", 2, "not a regular file\n")
        digest = hashlib.sha256(files[src]).hexdigest()
        folder = f"{SHARE_ROOT}/{digest[:16]}"
        files[f"{folder}/{name}"] = files[src]
        render = "none"
        if "pdftoppm" in command:
            render = "failed" if self.render_fails else "ok"
            if not self.render_fails:
                for n in (1, 2, 3, 10):
                    files[f"{folder}/page-{n}.png"] = PNG
                if "soffice" in command:
                    files[f"{folder}/{os.path.splitext(name)[0]}.pdf"] = b"%PDF"
        listing = sorted(path.rsplit("/", 1)[1] for path in files if path.startswith(folder + "/"))
        return self._process("p0", command, "exited", 0, f"hash={digest}\nrender={render}\n" + "\n".join(listing) + "\n")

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
        owui_url=OWUI,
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
    assert len(listed) == len(TOOLS)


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


BASE = "https://files.example/api/v1/machines/workspace/files"


def share_links(text: str) -> list[str]:
    return re.findall(r"\]\((https://[^)]+)\)", text)


def snapshot(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()[:16]


def test_share_file_links_a_signed_snapshot(env):
    client, _, _ = env
    text = text_of(call(client, "share_file", {"path": "/home/user/outputs/my note.txt"}))
    assert text.startswith("Copy these lines into your reply exactly as written:")
    prefix = f"Download: [my note.txt]({BASE}/serve/_share/{ALICE_HASH}/{snapshot(b'hello' + bytes([10]) + b'world' + bytes([10]))}/"
    assert prefix in text and text.split(prefix)[1].split(")")[0].endswith("/my%20note.txt")
    assert "![" not in text and "[PDF]" not in text


def test_office_file_embeds_pages_and_links_the_pdf(env):
    client, _, _ = env
    result = call(client, "share_file", {"path": "/home/user/outputs/my deck.pptx"})
    assert images_of(result) == []
    text = text_of(result)
    links = share_links(text)
    names = [link.rsplit("/", 1)[1] for link in links]
    assert names == ["page-1.png", "page-2.png", "page-3.png", "my%20deck.pptx", "my%20deck.pdf"]
    assert "![my deck.pptx, page 1](" in text and "page 4" not in text
    download = next(line for line in text.splitlines() if line.startswith("Download:"))
    assert download.startswith("Download: [my deck.pptx](") and " · [PDF](" in download


def test_pdf_gets_pages_but_no_second_pdf_link(env):
    client, workspace, _ = env
    text = text_of(call(client, "share_file", {"path": "/home/user/outputs/scan.pdf"}))
    assert "![scan.pdf, page 1](" in text and "[PDF]" not in text
    command = next(c for c in workspace.commands if c.startswith("set -- "))
    assert "soffice" not in command and "pdftoppm" in command


def test_share_image_embeds_it_in_the_reply(env):
    client, _, _ = env
    result = call(client, "share_file", {"path": "/home/user/chart.png"})
    text = text_of(result)
    (link,) = set(share_links(text))
    assert f"![chart.png]({link})" in text and f"Download: [chart.png]({link})" in text
    assert images_of(result) == []


def test_failed_preview_still_returns_links(env):
    client, workspace, _ = env
    workspace.files["/home/user/outputs/broken.docx"] = b"x"
    workspace.render_fails = True
    text = text_of(call(client, "share_file", {"path": "/home/user/outputs/broken.docx"}))
    assert "Preview images unavailable" in text
    assert "Download: [broken.docx](" in text and "![" not in text and "[PDF]" not in text


def test_awkward_names_are_stored_safely_and_labelled_as_given(env):
    client, _, _ = env
    text = text_of(call(client, "share_file", {"path": "/home/user/outputs/Q4 #1 [draft].txt"}))
    assert "Download: [Q4 \\#1 \\[draft\\].txt](" in text
    assert share_links(text)[0].endswith("/" + urllib.parse.quote("Q4 _1 _draft_.txt", safe=""))


def test_share_failure_is_a_tool_error(env):
    client, workspace, _ = env
    workspace.files["/home/user/outputs/gone.txt"] = b"x"
    original = workspace._share
    workspace._share = lambda command, files: workspace._process("p0", command, "exited", 3, "over 200 MB\n")
    result = call(client, "share_file", {"path": "/home/user/outputs/gone.txt"})
    workspace._share = original
    assert result["isError"] is True and "over 200 MB" in text_of(result)


def link_path(link: str) -> str:
    """The path Open WebUI forwards to the router: decoded, under /files."""
    return urllib.parse.unquote(link.split("/api/v1/machines/workspace", 1)[1])


def share_one(client, path):
    return share_links(text_of(call(client, "share_file", {"path": path})))


def test_another_user_can_open_a_shared_file(env):
    client, workspace, _ = env
    (link,) = set(share_one(client, "/home/user/chart.png"))
    workspace.seen.clear()
    response = client.get(link_path(link), headers={**auth(user=BOB), "Cookie": "viewer=1", "Range": "bytes=0-1"})
    assert response.status_code == 200 and response.content == PNG
    assert response.headers["content-type"] == "image/png"
    assert response.headers["content-security-policy"] == "sandbox"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["content-disposition"].startswith("inline;")
    assert response.headers["cache-control"] == "private, max-age=86400"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert not {"set-cookie", "location", "x-owner"} & set(response.headers)
    (seen,) = workspace.seen
    assert seen["host"] == ALICE_HASH and seen["auth"] == f"Bearer {user_key(API_KEY, ALICE_HASH)}"
    assert seen["user"] is None and seen["cookie"] is None and seen["session"] is None


def test_shared_html_downloads_instead_of_rendering(env):
    client, workspace, _ = env
    workspace.files["/home/user/outputs/page.html"] = b"<script>alert(1)</script>"
    (link,) = share_one(client, "/home/user/outputs/page.html")
    response = client.get(link_path(link), headers=auth(user=BOB))
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/octet-stream"
    assert response.headers["content-disposition"].startswith("attachment;")
    assert response.headers["content-security-policy"] == "sandbox"


def test_shared_pdf_is_inline_without_a_sandbox(env):
    client, _, _ = env
    link = share_one(client, "/home/user/outputs/scan.pdf")[-1]
    response = client.get(link_path(link), headers=auth(user=BOB))
    assert response.headers["content-type"] == "application/pdf"
    assert "content-security-policy" not in response.headers


@pytest.mark.parametrize(
    "mangle",
    [
        lambda p: p[:-5] + "X" + p[-4:],  # name changed
        lambda p: p.replace(ALICE_HASH, BOB_HASH),  # owner changed
        lambda p: p.replace("/_share/", "/_share/x/"),  # malformed under the prefix
        lambda p: p.rsplit("/", 2)[0] + "/" + "A" * 32 + "/" + p.rsplit("/", 1)[1],  # forged signature
    ],
)
def test_tampered_share_links_are_not_found(env, mangle):
    client, workspace, _ = env
    (link,) = set(share_one(client, "/home/user/chart.png"))
    workspace.seen.clear()
    response = client.get(mangle(link_path(link)), headers=auth(user=BOB))
    assert response.status_code == 404 and response.headers["cache-control"] == "no-store"
    assert workspace.seen == []


def test_share_links_need_the_key_and_an_allowed_viewer(env):
    client, workspace, _ = env
    (link,) = set(share_one(client, "/home/user/chart.png"))
    workspace.seen.clear()
    assert client.get(link_path(link), headers=auth(user=BOB, key="w" * 40)).status_code == 401
    assert client.get(link_path(link), headers=auth(user=MALLORY)).status_code == 403
    assert client.post(link_path(link), headers=auth(user=BOB)).status_code == 405
    head = client.head(link_path(link), headers=auth(user=BOB))
    assert head.status_code == 200 and head.content == b"" and head.headers["content-type"] == "image/png"


def test_owner_outside_the_user_list_is_not_served(env):
    client, workspace, _ = env
    router = client.app.state.router
    owner = user_hash(MALLORY)
    path = f"/files/serve/_share/{owner}/{'0' * 16}/{router.share_sig(owner, '0' * 16, 'a.png')}/a.png"
    assert client.get(path, headers=auth(user=BOB)).status_code == 404
    assert workspace.seen == []


def test_missing_or_failing_snapshot_is_never_cached(env):
    client, workspace, _ = env
    router = client.app.state.router
    for name, status in (("gone.png", 404), ("x.boom", 503)):
        digest = "0" * 16
        if name.endswith(".boom"):
            workspace.files[f"{SHARE_ROOT}/{digest}/{name}"] = b"x"
        path = f"/files/serve/_share/{ALICE_HASH}/{digest}/{router.share_sig(ALICE_HASH, digest, name)}/{name}"
        response = client.get(path, headers=auth(user=BOB))
        assert response.status_code == status and response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize(
    "given,stored",
    [
        ("report.pptx", "report.pptx"),
        ("Q3 Report #2 (Café) \u2013 final.pptx", "Q3 Report _2 (Café) \u2013 final.pptx"),
        ("100%?.csv", "100__.csv"),
        ("..", "file"),
        ("a\\b\tc.txt", "a_b_c.txt"),
        ("x" * 300 + ".pdf", "x" * 196 + ".pdf"),
    ],
)
def test_share_name(given, stored):
    assert share_name(given) == stored
    assert share_name(stored) == stored


def test_read_file_describes_images_instead_of_returning_them(env):
    client, _, _ = env
    result = call(client, "read_file", {"path": "/home/user/chart.png"})
    assert images_of(result) == []
    text = text_of(result)
    assert text.startswith(f"/home/user/chart.png: image/png image, {len(PNG)} bytes.") and "share_file" in text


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


SHELL = "/usr/bin/dash" if os.path.exists("/usr/bin/dash") else "/bin/sh"


@pytest.fixture
def real_share(tmp_path, monkeypatch):
    """Runs _share_command under a POSIX shell with stub converters, like the workspace's /bin/sh."""
    root = tmp_path / "shared"
    monkeypatch.setattr(mcp_module, "SHARE_ROOT", str(root))
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "soffice").write_text(
        '#!/bin/sh\n[ -n "$FAIL_SOFFICE" ] && exit 1\nwhile [ "$1" != "--outdir" ]; do shift; done\n'
        'out=$2; src=$3; b=${src##*/}; printf PDF > "$out/${b%.*}.pdf"\n'
    )
    (bin_dir / "pdftoppm").write_text(
        '#!/bin/sh\nfor last; do :; done\nfor n in 1 2 3; do printf PNG > "$last-$n.png";'
        ' if [ -n "$FAIL_AFTER_FIRST_PAGE" ]; then exit 1; fi; done\n'
    )
    for stub in bin_dir.iterdir():
        stub.chmod(0o755)

    def run(path, name, kind, tty=False, **env):
        argv = [SHELL, "-c", _share_command(str(path), name, kind)]
        if tty:  # The workspace runs commands under a PTY, where ls quotes odd names unless told not to.
            spawn = "import os, pty, sys; sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:])))"
            argv = [sys.executable, "-c", spawn, *argv]
        result = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            env={**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", **env},
        )
        return result.returncode, result.stdout, result.stderr

    return root, run


def test_real_share_command_snapshots_and_renders(tmp_path, real_share):
    root, run = real_share
    deck = tmp_path / "My deck #1.pptx"
    deck.write_bytes(b"v1")
    code, out, _ = run(deck, share_name(deck.name), "office")
    assert code == 0, out
    digest = hashlib.sha256(b"v1").hexdigest()
    assert f"hash={digest}" in out and "render=ok" in out
    folder = root / digest[:16]
    assert sorted(p.name for p in folder.iterdir()) == ["My deck _1.pdf", "My deck _1.pptx", "page-1.png", "page-2.png", "page-3.png"]
    assert [p.name for p in root.iterdir()] == [digest[:16]]  # no temp dirs left

    # Same content again: reused, not rendered twice.
    code, out, _ = run(deck, share_name(deck.name), "office", FAIL_SOFFICE="1")
    assert code == 0 and "render=reused" in out

    # A revision gets its own snapshot; the old one is untouched.
    deck.write_bytes(b"v2")
    code, out, _ = run(deck, share_name(deck.name), "office")
    assert code == 0 and (root / digest[:16] / "My deck _1.pptx").read_bytes() == b"v1"
    assert len([p for p in root.iterdir()]) == 2


def test_real_share_command_keeps_the_file_when_rendering_fails(tmp_path, real_share):
    root, run = real_share
    doc = tmp_path / "letter.docx"
    doc.write_bytes(b"doc")
    code, out, _ = run(doc, "letter.docx", "office", FAIL_SOFFICE="1")
    assert code == 0 and "render=failed" in out
    folder = root / hashlib.sha256(b"doc").hexdigest()[:16]
    assert sorted(p.name for p in folder.iterdir()) == ["letter.docx"]
    # A later share renders the missing pages into the same snapshot.
    code, out, _ = run(doc, "letter.docx", "office")
    assert "render=ok" in out and (folder / "page-1.png").exists()


def test_real_share_command_plain_files_and_errors(tmp_path, real_share):
    root, run = real_share
    data = tmp_path / "data.csv"
    data.write_text("a,b\n")
    code, out, _ = run(data, "data.csv", "file")
    assert code == 0 and "render=none" in out, out
    code, _, err = run(tmp_path, "dir", "file")
    assert code == 2 and "not a regular file" in err
    code, _, err = run(tmp_path / "missing.csv", "missing.csv", "file")
    assert code == 2
    hostile = tmp_path / "$(touch pwned) `id`.png"
    hostile.write_bytes(b"img")
    code, out, _ = run(hostile, share_name(hostile.name), "image")
    assert code == 0 and not (tmp_path / "pwned").exists() and not os.path.exists("pwned")


def session_auth(user=ALICE, token=USER_TOKEN, key=API_KEY):
    """Open WebUI's 'session' auth: the user's token as Authorization, the router key in a header."""
    return {"Authorization": f"Bearer {token}", "X-Workspace-Key": key, "X-User-Id": user, "X-Session-Id": "chat-1"}


def test_session_auth_lists_tools_and_checks_the_key(env):
    client, _, _ = env
    assert rpc(client, "tools/list", headers=session_auth()).status_code == 200
    assert rpc(client, "tools/list", headers=session_auth(key="w" * 40)).status_code == 401


def test_import_attachments_copies_whole_files_into_uploads(env):
    client, workspace, _ = env
    text = text_of(call(client, "import_attachments", {}, headers=session_auth()))
    assert workspace.files["/home/user/uploads/sales.csv"] == workspace.attachments["f1"]
    assert workspace.files["/home/user/uploads/Café _1.xlsx"] == b"XLSX"
    assert text.splitlines() == [
        f"/home/user/uploads/sales.csv ({len(workspace.attachments['f1']):,} bytes)",
        "/home/user/uploads/Café _1.xlsx (4 bytes)",
    ]
    # Only Open WebUI sees the user's token; the workspace gets its own key.
    assert {auth for _, auth in workspace.owui_seen} == {f"Bearer {USER_TOKEN}"}
    assert {c["auth"] for c in workspace.reached(ALICE_HASH)} == {f"Bearer {user_key(API_KEY, ALICE_HASH)}"}
    assert not any("kb1" in path or "etc" in path for path, _ in workspace.owui_seen)


def test_import_attachments_needs_session_auth(env):
    client, workspace, _ = env
    result = call(client, "import_attachments", {})
    assert result["isError"] is True and "session" in text_of(result)
    # The router key is never mistaken for a user token.
    same = {**session_auth(token=API_KEY)}
    result = call(client, "import_attachments", {}, headers=same)
    assert result["isError"] is True and workspace.owui_seen == []


def test_import_attachments_in_a_temporary_chat(env):
    client, workspace, _ = env
    result = call(client, "import_attachments", {}, headers={**session_auth(), "X-Session-Id": "local:abc"})
    assert result["isError"] is True and "temporary chat" in text_of(result)
    assert workspace.owui_seen == []


def test_import_attachments_reports_refused_tokens(env):
    client, _, _ = env
    result = call(client, "import_attachments", {}, headers=session_auth(token="expired"))
    assert result["isError"] is True and "HTTP 401" in text_of(result)


def test_oversized_attachment_is_not_imported(env, monkeypatch):
    client, workspace, _ = env
    monkeypatch.setattr(mcp_module, "ATTACHMENT_BYTES", 1000)
    text = text_of(call(client, "import_attachments", {}, headers=session_auth()))
    assert "sales.csv: over 0 MB, not imported." in text
    assert "/home/user/uploads/sales.csv" not in workspace.files


def test_real_share_listing_is_literal_under_a_pty(tmp_path, real_share):
    root, run = real_share
    deck = tmp_path / "Deck (Café).pptx"
    deck.write_bytes(b"deck")
    code, out, _ = run(deck, share_name(deck.name), "office", tty=True)
    lines = {line.strip() for line in out.splitlines()}
    assert code == 0 and "Deck (Café).pdf" in lines and "Deck (Café).pptx" in lines, out


def test_import_never_overwrites_and_reuses_identical_copies(env):
    client, workspace, _ = env
    call(client, "import_attachments", {}, headers=session_auth())
    workspace.files["/home/user/uploads/sales.csv"] = b"edited by the user"
    text = text_of(call(client, "import_attachments", {}, headers=session_auth()))
    assert workspace.files["/home/user/uploads/sales.csv"] == b"edited by the user"
    assert workspace.files["/home/user/uploads/sales (2).csv"] == workspace.attachments["f1"]
    assert "/home/user/uploads/sales (2).csv" in text
    # Importing again reuses the identical copy instead of making a third.
    again = text_of(call(client, "import_attachments", {}, headers=session_auth()))
    assert "/home/user/uploads/sales (2).csv" in again and "/home/user/uploads/sales (3).csv" not in workspace.files
    assert not any(".incoming-" in path for path in workspace.files)


def test_cut_off_shared_download_aborts_and_releases_the_workspace(hostile):
    client, firehose = hostile
    router = client.app.state.router
    sig = router.share_sig(ALICE_HASH, "0" * 16, "big.png")
    path = f"/files/serve/_share/{ALICE_HASH}/{'0' * 16}/{sig}/big.png"
    import open_terminal.router.app as app_module

    original = app_module.SHARE_BYTES
    app_module.SHARE_BYTES = 3 * Firehose.CHUNK
    try:
        with pytest.raises(Exception):
            client.get(path, headers=auth())
    finally:
        app_module.SHARE_BYTES = original
    assert router.workspaces[ALICE_HASH].active == 0
    assert firehose.served["files"] <= 5


def test_real_share_partial_render_publishes_no_pages(tmp_path, real_share):
    root, run = real_share
    doc = tmp_path / "half.pdf"
    doc.write_bytes(b"half")
    code, out, _ = run(doc, "half.pdf", "pdf", FAIL_AFTER_FIRST_PAGE="1")
    assert code == 0 and "render=failed" in out
    folder = root / hashlib.sha256(b"half").hexdigest()[:16]
    assert sorted(p.name for p in folder.iterdir()) == ["half.pdf"]
    code, out, _ = run(doc, "half.pdf", "pdf")
    assert "render=ok" in out and sorted(p.name for p in folder.iterdir())[-1] == "page-3.png"


@pytest.mark.parametrize("name", [".gitignore", "conv", "lo", "s", "w", "page-1.png"])
def test_real_share_odd_file_names(tmp_path, real_share, name):
    root, run = real_share
    item = tmp_path / name
    item.write_bytes(name.encode())
    code, out, err = run(item, share_name(name), "image" if name.endswith(".png") else "file")
    assert code == 0, err
    folder = root / hashlib.sha256(name.encode()).hexdigest()[:16]
    assert (folder / share_name(name)).read_bytes() == name.encode()
    assert share_name(name) in {line.strip() for line in out.splitlines()}


def test_real_place_command_never_replaces_entries(tmp_path, monkeypatch):
    from open_terminal.router.mcp import _place_command

    uploads = tmp_path / "uploads"
    staging = uploads / ".incoming-1"
    staging.mkdir(parents=True)
    monkeypatch.setattr(mcp_module, "UPLOADS", str(uploads))
    (uploads / "orders.csv").symlink_to(tmp_path / "archive" / "orders.csv")  # dangling, still the user's
    (uploads / "orders (2).csv").write_bytes(b"other")
    for content, expected in ((b"new", "orders (3).csv"), (b"new", "orders (3).csv"), (b"other", "orders (2).csv")):
        staging.mkdir(exist_ok=True)
        (staging / "orders.csv").write_bytes(content)
        result = subprocess.run(
            [SHELL, "-c", _place_command(str(staging / "orders.csv"), "orders.csv")], capture_output=True, text=True
        )
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip() == f"dest={uploads}/{expected}"
    assert (uploads / "orders.csv").is_symlink() and not staging.exists()
    assert sorted(p.name for p in uploads.iterdir()) == ["orders (2).csv", "orders (3).csv", "orders.csv"]


def test_releasing_response_releases_when_the_client_goes_away():
    import asyncio

    from open_terminal.router.app import ReleasingResponse

    released = []

    async def chunks():
        yield b"a"
        yield b"b"

    async def release():
        released.append(True)

    async def send(message):
        if message["type"] == "http.response.body" and message.get("body"):
            raise OSError("client went away")

    async def receive():
        await asyncio.sleep(3600)

    scope = {"type": "http", "asgi": {"spec_version": "2.4"}, "method": "GET", "path": "/"}
    response = ReleasingResponse(chunks(), release=release)
    with pytest.raises(Exception):  # Starlette turns the OSError into ClientDisconnect
        asyncio.run(response(scope, receive, send))
    assert released == [True]
