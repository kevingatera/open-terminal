"""MCP endpoint: a chat model's tools run in the calling user's own workspace.

Open WebUI sends the same bearer key and X-User-Id as the Machine path. The
endpoint checks both before the MCP app sees a request. Each tool then reaches
the workspace the way app.py does: the address comes from the user hash through
Router.ready, the request carries that workspace's key, and nothing else from
the client is forwarded.
"""

import base64
import logging
import posixpath
import re
import shlex
from contextlib import asynccontextmanager
from dataclasses import dataclass
from urllib.parse import quote

import httpx
from mcp.server.fastmcp import Context, FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ContentBlock, ImageContent, TextContent
from starlette.datastructures import Headers
from starlette.responses import JSONResponse

from .app import GateUnavailable, Router, Workspace
from .common import user_hash

log = logging.getLogger("open_terminal.router")

WORKSPACE_HOME = "/home/user"
OUTPUT_CHARS = 20_000
# Bounds what the workspace sends for one call. The last OUTPUT_CHARS are kept.
OUTPUT_ENTRIES = 5_000
INLINE_BYTES = 5 * 1024 * 1024
# The router is shared by every user, so nothing a workspace or client sends is
# buffered without a cap.
RESPONSE_BYTES = 8 * 1024 * 1024
READ_BYTES = 2 * 1024 * 1024
REQUEST_BYTES = 16 * 1024 * 1024
# Characters that survive Open WebUI's decode-and-forward of /serve/<path>.
SERVE_SAFE = re.compile(r"[A-Za-z0-9 ._()+,=@~/-]+")
IMAGE_TYPES = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif", ".webp": "image/webp"}
DOCUMENT_SUFFIXES = frozenset({".pptx", ".ppt", ".docx", ".doc", ".xlsx", ".xls", ".odp", ".odt", ".ods", ".pdf"})
PREVIEW_PAGES = 3
PREVIEW_SECONDS = 90
LIST_LIMIT = 500
WORK_DIR = re.compile(r"/tmp/ot-preview-[A-Za-z0-9]{6,}")
BINARY_HINT = (
    "This is a binary file. Use run_command to inspect or convert it, or share_file to give the user a link."
)

INSTRUCTIONS = (
    "This user has a private, persistent Linux workspace (home /home/user) with Python 3 (pandas, numpy, "
    "matplotlib, python-pptx, python-docx, openpyxl, Pillow, requests), Node, LibreOffice and internet access, "
    "but no access to the home network. Use it on your own whenever an answer benefits from running code: "
    "calculations, data analysis, charts, file conversions, documents, spreadsheets, slide decks. Don't ask "
    "permission first. Save deliverables under ~/outputs/, then call share_file and put its markdown links in "
    "the reply. Charts: save PNG then share_file so it shows inline. Files the user attached to the chat are not "
    "in the workspace: write the content you were given with write_file first. Reusable scripts the user wants "
    "kept go in ~/.agents/skills/<name>/ with a SKILL.md. If run_command returns a process_id, poll it with "
    "check_command."
)


class PreviewError(Exception):
    pass


@dataclass
class _Session:
    ws: Workspace
    base: str
    user_id: str
    session_id: str | None


def _expand(path: str) -> str:
    """The workspace resolves ~ literally, so map it to the home directory here."""
    if path == "~" or path.startswith("~/"):
        return WORKSPACE_HOME + path[1:]
    return path


def _output_text(data: dict) -> str:
    return "".join(entry.get("data", "") for entry in data.get("output", []))


def _report(data: dict) -> str:
    output = _output_text(data)
    notes = []
    if data.get("truncated"):
        notes.append("earlier output omitted")
    if len(output) > OUTPUT_CHARS:
        output = output[-OUTPUT_CHARS:]
        notes.append(f"showing the last {OUTPUT_CHARS} characters")
    lines = [f"status: {data.get('status')}"]
    if data.get("exit_code") is not None:
        lines.append(f"exit_code: {data['exit_code']}")
    if data.get("status") == "running":
        lines.append(f"process_id: {data['id']} (still running; call check_command with this process_id)")
    if notes:
        lines.append(f"({'; '.join(notes)})")
    lines.append(output.rstrip("\n") or "(no output)")
    return "\n".join(lines)


def _detail(response: httpx.Response) -> str:
    try:
        body = response.json()
    except ValueError:
        body = None
    detail = body.get("detail") if isinstance(body, dict) else None
    return str(detail) if detail else f"Workspace returned HTTP {response.status_code}."


def _image(data: bytes, mime: str) -> ImageContent:
    return ImageContent(type="image", data=base64.b64encode(data).decode("ascii"), mimeType=mime)


def _label(name: str) -> str:
    """Link text that cannot break out of the markdown link or span lines."""
    name = " ".join(name.split())
    return re.sub(r"([\\`*_\[\]()<>#!|])", r"\\\1", name)


def _preview_command(path: str, suffix: str) -> str:
    """Renders the first pages into a private temp dir, converting to PDF first.

    The first output line is the temp dir, so the caller can clean up even when a
    later step fails.
    """
    src = shlex.quote(path)
    if suffix == ".pdf":
        convert, pdf = "true", src
    else:
        stem = shlex.quote(posixpath.splitext(posixpath.basename(path))[0] + ".pdf")
        convert = f'soffice -env:UserInstallation=file://"$d"/lo --headless --convert-to pdf --outdir "$d" {src} >/dev/null 2>&1'
        pdf = f'"$d"/{stem}'
    return (
        f'd=$(mktemp -d /tmp/ot-preview-XXXXXX) && echo "$d" && {convert}'
        f' && pdftoppm -png -scale-to 800 -f 1 -l {PREVIEW_PAGES} {pdf} "$d"/page'
        ' && ls -1 "$d"/page*.png'
    )


class McpEndpoint:
    """ASGI app for /mcp: checks the Machine credentials, then runs FastMCP."""

    def __init__(self, router: Router, file_url: str):
        self.router = router
        self.file_url = file_url
        self.server = FastMCP(
            "Open Terminal",
            instructions=INSTRUCTIONS,
            stateless_http=True,
            json_response=True,
            # Open WebUI reaches this as open-terminal-router:8000, which FastMCP's
            # loopback default would reject. The bearer key is the access control.
            transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
        )
        for tool in (self.run_command, self.check_command, self.read_file, self.write_file, self.list_files, self.share_file):
            self.server.tool(structured_output=False)(tool)
        # FastMCP creates its session manager only when its Starlette app is built. We
        # mount no part of that app, only its session manager.
        self.server.streamable_http_app()
        self.session_manager = self.server.session_manager

    async def __call__(self, scope, receive, send):
        headers = Headers(scope=scope)
        if not self.router.authorized(headers.get("authorization")):
            return await JSONResponse({"detail": "Invalid API key"}, status_code=401)(scope, receive, send)
        if not self.router.allowed_user(headers.get("x-user-id")):
            return await JSONResponse({"detail": "Unknown user"}, status_code=403)(scope, receive, send)
        # Stateless JSON mode answers on POST only; a GET would hold an idle SSE stream.
        if scope["method"] != "POST":
            return await JSONResponse({"detail": "Use POST"}, status_code=405, headers={"Allow": "POST"})(
                scope, receive, send
            )
        try:
            declared = int(headers.get("content-length", ""))
        except ValueError:
            return await JSONResponse({"detail": "Content-Length required"}, status_code=411)(scope, receive, send)
        if declared > REQUEST_BYTES:
            return await JSONResponse({"detail": "Request too large"}, status_code=413)(scope, receive, send)

        received = 0

        async def capped_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > declared:
                    return {"type": "http.disconnect"}
            return message

        await self.session_manager.handle_request(scope, capped_receive, send)

    def _user(self, ctx: Context) -> tuple[str, str | None]:
        request = ctx.request_context.request
        if request is None:
            raise ToolError("Tools need the Open WebUI request headers.")
        user_id = request.headers.get("x-user-id")
        if not self.router.allowed_user(user_id):
            raise ToolError("Unknown user.")
        return user_id, request.headers.get("x-session-id")

    @asynccontextmanager
    async def _open(self, user_id: str, session_id: str | None):
        ws = self.router.workspace(user_hash(user_id))
        self.router.begin(ws)
        try:
            try:
                base = await self.router.ready(ws)
            except GateUnavailable as error:
                raise ToolError(error.detail) from None
            yield _Session(ws, base, user_id, session_id)
        finally:
            self.router.end(ws)

    @staticmethod
    def _headers(s: _Session) -> dict[str, str]:
        headers = {"Authorization": f"Bearer {s.ws.key}", "X-User-Id": s.user_id}
        if s.session_id:
            headers["X-Session-Id"] = s.session_id
        return headers

    async def _stream(
        self, s: _Session, method: str, path: str, *, timeout: float, params=None, body=None, limit: int
    ) -> tuple[int, httpx.Headers, bytes | None]:
        """Status, headers and at most *limit* raw bytes; the bytes are None past the limit.

        The workspace is user-controlled, so it must not make the shared router decode
        or buffer more than the cap: only identity encoding is accepted, and each raw
        chunk is checked against the remaining budget before it is kept.
        """
        headers = {**self._headers(s), "Accept-Encoding": "identity"}
        try:
            async with self.router.upstream.stream(
                method, f"{s.base}{path}", params=params, json=body, headers=headers, timeout=timeout
            ) as streamed:
                if streamed.headers.get("content-encoding", "identity").strip().lower() != "identity":
                    raise ToolError("The workspace sent an encoded response, which is not accepted.")
                received = bytearray()
                async for chunk in streamed.aiter_raw():
                    if len(received) + len(chunk) > limit:
                        return streamed.status_code, streamed.headers, None
                    received.extend(chunk)
                return streamed.status_code, streamed.headers, bytes(received)
        except httpx.HTTPError:
            self.router.forget(s.ws)
            raise ToolError("Workspace unavailable, retry the call.") from None

    async def _send(
        self,
        s: _Session,
        method: str,
        path: str,
        *,
        timeout: float,
        params=None,
        body=None,
        messages=None,
        limit: int = RESPONSE_BYTES,
        too_large: str = "The workspace response was too large.",
    ) -> httpx.Response:
        """*messages* maps a workspace status code to a tool-facing message."""
        status, headers, content = await self._stream(
            s, method, path, timeout=timeout, params=params, body=body, limit=limit
        )
        if content is None:
            raise ToolError(too_large)
        response = httpx.Response(status, headers={"content-type": headers.get("content-type", "")}, content=content)
        if status >= 400:
            raise ToolError((messages or {}).get(status) or _detail(response))
        return response

    async def _fetch_capped(self, s: _Session, path: str, params: dict, limit: int) -> bytes | None:
        """Bytes of a workspace file, or None when it is larger than *limit*."""
        status, _, content = await self._stream(s, "GET", path, timeout=60, params=params, limit=limit)
        if status >= 400:
            raise ToolError(f"Workspace returned HTTP {status} for {params['path']}.")
        return content

    def _download_url(self, resolved: str) -> str:
        # /serve keeps the filename for the browser, but Open WebUI decodes the path
        # before forwarding it, so names with #, ?, % and the like use /view instead.
        if SERVE_SAFE.fullmatch(resolved):
            encoded = "/".join(quote(part, safe="") for part in resolved.split("/"))
            return f"{self.file_url}/serve{encoded}"
        return f"{self.file_url}/view?path={quote(resolved, safe='')}"

    def _preview_url(self, resolved: str) -> str:
        return f"{self.file_url}/view?path={quote(resolved, safe='')}&preview=true"

    async def _pages(self, s: _Session, resolved: str, suffix: str) -> list[ImageContent]:
        response = await self._send(
            s,
            "POST",
            "/execute",
            timeout=PREVIEW_SECONDS + 30,
            params={"wait": PREVIEW_SECONDS},
            body={"command": _preview_command(resolved, suffix)},
        )
        data = response.json()
        lines = _output_text(data).splitlines()
        work = lines[0] if lines else ""
        try:
            if data.get("status") == "running":
                await self._send(s, "DELETE", f"/execute/{quote(str(data['id']), safe='')}", timeout=30)
                raise PreviewError(f"conversion took longer than {PREVIEW_SECONDS} seconds")
            if data.get("exit_code") != 0 or not WORK_DIR.fullmatch(work):
                raise PreviewError("conversion failed")
            images = []
            for line in lines[1:]:
                if len(images) == PREVIEW_PAGES:
                    break
                if not (line.startswith(f"{work}/page") and line.endswith(".png")):
                    continue
                page = await self._fetch_capped(s, "/files/view", {"path": line}, INLINE_BYTES)
                if page is not None:
                    images.append(_image(page, "image/png"))
            if not images:
                raise PreviewError("no pages were rendered")
            return images
        finally:
            if WORK_DIR.fullmatch(work):
                try:
                    await self._send(
                        s,
                        "POST",
                        "/execute",
                        timeout=60,
                        params={"wait": 30},
                        body={"command": f"rm -rf -- {shlex.quote(work)}"},
                    )
                except ToolError:
                    log.warning("Preview cleanup failed for workspace %s", s.ws.hash)

    async def run_command(self, ctx: Context, command: str, cwd: str | None = None, timeout_seconds: int = 120) -> str:
        """Run a shell command in the user's workspace (home /home/user).

        Waits up to timeout_seconds (1-300) for it to finish and returns status, exit code and output.
        If it is still running, returns a process_id for check_command.
        """
        user_id, session_id = self._user(ctx)
        seconds = min(max(int(timeout_seconds), 1), 300)
        body = {"command": command}
        if cwd:
            body["cwd"] = _expand(cwd)
        async with self._open(user_id, session_id) as s:
            response = await self._send(
                s, "POST", "/execute", timeout=seconds + 30, params={"wait": seconds, "tail": OUTPUT_ENTRIES}, body=body
            )
        return _report(response.json())

    async def check_command(self, ctx: Context, process_id: str, wait_seconds: int = 60) -> str:
        """Read the status and output of a command started with run_command.

        Waits up to wait_seconds (0-300) for it to finish first.
        """
        user_id, session_id = self._user(ctx)
        seconds = min(max(int(wait_seconds), 0), 300)
        async with self._open(user_id, session_id) as s:
            response = await self._send(
                s,
                "GET",
                f"/execute/{quote(process_id, safe='')}/status",
                timeout=seconds + 30,
                params={"wait": seconds, "tail": OUTPUT_ENTRIES},
            )
        return _report(response.json())

    async def read_file(
        self, ctx: Context, path: str, start_line: int | None = None, end_line: int | None = None
    ) -> str | list[ContentBlock]:
        """Read a workspace file. Text comes back as text (optionally a line range). Images come back so you can see them.

        Other binary files need run_command (for example a converter) to inspect.
        """
        user_id, session_id = self._user(ctx)
        params = {"path": _expand(path)}
        if start_line is not None:
            params["start_line"] = start_line
        if end_line is not None:
            params["end_line"] = end_line
        async with self._open(user_id, session_id) as s:
            response = await self._send(
                s,
                "GET",
                "/files/read",
                timeout=60,
                params=params,
                messages={415: BINARY_HINT},
                limit=max(READ_BYTES, INLINE_BYTES),
                too_large="The file is too large to read at once. Read a line range, or use run_command "
                "(head, wc, pandas) to inspect it; for an image, make a smaller copy first.",
            )
        kind = response.headers.get("content-type", "").split(";")[0].strip()
        if kind.startswith("image/"):
            if len(response.content) > INLINE_BYTES:
                raise ToolError("The image is over 5 MB. Use run_command to make a smaller copy.")
            return [TextContent(type="text", text=params["path"]), _image(response.content, kind)]
        if len(response.content) > READ_BYTES:
            raise ToolError("The text is over 2 MB. Read a line range, or use run_command (head, grep, wc) instead.")
        if kind == "application/json":
            data = response.json()
            return f"{data['path']} ({data['total_lines']} lines)\n{data['content']}"
        raise ToolError(BINARY_HINT)

    async def write_file(self, ctx: Context, path: str, content: str) -> str:
        """Create or overwrite a text file in the workspace. Parent directories are created."""
        user_id, session_id = self._user(ctx)
        async with self._open(user_id, session_id) as s:
            response = await self._send(
                s, "POST", "/files/write", timeout=60, body={"path": _expand(path), "content": content}
            )
        data = response.json()
        verb = "Created" if data.get("created") else "Overwrote"
        return f"{verb} {data['path']} ({data['size']} bytes)."

    async def list_files(self, ctx: Context, directory: str = "~") -> str:
        """List a workspace directory. Defaults to the home directory."""
        user_id, session_id = self._user(ctx)
        async with self._open(user_id, session_id) as s:
            response = await self._send(s, "GET", "/files/list", timeout=60, params={"directory": _expand(directory)})
        data = response.json()
        entries = data.get("entries", [])
        lines = [f"{data['dir']} (writable: {'yes' if data.get('writable') else 'no'})"]
        for entry in entries[:LIST_LIMIT]:
            if entry["type"] == "directory":
                lines.append(f"{entry['name']}/")
            else:
                lines.append(f"{entry['name']}  ({entry['size']} bytes)")
        if len(entries) > LIST_LIMIT:
            lines.append(f"... {len(entries) - LIST_LIMIT} more entries not shown")
        return "\n".join(lines)

    async def share_file(self, ctx: Context, path: str) -> list[ContentBlock]:
        """Give the user a workspace file. Returns markdown links to paste verbatim, plus inline previews for images,
        documents and PDFs."""
        user_id, session_id = self._user(ctx)
        async with self._open(user_id, session_id) as s:
            display = (
                await self._send(s, "GET", "/files/display", timeout=30, params={"path": _expand(path)})
            ).json()
            if not display.get("exists"):
                raise ToolError(f"No file at {display.get('path', path)}. Check the path with list_files.")
            resolved = display["path"]
            name = posixpath.basename(resolved)
            suffix = posixpath.splitext(name)[1].lower()
            lines = [f"Download: [{_label(name)}]({self._download_url(resolved)})"]
            content: list[ContentBlock] = []
            if suffix in IMAGE_TYPES:
                image = await self._fetch_capped(s, "/files/view", {"path": resolved}, INLINE_BYTES)
                if image is None:
                    lines.append("Inline preview skipped: the image is over 5 MB.")
                else:
                    content.append(_image(image, IMAGE_TYPES[suffix]))
            elif suffix in DOCUMENT_SUFFIXES:
                lines.append(f"Preview: [{_label(name)} preview]({self._preview_url(resolved)})")
                try:
                    content.extend(await self._pages(s, resolved, suffix))
                except (PreviewError, ToolError) as error:
                    lines.append(f"Inline preview unavailable: {error}.")
        return [TextContent(type="text", text="\n".join(lines)), *content]
