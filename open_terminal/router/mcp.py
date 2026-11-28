"""MCP endpoint: a chat model's tools run in the calling user's own workspace.

Open WebUI sends the same bearer key and X-User-Id as the Machine path. The
endpoint checks both before the MCP app sees a request. Each tool then reaches
the workspace the way app.py does: the address comes from the user hash through
Router.ready, the request carries that workspace's key, and nothing else from
the client is forwarded.
"""

import secrets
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
from starlette.datastructures import Headers
from starlette.responses import JSONResponse

from .app import DEFAULT_OWUI_URL, SHARE_ROOT, GateUnavailable, Router, Workspace, share_name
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
IMAGE_TYPES = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif", ".webp": "image/webp"}
DOCUMENT_SUFFIXES = frozenset({".pptx", ".ppt", ".docx", ".doc", ".xlsx", ".xls", ".odp", ".odt", ".ods", ".pdf"})
PREVIEW_PAGES = 3
SHARE_SECONDS = 120
SHARE_FILE_BYTES = 200 * 1024 * 1024
LIST_LIMIT = 500
PAGE_NAME = re.compile(r"page-\d+\.png")
HASH_LINE = re.compile(r"hash=([0-9a-f]{64})")
SHEET_SUFFIXES = frozenset({".xlsx", ".xls", ".ods"})
UPLOADS = WORKSPACE_HOME + "/uploads"
ATTACHMENT_BYTES = 100 * 1024 * 1024
ATTACHMENT_LIMIT = 20
CHAT_BYTES = 16 * 1024 * 1024
FILE_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
# With Open WebUI's "session" auth the router key comes in this header and
# Authorization carries the user's own Open WebUI token, used only to read that
# user's chat attachments from Open WebUI.
KEY_HEADER = "x-workspace-key"
# Trims a rendered spreadsheet page to its content so the table is readable at chat width.
TRIM_PAGES = (
    "import sys\n"
    "from PIL import Image, ImageChops\n"
    "for p in sys.argv[1:]:\n"
    "    im = Image.open(p).convert('RGB')\n"
    "    box = ImageChops.difference(im, Image.new('RGB', im.size, (255, 255, 255))).getbbox()\n"
    "    if box:\n"
    "        im = im.crop((max(box[0] - 24, 0), max(box[1] - 24, 0), min(box[2] + 24, im.width), min(box[3] + 24, im.height)))\n"
    "    if im.width > 1400:\n"
    "        im = im.resize((1400, round(im.height * 1400 / im.width)))\n"
    "    im.save(p)\n"
)
BINARY_HINT = (
    "This is a binary file. Use run_command to inspect or convert it, or share_file to give the user a link."
)

INSTRUCTIONS = (
    "This user has a private, persistent Linux workspace (home /home/user) with Python 3 (pandas, numpy, "
    "matplotlib, python-pptx, python-docx, openpyxl, Pillow, requests), Node, LibreOffice and internet access, "
    "but no access to the home network. Use it on your own whenever an answer benefits from running code: "
    "calculations, data analysis, charts, file conversions, documents, spreadsheets, slide decks. Don't ask "
    "permission first. Save deliverables under ~/outputs/, then call share_file and copy the lines it returns "
    "into your reply exactly, image lines included, so the user sees the chart or slide previews and gets the "
    "download links. Links are snapshots: after changing a file, share it again. Charts: save a PNG and "
    "share it. Files the user attached to the chat are not in the workspace: call import_attachments first, "
    "which copies them into ~/uploads/, and work from those files rather than the text you were shown, which "
    "can be partial. Missing Python packages install with pip install --user. Prefer local code over web "
    "services and never send the user's data to a third-party API unless they ask. Reusable scripts the user "
    "wants kept go in ~/.agents/skills/<name>/ with a SKILL.md. If run_command returns a process_id, poll it "
    "with check_command."
)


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


def _label(name: str) -> str:
    """Link text that cannot break out of the markdown link or span lines."""
    name = " ".join(name.split())
    return re.sub(r"([\\`*_\[\]()<>#!|])", r"\\\1", name)


def _share_command(path: str, name: str, kind: str) -> str:
    """Snapshots *path* into SHARE_ROOT/<first 16 hex of its sha256>/<name>, with previews.

    The file is staged in $s and conversion runs in $w, both inside a temp dir under
    SHARE_ROOT. Pages and the PDF move to $s only after the whole render succeeded,
    and $s moves into the snapshot dir at the end, so a snapshot only ever gains
    complete files. Same content reuses the same dir; a failed render still shares
    the file. Prints the hash, the render result and the snapshot dir listing.
    """
    pdf = shlex.quote(posixpath.splitext(name)[0] + ".pdf")
    soffice = (
        'mkdir -p -- "$w"/conv && timeout 75 soffice -env:UserInstallation=file://"$w"/lo --headless'
        ' --convert-to pdf --outdir "$w"/conv "$s/$name" >/dev/null 2>&1'
    )
    if kind == "sheet":
        render = (
            f'{soffice} && pdftoppm -png -r 150 -f 1 -l {PREVIEW_PAGES} "$w"/conv/{pdf} "$w"/page'
            f' && python3 -c {shlex.quote(TRIM_PAGES)} "$w"/page-*.png && mv -f -- "$w"/conv/{pdf} "$s"/'
        )
    elif kind == "office":
        render = (
            f'{soffice} && pdftoppm -png -scale-to 800 -f 1 -l {PREVIEW_PAGES} "$w"/conv/{pdf} "$w"/page'
            f' && mv -f -- "$w"/conv/{pdf} "$s"/'
        )
    elif kind == "pdf":
        render = f'pdftoppm -png -scale-to 800 -f 1 -l {PREVIEW_PAGES} "$s/$name" "$w"/page'
    else:
        render = ""
    lines = [
        f"set -- {shlex.quote(path)} {shlex.quote(name)}",
        f'src=$1 name=$2 root={shlex.quote(SHARE_ROOT)}',
        '[ -f "$src" ] || { echo "not a regular file" >&2; exit 2; }',
        f'[ "$(stat -c %s -- "$src")" -le {SHARE_FILE_BYTES} ] || {{ echo "over {SHARE_FILE_BYTES // 1024 // 1024} MB" >&2; exit 3; }}',
        'mkdir -p -- "$root" || exit 1',
        "find \"$root\" -maxdepth 1 -name '.tmp-*' -mmin +60 -exec rm -rf -- {} + 2>/dev/null",
        't=$(mktemp -d "$root"/.tmp-XXXXXX) || exit 1',
        "trap 'rm -rf -- \"$t\"' EXIT",
        's="$t"/s w="$t"/w && mkdir -- "$s" "$w" || exit 1',
        'cp -- "$src" "$s/$name" || exit 1',
        'h=$(sha256sum -- "$s/$name" | cut -c1-64) && dir="$root/$(printf %s "$h" | cut -c1-16)" || exit 1',
        'set -- "$dir"/page-*.png',
    ]
    if render:
        lines += [
            'if [ -f "$dir/$name" ] && [ -e "$1" ]; then r=reused',
            f'elif {render} && mv -f -- "$w"/page-*.png "$s"/; then r=ok',
            "else r=failed; fi",
        ]
    else:
        lines.append('if [ -f "$dir/$name" ]; then r=reused; else r=none; fi')
    lines += [
        'mkdir -p -- "$dir" || exit 1',
        'for f in "$s"/* "$s"/.[!.]* "$s"/..?*; do [ -e "$f" ] || continue; [ -e "$dir/${f##*/}" ] || mv -- "$f" "$dir"/ || exit 1; done',
        'echo "hash=$h" && echo "render=$r" && ls -1AN -- "$dir"',
    ]
    return "\n".join(lines)


def _place_command(staged: str, name: str) -> str:
    """Moves an imported file from its staging dir into UPLOADS without overwriting.

    Reuses an existing copy with the same content, else takes the first free
    "name", "stem (2).ext", "stem (3).ext"... Prints the final path.
    """
    stem, suffix = posixpath.splitext(name)
    return "\n".join(
        [
            f"set -- {shlex.quote(staged)} {shlex.quote(name)} {shlex.quote(stem)} {shlex.quote(suffix)}",
            f'src=$1 dir={shlex.quote(UPLOADS)} dest="$dir/$2" n=1',
            # -L too: a dangling symlink is still the user's entry and must not be replaced.
            'taken() { [ -e "$1" ] || [ -L "$1" ]; }',
            'while taken "$dest" && ! cmp -s -- "$src" "$dest"; do n=$((n + 1)); dest="$dir/$3 ($n)$4"; done',
            'if taken "$dest"; then rm -f -- "$src"; else mv -- "$src" "$dest" || exit 1; fi',
            'rmdir -- "${src%/*}" 2>/dev/null',
            'echo "dest=$dest"',
        ]
    )


class McpEndpoint:
    """ASGI app for /mcp: checks the Machine credentials, then runs FastMCP."""

    def __init__(self, router: Router, file_url: str, owui_url: str = DEFAULT_OWUI_URL):
        self.router = router
        self.file_url = file_url
        self.owui_url = owui_url
        self.server = FastMCP(
            "Open Terminal",
            instructions=INSTRUCTIONS,
            stateless_http=True,
            json_response=True,
            # Open WebUI reaches this as open-terminal-router:8000, which FastMCP's
            # loopback default would reject. The bearer key is the access control.
            transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
        )
        tools = (
            self.run_command,
            self.check_command,
            self.read_file,
            self.write_file,
            self.list_files,
            self.share_file,
            self.import_attachments,
        )
        for tool in tools:
            self.server.tool(structured_output=False)(tool)
        # FastMCP creates its session manager only when its Starlette app is built. We
        # mount no part of that app, only its session manager.
        self.server.streamable_http_app()
        self.session_manager = self.server.session_manager

    async def __call__(self, scope, receive, send):
        headers = Headers(scope=scope)
        if not (self.router.authorized(headers.get("authorization")) or self.router.key_matches(headers.get(KEY_HEADER))):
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

    def _user_token(self, ctx: Context) -> str | None:
        """The user's Open WebUI token, present only when the router key came in KEY_HEADER."""
        headers = ctx.request_context.request.headers
        auth = headers.get("authorization", "")
        if not self.router.key_matches(headers.get(KEY_HEADER)) or not auth.lower().startswith("bearer "):
            return None
        token = auth[7:].strip()
        return None if not token or self.router.key_matches(token) else token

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
        self,
        s: _Session,
        method: str,
        path: str,
        *,
        timeout: float,
        params=None,
        body=None,
        limit: int,
        content=None,
        extra_headers=None,
    ) -> tuple[int, httpx.Headers, bytes | None]:
        """Status, headers and at most *limit* raw bytes; the bytes are None past the limit.

        The workspace is user-controlled, so it must not make the shared router decode
        or buffer more than the cap: only identity encoding is accepted, and each raw
        chunk is checked against the remaining budget before it is kept.
        """
        headers = {**self._headers(s), **(extra_headers or {}), "Accept-Encoding": "identity"}
        try:
            async with self.router.upstream.stream(
                method,
                f"{s.base}{path}",
                params=params,
                json=body,
                content=content,
                headers=headers,
                timeout=timeout,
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
        content=None,
        extra_headers=None,
    ) -> httpx.Response:
        """*messages* maps a workspace status code to a tool-facing message."""
        status, headers, content = await self._stream(
            s,
            method,
            path,
            timeout=timeout,
            params=params,
            body=body,
            limit=limit,
            content=content,
            extra_headers=extra_headers,
        )
        if content is None:
            raise ToolError(too_large)
        response = httpx.Response(status, headers={"content-type": headers.get("content-type", "")}, content=content)
        if status >= 400:
            raise ToolError((messages or {}).get(status) or _detail(response))
        return response

    def _share_url(self, s: _Session, digest: str, name: str) -> str:
        sig = self.router.share_sig(s.ws.hash, digest, name)
        return f"{self.file_url}/serve/_share/{s.ws.hash}/{digest}/{sig}/{quote(name, safe='')}"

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
    ) -> str:
        """Read a workspace text file, optionally a line range. For an image it reports type and size only.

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
            # Not returned as image content: Open WebUI passes tool images to every model, and
            # text-only models reject the whole request.
            return (
                f"{params['path']}: {kind} image, {len(response.content):,} bytes. To show it to the user, "
                "call share_file. To check it, use run_command (for example Pillow for its size)."
            )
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

    async def share_file(self, ctx: Context, path: str) -> str:
        """Give the user a workspace file: returns markdown (image previews and download links) to copy into
        your reply exactly. Images and the first pages of documents, slide decks and PDFs show as previews.
        The links are a snapshot of the file now; share it again after changing it."""
        user_id, session_id = self._user(ctx)
        async with self._open(user_id, session_id) as s:
            display = (
                await self._send(s, "GET", "/files/display", timeout=30, params={"path": _expand(path)})
            ).json()
            if not display.get("exists"):
                raise ToolError(f"No file at {display.get('path', path)}. Check the path with list_files.")
            resolved = display["path"]
            original = posixpath.basename(resolved)
            name = share_name(original)
            suffix = posixpath.splitext(name)[1].lower()
            kind = (
                "image" if suffix in IMAGE_TYPES
                else "pdf" if suffix == ".pdf"
                else "sheet" if suffix in SHEET_SUFFIXES
                else "office" if suffix in DOCUMENT_SUFFIXES
                else "file"
            )
            data = (
                await self._send(
                    s,
                    "POST",
                    "/execute",
                    timeout=SHARE_SECONDS + 30,
                    params={"wait": SHARE_SECONDS},
                    body={"command": _share_command(resolved, name, kind)},
                )
            ).json()
            if data.get("status") == "running":
                await self._send(s, "DELETE", f"/execute/{quote(str(data['id']), safe='')}", timeout=30)
                raise ToolError(f"Sharing took longer than {SHARE_SECONDS} seconds. Try a smaller file.")
            output = _output_text(data).splitlines()
            found = next((m for m in map(HASH_LINE.fullmatch, (line.strip() for line in output)) if m), None)
            if data.get("exit_code") != 0 or found is None:
                reason = " ".join(output[-3:]).strip() or "the copy failed"
                raise ToolError(f"Could not share {resolved}: {reason}.")
            digest = found.group(1)[:16]
            listing = {line.strip() for line in output}
            rendered = "render=failed" not in listing
        label = _label(original)
        link = lambda item: self._share_url(s, digest, item)  # noqa: E731
        lines = []
        notes = []
        if kind == "image":
            lines.append(f"![{label}]({link(name)})")
        elif kind in ("pdf", "office", "sheet"):
            pages = sorted((item for item in listing if PAGE_NAME.fullmatch(item)), key=lambda item: int(item[5:-4]))
            lines.extend(f"![{label}, page {n}]({link(page)})" for n, page in enumerate(pages[:PREVIEW_PAGES], start=1))
            if not pages or not rendered:
                notes.append("(Preview images unavailable: the conversion failed. Share the links only.)")
        download = f"Download: [{label}]({link(name)})"
        stem_pdf = posixpath.splitext(name)[0] + ".pdf"
        if kind in ("office", "sheet") and stem_pdf in listing:
            download += f" · [PDF]({link(stem_pdf)})"  # one line, so a model can't drop it alone
        lines.append(download)
        header = "Copy these lines into your reply exactly as written:"
        return "\n".join([header, *lines, *notes])

    async def import_attachments(self, ctx: Context) -> str:
        """Copy the files the user attached to this chat into ~/uploads/ and list their paths.

        Call this before working with an uploaded spreadsheet, CSV, document or image: what you were shown
        of an attachment can be partial, the copy in ~/uploads/ is the whole file."""
        user_id, session_id = self._user(ctx)
        token = self._user_token(ctx)
        if token is None:
            raise ToolError(
                "Importing attachments is not set up: Open WebUI must use 'session' auth for this tool server. "
                "Ask the user to paste the data instead."
            )
        if not session_id or session_id.startswith("local:"):
            raise ToolError("This is a temporary chat, so its attachments can't be imported. Ask the user to paste the data.")
        chat = await self._owui_json(token, f"/api/v1/chats/{quote(session_id, safe='')}")
        files = _chat_files(chat)
        if not files:
            return "No files are attached to this chat."
        lines = []
        async with self._open(user_id, session_id) as s:
            for file_id, name in files[:ATTACHMENT_LIMIT]:
                lines.append(await self._import(s, token, file_id, name))
        if len(files) > ATTACHMENT_LIMIT:
            lines.append(f"({len(files) - ATTACHMENT_LIMIT} more attachments were not imported.)")
        return "\n".join(lines)

    async def _owui_json(self, token: str, path: str):
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        try:
            async with self.router.upstream.stream(
                "GET", f"{self.owui_url}{path}", headers=headers, timeout=httpx.Timeout(10, read=30)
            ) as response:
                received = bytearray()
                async for chunk in response.aiter_bytes():
                    received.extend(chunk)
                    if len(received) > CHAT_BYTES:
                        raise ToolError("This chat is too large to read its attachments.")
                status = response.status_code
        except httpx.HTTPError:
            raise ToolError("Open WebUI did not answer; retry the call.") from None
        if status == 404:
            raise ToolError("This chat isn't saved yet, so its attachments can't be read. Retry after the reply.")
        if status != 200:
            raise ToolError(f"Open WebUI refused to list this chat's files (HTTP {status}).")
        try:
            return httpx.Response(200, content=bytes(received)).json()
        except ValueError:
            raise ToolError("Open WebUI returned an unreadable chat.") from None

    async def _import(self, s: _Session, token: str, file_id: str, name: str) -> str:
        name = share_name(posixpath.basename(name))
        boundary = secrets.token_hex(16)
        head = (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n"
            "Content-Type: application/octet-stream\r\n\r\n"
        ).encode()
        tail = f"\r\n--{boundary}--\r\n".encode()
        url = f"{self.owui_url}/api/v1/files/{quote(file_id, safe='')}/content"
        try:
            async with self.router.upstream.stream(
                "GET", url, headers={"Authorization": f"Bearer {token}"}, timeout=httpx.Timeout(10, read=60)
            ) as source:
                if source.status_code != 200:
                    return f"{name}: Open WebUI refused the download (HTTP {source.status_code})."
                too_large = False

                async def body():
                    nonlocal too_large
                    yield head
                    sent = 0
                    async for chunk in source.aiter_bytes():
                        sent += len(chunk)
                        if sent > ATTACHMENT_BYTES:
                            too_large = True
                            return  # Ends the form without its closing boundary, so the upload fails.
                        yield chunk
                    yield tail

                try:
                    response = await self._send(
                        s,
                        "POST",
                        "/files/upload",
                        timeout=300,
                        params={"directory": f"{UPLOADS}/.incoming-{secrets.token_hex(6)}"},
                        content=body(),
                        extra_headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
                    )
                except ToolError as error:
                    if too_large:
                        return f"{name}: over {ATTACHMENT_BYTES // 1024 // 1024} MB, not imported."
                    return f"{name}: the workspace refused it ({error})."
        except httpx.HTTPError:
            return f"{name}: the download from Open WebUI failed; retry."
        data = response.json()
        placed = (
            await self._send(
                s, "POST", "/execute", timeout=60, params={"wait": 30}, body={"command": _place_command(data["path"], name)}
            )
        ).json()
        dest = next(
            (line.strip()[5:] for line in _output_text(placed).splitlines() if line.strip().startswith("dest=")), None
        )
        if placed.get("exit_code") != 0 or not dest:
            return f"{name}: imported to {data['path']} but could not be moved into {UPLOADS}."
        return f"{dest} ({data['size']:,} bytes)"


def _chat_files(chat) -> list[tuple[str, str]]:
    """(id, name) of every uploaded file referenced in an Open WebUI chat, first seen first."""
    body = chat.get("chat") if isinstance(chat, dict) else None
    if not isinstance(body, dict):
        return []
    messages = list(body.get("messages") or [])
    history = body.get("history")
    if isinstance(history, dict) and isinstance(history.get("messages"), dict):
        messages.extend(history["messages"].values())
    entries = list(body.get("files") or [])
    for message in messages:
        if isinstance(message, dict):
            entries.extend(message.get("files") or [])
    found: dict[str, str] = {}
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("type") not in (None, "file", "image"):
            continue
        nested = entry.get("file") if isinstance(entry.get("file"), dict) else {}
        file_id = entry.get("id") or nested.get("id")
        if not isinstance(file_id, str) or not FILE_ID.fullmatch(file_id) or file_id in found:
            continue
        meta = nested.get("meta") if isinstance(nested.get("meta"), dict) else {}
        name = entry.get("name") or nested.get("filename") or meta.get("name") or file_id
        found[file_id] = str(name)
    return list(found.items())
