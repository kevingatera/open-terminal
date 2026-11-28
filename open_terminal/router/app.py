"""Router: Open WebUI talks to this as one Machine; each user lands in their own container."""

import asyncio
import base64
import hmac
import json
import logging
import os
import posixpath
import re
import time
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from hashlib import sha256
from http.cookiejar import CookieJar, DefaultCookiePolicy
from urllib.parse import quote

import httpx
from websockets.asyncio.client import connect as ws_connect
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from . import egress
from .common import (
    DEFAULT_POOL,
    USER_HASH_RE,
    WORKSPACE_PORT,
    container_name,
    derive,
    gate_token,
    same_secret,
    user_hash,
    user_key,
    valid_user_id,
)

log = logging.getLogger("open_terminal.router")
DEFAULT_MCP_FILE_URL = "https://owui.deployitwith.me/api/v1/machines/workspace/files"
DEFAULT_OWUI_URL = "http://openwebui:8080"

HOP_BY_HOP = frozenset(
    (
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "host",
        "authorization",
        "content-length",
    )
)
# Workspace users control their server's responses. Cookies and service-worker scope
# never reach Open WebUI's origin from here.
RESPONSE_DROP = frozenset(
    ("connection", "keep-alive", "transfer-encoding", "upgrade", "server", "date", "set-cookie", "service-worker-allowed")
)
REQUEST_DROP = HOP_BY_HOP | frozenset(("cookie",))
WS_REQUEST_DROP = REQUEST_DROP | frozenset(
    ("sec-websocket-key", "sec-websocket-version", "sec-websocket-extensions", "sec-websocket-protocol", "origin")
)
WS_MAX_SIZE = 32 * 1024 * 1024
# Open WebUI serves these responses on its own origin. A CSP sandbox without
# allow-same-origin gives workspace HTML (and SVG) an opaque origin, so it cannot
# read Open WebUI's stored session token. Browsers enforce every CSP header, so a
# workspace cannot loosen this by sending its own.
SANDBOX_CSP = "sandbox allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox allow-modals allow-downloads"
PASSIVE_TYPES = ("application/pdf", "image/png", "image/jpeg", "image/gif", "image/webp", "image/avif")

# Shared files: share_file snapshots a file into SHARE_ROOT/<content hash>/ in the
# owner's workspace and links it as /files/serve/_share/<owner>/<hash>/<sig>/<name>.
# The signature lets any allowed Open WebUI user read that one file, so a shared
# chat shows the owner's charts and previews, and an older message keeps its version.
SHARE_ROOT = "/home/user/.shared"
SHARE_PATH = re.compile(r"/files/serve/_share/([0-9a-f]{16})/([0-9a-f]{16})/([A-Za-z0-9_-]{32})/([^/]+)")
# The owner controls the bytes, so only these types are shown inline; the rest download.
SHARE_INLINE = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".pdf": "application/pdf",
}
SHARE_PREFIX = "/files/serve/_share/"
SHARE_BYTES = 256 * 1024 * 1024
# Characters kept in a shared file's name. Everything else (#, ?, % and anything Open
# WebUI's decode-and-forward or a URL could mangle) becomes "_".
NAME_DROP = re.compile(r"[^\w .()+,=@~&'!\u2013\u2014-]")
NAME_BYTES = 200


def share_name(name: str) -> str:
    """The name a shared file is stored, linked and signed under."""
    name = NAME_DROP.sub("_", name).strip()
    stem, suffix = posixpath.splitext(name)
    while len(name.encode()) > NAME_BYTES and stem:
        stem = stem[:-1]
        name = stem + suffix
    return "file" if not name.strip(".") or len(name.encode()) > NAME_BYTES else name


class ReleasingResponse(StreamingResponse):
    """Runs *release* however the response ends.

    Starlette runs a background task only after a clean finish, and a disconnect
    during a send can skip the body generator's cleanup too, which would leave the
    workspace counted as busy and never stopped for idleness.
    """

    def __init__(self, content, *, release, **kwargs):
        super().__init__(content, **kwargs)
        self.release = release

    async def __call__(self, scope, receive, send):
        try:
            await super().__call__(scope, receive, send)
        finally:
            await self.release()


class ShareAborted(Exception):
    """Ends a shared-file response without a clean finish."""


def share_headers(name: str) -> dict[str, str]:
    inline = SHARE_INLINE.get(posixpath.splitext(name)[1].lower())
    headers = {
        "content-type": inline or "application/octet-stream",
        "content-disposition": f"{'inline' if inline else 'attachment'}; filename*=UTF-8''{quote(name, safe='')}",
        "x-content-type-options": "nosniff",
        # Content-addressed, so caching is safe; a day keeps old chats from waking the
        # owner's workspace on every view without outliving a logout for long.
        "cache-control": "private, max-age=86400",
        # Keeps the capability URL out of requests made from inside a PDF.
        "referrer-policy": "no-referrer",
    }
    if inline != "application/pdf":  # Browsers refuse to render a PDF in a sandboxed document.
        headers["content-security-policy"] = "sandbox"
    return headers


def response_headers(upstream: "httpx.Headers") -> list[tuple[str, str]]:
    out = [(k, v) for k, v in upstream.multi_items() if k.lower() not in RESPONSE_DROP]
    content_type = upstream.get("content-type", "").split(";")[0].strip().lower()
    if content_type not in PASSIVE_TYPES:
        out.append(("content-security-policy", SANDBOX_CSP))
    out = [(k, v) for k, v in out if k.lower() != "x-content-type-options"]
    out.append(("x-content-type-options", "nosniff"))
    return out


class _NoRedirectConnect(ws_connect):
    """A workspace controls its handshake response; never follow it elsewhere."""

    def process_redirect(self, exc):
        return exc


def _no_cookies() -> CookieJar:
    return CookieJar(policy=DefaultCookiePolicy(allowed_domains=[]))


@dataclass
class RouterConfig:
    api_key: str
    users: frozenset[str] = frozenset()  # empty: Open WebUI's access grants decide
    gate_url: str = "http://open-terminal-gate:8080"
    idle_seconds: float = 3600
    start_timeout: float = 180
    reap_interval: float = 60
    pool: str = DEFAULT_POOL
    egress_deny: tuple[str, ...] = ()
    egress_port: int = 0  # set by __main__; tests leave it off
    mcp_file_url: str = DEFAULT_MCP_FILE_URL  # public base that serves workspace files to the user
    share_key: str = ""  # signs share links; empty derives it from api_key
    owui_url: str = DEFAULT_OWUI_URL  # Open WebUI on the internal network, for chat attachments

    @property
    def gate_token(self) -> str:
        return gate_token(self.api_key)

    @classmethod
    def from_env(cls, env=os.environ) -> "RouterConfig":
        api_key = env.get("OT_API_KEY", "")
        if len(api_key) < 32:
            raise SystemExit("OT_API_KEY must be set (32+ characters)")
        users = frozenset(u.strip() for u in env.get("OT_USERS", "").split(",") if u.strip())
        if not all(valid_user_id(u) for u in users):
            raise SystemExit("OT_USERS must be Open WebUI user ids")
        mcp_file_url = env.get("OT_MCP_FILE_URL", DEFAULT_MCP_FILE_URL).strip().rstrip("/")
        if not mcp_file_url.startswith(("https://", "http://")):
            raise SystemExit("OT_MCP_FILE_URL must be an http(s) URL")
        share_key = env.get("OT_SHARE_KEY", "")
        if share_key and len(share_key) < 32:
            raise SystemExit("OT_SHARE_KEY must be 32+ characters when set")
        owui_url = env.get("OT_OWUI_URL", DEFAULT_OWUI_URL).strip().rstrip("/")
        if not owui_url.startswith(("https://", "http://")):
            raise SystemExit("OT_OWUI_URL must be an http(s) URL")
        return cls(
            api_key=api_key,
            share_key=share_key,
            owui_url=owui_url,
            users=users,
            gate_url=env.get("OT_GATE_URL", "http://open-terminal-gate:8080").rstrip("/"),
            idle_seconds=float(env.get("OT_IDLE_MINUTES", "60")) * 60,
            start_timeout=float(env.get("OT_START_TIMEOUT", "180")),
            pool=env.get("OT_SUBNET_POOL", DEFAULT_POOL),
            egress_deny=tuple(d.strip() for d in env.get("OT_EGRESS_DENY", "").split(",") if d.strip()),
            mcp_file_url=mcp_file_url,
        )


@dataclass
class Workspace:
    hash: str
    key: str
    base: str | None = None
    probed: str | None = None
    active: int = 0
    last_used: float = field(default_factory=time.monotonic)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


async def host_absent(gateway: str) -> bool:
    """True when nothing answers at the network's gateway address.

    Workspace networks are created without a host-side address. If the host
    still answers there (an engine that ignores inhibit_ipv4), workspaces could
    reach host services, so the router refuses to serve them.
    """
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(gateway, 9), 3)
        writer.close()
        return False
    except ConnectionRefusedError:
        return False
    except (OSError, asyncio.TimeoutError):
        return True


class GateUnavailable(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


class Router:
    def __init__(self, config: RouterConfig, gate: httpx.AsyncClient, upstream: httpx.AsyncClient):
        self.config = config
        self.gate = gate
        self.upstream = upstream
        self.workspaces: dict[str, Workspace] = {}
        self.workspace_url = lambda h: f"http://{container_name(h)}:{WORKSPACE_PORT}"
        self.probe = host_absent

    def authorized(self, value: str | None) -> bool:
        if not value or not value.lower().startswith("bearer "):
            return False
        return same_secret(value[7:].strip(), self.config.api_key)

    def key_matches(self, value: str | None) -> bool:
        return same_secret(value, self.config.api_key)

    def allowed_user(self, user_id: str | None) -> bool:
        return valid_user_id(user_id) and (not self.config.users or user_id in self.config.users)

    def share_sig(self, owner: str, digest: str, name: str) -> str:
        key = self.config.share_key or derive(self.config.api_key, "share-links")
        mac = hmac.new(key.encode(), f"{owner}/{digest}/{name}".encode(), sha256)
        return base64.urlsafe_b64encode(mac.digest()).decode()[:32]

    def share_owner(self, owner: str) -> bool:
        if self.config.users:
            return any(user_hash(u) == owner for u in self.config.users)
        return bool(USER_HASH_RE.fullmatch(owner))

    def workspace(self, h: str) -> Workspace:
        ws = self.workspaces.get(h)
        if ws is None:
            ws = self.workspaces[h] = Workspace(h, user_key(self.config.api_key, h))
        return ws

    async def _gate(self, method: str, path: str, **kwargs):
        try:
            response = await self.gate.request(
                method, f"{self.config.gate_url}{path}", headers={"Authorization": f"Bearer {self.config.gate_token}"}, **kwargs
            )
        except httpx.HTTPError as error:
            raise GateUnavailable(503, f"Workspace manager unreachable: {type(error).__name__}")
        if response.status_code >= 300:
            try:
                detail = response.json().get("detail", "Workspace manager error")
            except ValueError:
                detail = "Workspace manager error"
            raise GateUnavailable(response.status_code if response.status_code < 600 else 502, detail)
        return response.json()

    async def ready(self, ws: Workspace) -> str:
        """Start the user's container if needed and return its base URL."""
        async with ws.lock:
            if ws.base:
                return ws.base
            target = await self._gate("POST", f"/users/{ws.hash}/ensure", timeout=3700)
            gateway = str(target.get("gateway", ""))
            if ws.probed != gateway:
                if not gateway or not await self.probe(gateway):
                    log.error("Host answers on workspace network %s; refusing", ws.hash)
                    raise GateUnavailable(503, "Workspace network is not isolated from the host")
                ws.probed = gateway
            # The address comes from the user's own hash, never from a response.
            base = self.workspace_url(ws.hash)
            deadline = time.monotonic() + self.config.start_timeout
            while True:
                try:
                    # Status only: the workspace is user-controlled, so its body is never read.
                    async with self.upstream.stream("GET", f"{base}/health", timeout=5) as response:
                        healthy = response.status_code == 200
                    if healthy:
                        break
                except httpx.HTTPError:
                    pass
                if time.monotonic() > deadline:
                    raise GateUnavailable(504, "Workspace did not start in time")
                await asyncio.sleep(1)
            ws.base = base
            return base

    def forget(self, ws: Workspace):
        ws.base = None

    async def reap(self):
        """Stop containers nobody used for the idle timeout. Their volumes stay."""
        now = time.monotonic()
        try:
            listed = await self._gate("GET", "/users", timeout=30)
        except GateUnavailable as error:
            log.warning("Idle check skipped: %s", error.detail)
            return
        allowed = {user_hash(u) for u in self.config.users}
        for item in listed:
            h = item.get("user")
            ws = self.workspaces.get(h)
            if item.get("state") != "running":
                if ws:
                    self.forget(ws)
                continue
            if allowed and h not in allowed:
                # A user removed from OT_USERS.
                if ws:
                    self.forget(ws)
                await self._gate("POST", f"/users/{h}/stop", timeout=60)
                continue
            if ws is None:
                # Running before this router started: start its idle clock now.
                ws = self.workspace(h)
                continue
            if self.config.idle_seconds > 0 and ws.active == 0 and now - ws.last_used > self.config.idle_seconds:
                async with ws.lock:
                    if ws.active == 0 and now - ws.last_used > self.config.idle_seconds:
                        log.info("Stopping idle workspace %s", ws.hash)
                        self.forget(ws)
                        await self._gate("POST", f"/users/{ws.hash}/stop", timeout=60)

    def begin(self, ws: Workspace):
        ws.active += 1
        ws.last_used = time.monotonic()

    def end(self, ws: Workspace):
        ws.active = max(0, ws.active - 1)
        ws.last_used = time.monotonic()


def _target_path(scope) -> str:
    raw = scope.get("raw_path") or scope["path"].encode()
    path = raw.decode("latin-1")
    query = scope.get("query_string", b"").decode("latin-1")
    return path + (f"?{query}" if query else "")


def create_app(config: RouterConfig, gate: httpx.AsyncClient | None = None, upstream: httpx.AsyncClient | None = None) -> FastAPI:
    router = Router(
        config,
        gate or httpx.AsyncClient(trust_env=False, cookies=_no_cookies()),
        upstream
        or httpx.AsyncClient(
            timeout=httpx.Timeout(10, read=None, write=None, pool=None), trust_env=False, cookies=_no_cookies()
        ),
    )
    # Imported here: mcp.py builds on this module's Router and GateUnavailable.
    from .mcp import McpEndpoint

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.router = router
    mcp_endpoint = McpEndpoint(router, config.mcp_file_url, config.owui_url)

    async def reap_loop():
        while True:
            await asyncio.sleep(config.reap_interval)
            try:
                await router.reap()
            except Exception:
                log.exception("Idle check failed")

    @app.on_event("startup")
    async def startup():
        app.state.reap_task = asyncio.create_task(reap_loop())
        app.state.lifecycle = AsyncExitStack()
        await app.state.lifecycle.enter_async_context(mcp_endpoint.session_manager.run())
        if config.egress_port:
            policy = egress.Policy(list(config.egress_deny))
            app.state.egress = await egress.serve(policy, config.pool, config.egress_port)

    @app.on_event("shutdown")
    async def shutdown():
        await app.state.lifecycle.aclose()

    @app.get("/router/health", include_in_schema=False)
    async def router_health():
        return {"status": "ok"}

    async def http_proxy(request: Request):
        if not router.authorized(request.headers.get("authorization")):
            return JSONResponse({"detail": "Invalid API key"}, status_code=401)
        user_id = request.headers.get("x-user-id")
        if user_id is None and request.method == "GET" and request.url.path == "/openapi.json":
            # Open WebUI discovers a shared connection's tools without a user.
            # The spec is the same for every workspace, so the gate renders it.
            try:
                return JSONResponse(await router._gate("GET", "/spec", timeout=600))
            except GateUnavailable as error:
                return JSONResponse({"detail": error.detail}, status_code=error.status)
        if not router.allowed_user(user_id):
            return JSONResponse({"detail": "Unknown user"}, status_code=403)
        if request.scope["path"].startswith(SHARE_PREFIX):
            shared = SHARE_PATH.fullmatch(request.scope["path"])
            if not shared:
                return not_shared()
            return await share_proxy(request, *shared.groups())
        ws = router.workspace(user_hash(user_id))
        router.begin(ws)
        try:
            base = await router.ready(ws)
        except GateUnavailable as error:
            router.end(ws)
            return JSONResponse({"detail": error.detail}, status_code=error.status)

        headers = [(k, v) for k, v in request.headers.items() if k.lower() not in REQUEST_DROP]
        headers.append(("authorization", f"Bearer {ws.key}"))
        has_body = "content-length" in request.headers or "transfer-encoding" in request.headers
        body = request.stream() if has_body else None
        upstream_request = router.upstream.build_request(
            request.method, base + _target_path(request.scope), headers=headers, content=body
        )
        try:
            response = await router.upstream.send(upstream_request, stream=True)
        except httpx.HTTPError as error:
            router.forget(ws)
            router.end(ws)
            log.warning("Upstream error for %s: %s", ws.hash, type(error).__name__)
            return JSONResponse({"detail": "Workspace unavailable, retry"}, status_code=502)

        async def done():
            await response.aclose()
            router.end(ws)

        out_headers = response_headers(response.headers)
        streaming = ReleasingResponse(response.aiter_raw(), status_code=response.status_code, release=done)
        streaming.raw_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in out_headers]
        return streaming

    def not_shared(status: int = 404, detail: str = "Not found"):
        return JSONResponse({"detail": detail}, status_code=status, headers={"cache-control": "no-store"})

    async def share_proxy(request: Request, owner: str, digest: str, sig: str, name: str):
        """One shared file from its owner's workspace, for any allowed user. Read-only.

        The owner controls their workspace's server, so nothing of the viewer's request
        reaches it and nothing of its response but the body reaches the viewer.
        """
        if request.method not in ("GET", "HEAD"):
            response = not_shared(405, "Shared files are read-only")
            response.headers["allow"] = "GET, HEAD"
            return response
        valid = share_name(name) == name and same_secret(sig, router.share_sig(owner, digest, name))
        if not valid or not router.share_owner(owner):
            return not_shared()
        ws = router.workspace(owner)
        router.begin(ws)
        try:
            base = await router.ready(ws)
        except GateUnavailable as error:
            router.end(ws)
            return not_shared(503, error.detail)
        target = f"{base}/files/serve{quote(f'{SHARE_ROOT}/{digest}/{name}')}"
        upstream_request = router.upstream.build_request(
            "GET",
            target,
            headers={"authorization": f"Bearer {ws.key}", "accept-encoding": "identity"},
            timeout=httpx.Timeout(10, read=30),
        )
        try:
            response = await router.upstream.send(upstream_request, stream=True)
        except httpx.HTTPError:
            router.forget(ws)
            router.end(ws)
            return not_shared(503, "Workspace unavailable, retry")
        encoded = response.headers.get("content-encoding", "identity").strip().lower() != "identity"
        if response.status_code != 200 or encoded or request.method == "HEAD":
            await response.aclose()
            router.end(ws)
            if response.status_code == 200 and not encoded:
                return Response(status_code=200, headers=share_headers(name))
            return not_shared() if response.status_code == 404 else not_shared(503, "Shared file unavailable")

        finished = False

        async def done():
            nonlocal finished
            if not finished:
                finished = True
                await response.aclose()
                router.end(ws)

        async def body():
            # Raising aborts the connection, so a cut-off file never looks complete or gets
            # cached. Starlette skips the background task then, so clean up here as well.
            sent = 0
            try:
                async for chunk in response.aiter_raw():
                    sent += len(chunk)
                    if sent > SHARE_BYTES:
                        log.warning("Shared file from %s passed %d bytes; aborted", owner, SHARE_BYTES)
                        raise ShareAborted("too large")
                    yield chunk
            except httpx.HTTPError as error:
                log.warning("Shared file from %s failed mid-transfer: %s", owner, type(error).__name__)
                raise ShareAborted(type(error).__name__) from None
            finally:
                await done()

        return ReleasingResponse(body(), status_code=200, headers=share_headers(name), release=done)

    # Both spellings, before the catch-all proxy. A Mount would redirect /mcp to /mcp/.
    app.router.routes.append(Route("/mcp", mcp_endpoint))
    app.router.routes.append(Route("/mcp/", mcp_endpoint))

    app.add_api_route(
        "/{path:path}", http_proxy, methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"], include_in_schema=False
    )

    @app.websocket("/{path:path}")
    async def ws_proxy(client: WebSocket, path: str):
        header_auth = router.authorized(client.headers.get("authorization"))
        user_id = client.headers.get("x-user-id")
        await client.accept()
        first = None
        if not header_auth:
            try:
                raw = await asyncio.wait_for(client.receive_text(), timeout=10)
                payload = json.loads(raw)
            except (asyncio.TimeoutError, ValueError, KeyError, WebSocketDisconnect, RuntimeError):
                await _close(client, 4001, "Auth timeout or invalid payload")
                return
            if not isinstance(payload, dict) or payload.get("type") != "auth" or not same_secret(payload.get("token"), config.api_key):
                await _close(client, 4001, "Invalid API key")
                return
            first = payload
        if not router.allowed_user(user_id):
            await _close(client, 4003, "Unknown user")
            return
        ws = router.workspace(user_hash(user_id))
        router.begin(ws)
        try:
            try:
                base = await router.ready(ws)
            except GateUnavailable as error:
                await _close(client, 1013, error.detail[:120])
                return
            url = base.replace("http://", "ws://", 1) + _target_path(client.scope)
            headers = [(k, v) for k, v in client.headers.items() if k.lower() not in WS_REQUEST_DROP]
            if header_auth:
                headers.append(("Authorization", f"Bearer {ws.key}"))
            try:
                upstream = await _NoRedirectConnect(
                    url, additional_headers=headers, max_size=WS_MAX_SIZE, open_timeout=15, ping_interval=None, proxy=None
                )
            except Exception as error:
                router.forget(ws)
                status = getattr(getattr(error, "response", None), "status_code", None)
                code = {401: 4001, 403: 4003, 404: 4004}.get(status, 1011)
                await _close(client, code, "Workspace connection failed")
                return
            try:
                if first is not None:
                    await upstream.send(json.dumps({**first, "token": ws.key}))
                await _relay(client, upstream, ws.key, config.api_key, rewrite_first=first is None)
            finally:
                await upstream.close()
        finally:
            router.end(ws)

    return app


async def _close(client: WebSocket, code: int, reason: str):
    try:
        await client.close(code=code, reason=reason)
    except Exception:
        pass


async def _relay(client: WebSocket, upstream, user_key_value: str, api_key: str, rewrite_first: bool):
    async def to_upstream():
        rewrite = rewrite_first
        while True:
            message = await client.receive()
            if message["type"] == "websocket.disconnect":
                return
            if message.get("text") is not None:
                text = message["text"]
                if rewrite:
                    # Header-authenticated sockets may still send an auth frame; swap its token too.
                    rewrite = False
                    try:
                        payload = json.loads(text)
                    except ValueError:
                        payload = None
                    if isinstance(payload, dict) and payload.get("type") == "auth":
                        if not same_secret(payload.get("token"), api_key):
                            return
                        text = json.dumps({**payload, "token": user_key_value})
                await upstream.send(text)
            elif message.get("bytes") is not None:
                rewrite = False
                await upstream.send(message["bytes"])

    async def to_client():
        async for message in upstream:
            if isinstance(message, bytes):
                await client.send_bytes(message)
            else:
                await client.send_text(message)

    tasks = [asyncio.create_task(to_upstream()), asyncio.create_task(to_client())]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    code = upstream.close_code or 1000
    await _close(client, 1011 if code in (1005, 1006, 1015) else code, upstream.close_reason or "")
