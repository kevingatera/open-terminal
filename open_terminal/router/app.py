"""Router: Open WebUI talks to this as one Machine; each user lands in their own container."""

import asyncio
import json
import logging
import os
import time
from dataclasses import dataclass, field
from http.cookiejar import CookieJar, DefaultCookiePolicy

import httpx
from websockets.asyncio.client import connect as ws_connect
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse, StreamingResponse
from starlette.background import BackgroundTask

from .common import container_name, same_secret, user_hash, user_key, valid_user_id

log = logging.getLogger("open_terminal.router")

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
WORKSPACE_PORT = 8000
# Open WebUI serves these responses on its own origin. A CSP sandbox without
# allow-same-origin gives workspace HTML (and SVG) an opaque origin, so it cannot
# read Open WebUI's stored session token. Browsers enforce every CSP header, so a
# workspace cannot loosen this by sending its own.
SANDBOX_CSP = "sandbox allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox allow-modals allow-downloads"
PASSIVE_TYPES = ("application/pdf", "image/png", "image/jpeg", "image/gif", "image/webp", "image/avif")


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
    secret: str
    users: frozenset[str]
    gate_url: str
    gate_token: str
    idle_seconds: float = 1800
    start_timeout: float = 180
    reap_interval: float = 60

    @classmethod
    def from_env(cls, env=os.environ) -> "RouterConfig":
        api_key = env.get("OT_ROUTER_API_KEY", "")
        secret = env.get("OT_ROUTER_SECRET", "")
        gate_token = env.get("OT_GATE_TOKEN", "")
        for name, value in (("OT_ROUTER_API_KEY", api_key), ("OT_ROUTER_SECRET", secret), ("OT_GATE_TOKEN", gate_token)):
            if len(value) < 32:
                raise SystemExit(f"{name} must be set (32+ characters)")
        if len({api_key, secret, gate_token}) != 3:
            raise SystemExit("OT_ROUTER_API_KEY, OT_ROUTER_SECRET and OT_GATE_TOKEN must differ")
        users = frozenset(u.strip() for u in env.get("OT_ROUTER_USERS", "").split(",") if u.strip())
        bad = [u for u in users if not valid_user_id(u)]
        if bad or not users:
            raise SystemExit("OT_ROUTER_USERS must list the allowed Open WebUI user ids")
        return cls(
            api_key=api_key,
            secret=secret,
            users=users,
            gate_url=env.get("OT_ROUTER_GATE_URL", "http://open-terminal-gate:8080").rstrip("/"),
            gate_token=gate_token,
            idle_seconds=float(env.get("OT_ROUTER_IDLE_MINUTES", "30")) * 60,
            start_timeout=float(env.get("OT_ROUTER_START_TIMEOUT", "180")),
            reap_interval=float(env.get("OT_ROUTER_REAP_INTERVAL", "60")),
        )


@dataclass
class Workspace:
    user_id: str
    hash: str
    key: str
    base: str | None = None
    active: int = 0
    last_used: float = field(default_factory=time.monotonic)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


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

    def authorized(self, value: str | None) -> bool:
        if not value or not value.lower().startswith("bearer "):
            return False
        return same_secret(value[7:].strip(), self.config.api_key)

    def allowed_user(self, user_id: str | None) -> bool:
        return valid_user_id(user_id) and user_id in self.config.users

    def workspace(self, user_id: str) -> Workspace:
        ws = self.workspaces.get(user_id)
        if ws is None:
            ws = Workspace(user_id, user_hash(user_id), user_key(self.config.secret, user_id))
            self.workspaces[user_id] = ws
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
            await self._gate("POST", f"/users/{ws.hash}/ensure", timeout=1900)
            # The address comes from the user's own hash, never from a response.
            base = self.workspace_url(ws.hash)
            deadline = time.monotonic() + self.config.start_timeout
            while True:
                try:
                    response = await self.upstream.get(f"{base}/health", timeout=5)
                    if response.status_code == 200:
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
        by_hash = {ws.hash: ws for ws in self.workspaces.values()}
        for item in listed:
            if item.get("state") != "running":
                ws = by_hash.get(item.get("user"))
                if ws:
                    self.forget(ws)
                continue
            ws = by_hash.get(item.get("user"))
            if ws is None:
                # Running before this router started, or a user removed from the list.
                user = next((u for u in self.config.users if user_hash(u) == item.get("user")), None)
                if user is None:
                    await self._gate("POST", f"/users/{item['user']}/stop", timeout=60)
                    continue
                ws = self.workspace(user)
                ws.last_used = now
                continue
            if ws.active == 0 and now - ws.last_used > self.config.idle_seconds:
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
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.router = router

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

    @app.get("/router/health", include_in_schema=False)
    async def router_health():
        return {"status": "ok"}

    async def http_proxy(request: Request):
        if not router.authorized(request.headers.get("authorization")):
            return JSONResponse({"detail": "Invalid API key"}, status_code=401)
        user_id = request.headers.get("x-user-id")
        if not router.allowed_user(user_id):
            return JSONResponse({"detail": "Unknown user"}, status_code=403)
        ws = router.workspace(user_id)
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
        streaming = StreamingResponse(response.aiter_raw(), status_code=response.status_code, background=BackgroundTask(done))
        streaming.raw_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in out_headers]
        return streaming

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
        ws = router.workspace(user_id)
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
