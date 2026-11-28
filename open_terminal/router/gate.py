"""Docker gate: the only process with Docker access.

It accepts a user hash, never a container spec, and builds every resource from
its own configuration: a fixed image and limits, a per-user internal network
with no route out and no host address, and a per-user home volume. Every object
it touches carries the managed and user labels, and it refuses anything else.
"""

import asyncio
import hashlib
import ipaddress
import json
import logging
import os
from dataclasses import dataclass

import httpx
from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .common import (
    DEFAULT_POOL,
    EGRESS_ALIAS,
    EGRESS_PORT,
    LABEL_MANAGED,
    LABEL_TEMPLATE,
    LABEL_USER,
    USER_HASH_RE,
    WORKSPACE_PORT,
    container_name,
    gate_token,
    network_name,
    same_secret,
    user_key,
    volume_name,
)

log = logging.getLogger("open_terminal.gate")

DEFAULT_IMAGE = "ghcr.io/open-webui/open-terminal:latest"
USER_UID = 1000  # the image's "user" account
PROXY = f"http://{EGRESS_ALIAS}:{EGRESS_PORT}"
# Told to the model through Open Terminal's system prompt.
NOTES = (
    "This workspace has no sudo or apt. Install Python packages with pip (they go to ~/.local) and "
    "npm packages with npm -g (prefix ~/.local). Internet access goes through an HTTP proxy that is "
    "already configured; only HTTP(S) works, and private or local network addresses are blocked. "
    "Files persist in /home/user."
)
TMPFS = {
    "/tmp": "rw,exec,nosuid,nodev,size=1g",
    "/var/tmp": "rw,exec,nosuid,nodev,size=256m",
    "/run": "rw,nosuid,nodev,size=64m",
}
SPEC_CONTAINER = "ot-spec"
SPEC_SCRIPT = "import json,sys;from open_terminal.main import app;sys.stdout.write(json.dumps(app.openapi()))"


def _size(value: str) -> int:
    value = value.strip().lower()
    units = {"k": 1 << 10, "m": 1 << 20, "g": 1 << 30}
    if value and value[-1] in units:
        return int(float(value[:-1]) * units[value[-1]])
    return int(value)


@dataclass
class GateConfig:
    api_key: str
    image: str = DEFAULT_IMAGE
    router_container: str = "open-terminal-router"
    pool: str = DEFAULT_POOL
    memory: int = 3 << 30
    nano_cpus: int = 2_000_000_000
    pids: int = 1024
    shm: int = 1 << 30
    runtime: str | None = None
    homes_dir: str | None = None
    max_workspaces: int = 20
    docker_socket: str = "/var/run/docker.sock"

    @property
    def token(self) -> str:
        return gate_token(self.api_key)

    @classmethod
    def from_env(cls, env=os.environ) -> "GateConfig":
        api_key = env.get("OT_API_KEY", "")
        if len(api_key) < 32:
            raise SystemExit("OT_API_KEY must be set (32+ characters)")
        pool = env.get("OT_SUBNET_POOL", DEFAULT_POOL)
        try:
            if ipaddress.ip_network(pool).prefixlen > 24:
                raise ValueError
        except ValueError:
            raise SystemExit("OT_SUBNET_POOL must be an IPv4 network of /24 or larger")
        return cls(
            api_key=api_key,
            image=env.get("OT_IMAGE", DEFAULT_IMAGE),
            router_container=env.get("OT_ROUTER_CONTAINER", "open-terminal-router"),
            pool=pool,
            memory=_size(env.get("OT_MEMORY", "3g")),
            nano_cpus=int(float(env.get("OT_CPUS", "2")) * 1e9),
            pids=int(env.get("OT_PIDS", "1024")),
            shm=_size(env.get("OT_SHM", "1g")),
            runtime=env.get("OT_RUNTIME") or None,
            homes_dir=env.get("OT_HOMES_DIR") or None,
            max_workspaces=int(env.get("OT_MAX_WORKSPACES", "20")),
            docker_socket=env.get("OT_DOCKER_SOCKET", "/var/run/docker.sock"),
        )


class DockerError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(f"Docker {status}: {message}")
        self.status = status
        self.message = message


class Docker:
    """The handful of Docker Engine API calls the gate makes."""

    def __init__(self, client: httpx.AsyncClient):
        self.client = client

    @classmethod
    def from_socket(cls, path: str) -> "Docker":
        transport = httpx.AsyncHTTPTransport(uds=path)
        return cls(httpx.AsyncClient(transport=transport, base_url="http://docker/v1.45", timeout=120, trust_env=False))

    async def call(self, method: str, path: str, *, ok=(200, 201, 204, 304), **kwargs):
        response = await self.client.request(method, path, **kwargs)
        if response.status_code not in ok:
            try:
                message = response.json().get("message", response.text)
            except ValueError:
                message = response.text
            raise DockerError(response.status_code, message)
        if response.status_code in (204, 304) or not response.content:
            return None
        try:
            return response.json()
        except ValueError:
            return response.text

    async def get_or_none(self, path: str, **kwargs):
        try:
            return await self.call("GET", path, **kwargs)
        except DockerError as error:
            if error.status == 404:
                return None
            raise


def template_hash(spec: dict) -> str:
    return hashlib.sha256(json.dumps(spec, sort_keys=True).encode()).hexdigest()[:16]


def stdout_of(raw: bytes, stream: int = 1) -> bytes:
    """Docker's multiplexed log stream: 8-byte frame headers, stream 1 is stdout, 2 stderr."""
    out, i = bytearray(), 0
    while i + 8 <= len(raw):
        size = int.from_bytes(raw[i + 4 : i + 8], "big")
        if raw[i] == stream:
            out += raw[i + 8 : i + 8 + size]
        i += 8 + size
    return bytes(out)


def labels_filter() -> str:
    return json.dumps({"label": [f"{LABEL_MANAGED}=1"]})


def owned(labels: dict | None, h: str) -> bool:
    labels = labels or {}
    return labels.get(LABEL_MANAGED) == "1" and labels.get(LABEL_USER) == h


def split_image(ref: str) -> tuple[str, str]:
    if "@" in ref:
        return tuple(ref.split("@", 1))
    slash, colon = ref.rfind("/"), ref.rfind(":")
    if colon > slash:
        return ref[:colon], ref[colon + 1 :]
    return ref, "latest"


class Gate:
    def __init__(self, config: GateConfig, docker: Docker):
        self.config = config
        self.docker = docker
        self.locks: dict[str, asyncio.Lock] = {}
        self._create_lock = asyncio.Lock()
        self._image_lock = asyncio.Lock()
        self._spec_lock = asyncio.Lock()
        self._spec: tuple[str, dict] | None = None

    # -- specs -------------------------------------------------------------

    def container_spec(self, h: str) -> dict:
        c = self.config
        env = [
            f"OPEN_TERMINAL_API_KEY={user_key(c.api_key, h)}",
            f"OPEN_TERMINAL_INFO={NOTES}",
            "NO_PROXY=localhost,127.0.0.1",
            "no_proxy=localhost,127.0.0.1",
            "NODE_USE_ENV_PROXY=1",
            "NPM_CONFIG_PREFIX=/home/user/.local",
            *(f"{name}={PROXY}" for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")),
        ]
        host = {
            "Mounts": [{"Type": "volume", "Source": volume_name(h), "Target": "/home/user"}],
            "NetworkMode": network_name(h),
            "Init": True,
            "Memory": c.memory,
            "MemorySwap": c.memory,
            "NanoCpus": c.nano_cpus,
            "PidsLimit": c.pids,
            "ShmSize": c.shm,
            "CapDrop": ["ALL"],
            "SecurityOpt": ["no-new-privileges:true"],
            "Privileged": False,
            "ReadonlyRootfs": True,
            "Tmpfs": TMPFS,
            "RestartPolicy": {"Name": "no"},
            "LogConfig": {"Type": "json-file", "Config": {"max-size": "10m", "max-file": "2"}},
        }
        if c.runtime:
            host["Runtime"] = c.runtime
        return {
            "Image": c.image,
            "Hostname": "workspace",
            "User": f"{USER_UID}:{USER_UID}",
            # Bypass the image's entrypoint: it relies on sudo and a setcap'd interpreter.
            "Entrypoint": ["python3", "-m", "open_terminal"],
            "Cmd": ["run"],
            "WorkingDir": "/home/user",
            "Env": env,
            "HostConfig": host,
        }

    def spec_render_spec(self) -> dict:
        """The workspace template, minus home and network, printing its OpenAPI spec.
        The app refuses to load without a key; this one never serves anything."""
        spec = self.container_spec("0" * 16)
        spec["Env"] = [
            "OPEN_TERMINAL_API_KEY=spec-render-only" if e.startswith("OPEN_TERMINAL_API_KEY=") else e for e in spec["Env"]
        ]
        spec["Entrypoint"] = ["python3", "-c", SPEC_SCRIPT]
        spec["Cmd"] = []
        spec["WorkingDir"] = "/tmp"
        host = spec["HostConfig"]
        host["Mounts"] = []
        host["NetworkMode"] = "none"
        return spec

    def network_spec(self, h: str, subnet: ipaddress.IPv4Network) -> dict:
        return {
            "Name": network_name(h),
            "Driver": "bridge",
            "Internal": True,
            "EnableIPv6": False,
            "CheckDuplicate": True,
            "IPAM": {"Config": [{"Subnet": str(subnet), "Gateway": str(subnet[1])}]},
            # No address on the host side of the bridge, so the host is not on the segment.
            "Options": {"com.docker.network.bridge.inhibit_ipv4": "true"},
            "Labels": {LABEL_MANAGED: "1", LABEL_USER: h},
        }

    def network_matches(self, network: dict, h: str) -> bool:
        if not owned(network.get("Labels"), h) or not network.get("Internal") or network.get("EnableIPv6"):
            return False
        if (network.get("Options") or {}).get("com.docker.network.bridge.inhibit_ipv4") != "true":
            return False
        configs = (network.get("IPAM") or {}).get("Config") or []
        try:
            pool = ipaddress.ip_network(self.config.pool)
            return bool(configs) and all(ipaddress.ip_network(c.get("Subnet", "")).subnet_of(pool) for c in configs)
        except ValueError:
            return False

    # -- resources ---------------------------------------------------------

    async def ensure_image(self):
        async with self._image_lock:
            if await self.docker.get_or_none(f"/images/{self.config.image}/json") is not None:
                return
            name, tag = split_image(self.config.image)
            log.info("Pulling %s", self.config.image)
            # The pull streams progress; errors arrive as JSON lines with "error".
            async with self.docker.client.stream(
                "POST", "/images/create", params={"fromImage": name, "tag": tag}, timeout=3600
            ) as response:
                body = (await response.aread()).decode(errors="replace")
            if response.status_code != 200 or '"error"' in body:
                log.error("Image pull failed: %s", body[-500:])
                raise HTTPException(503, "Workspace image pull failed")

    async def ensure_network(self, h: str) -> dict:
        name = network_name(h)
        existing = await self.docker.get_or_none(f"/networks/{name}")
        if existing:
            if not self.network_matches(existing, h):
                raise HTTPException(409, "Network exists with unexpected settings")
            return existing
        networks = await self.docker.call("GET", "/networks", params={"filters": labels_filter()})
        used = set()
        for network in networks or []:
            for config in (network.get("IPAM") or {}).get("Config") or []:
                try:
                    used.add(ipaddress.ip_network(config.get("Subnet", "")))
                except ValueError:
                    pass
        for subnet in ipaddress.ip_network(self.config.pool).subnets(new_prefix=28):
            if subnet in used:
                continue
            try:
                await self.docker.call("POST", "/networks/create", json=self.network_spec(h, subnet))
            except DockerError as error:
                if "overlap" in error.message.lower():  # someone else's network uses it
                    continue
                raise
            return await self.docker.call("GET", f"/networks/{name}")
        raise HTTPException(503, "No free workspace subnets")

    async def ensure_volume(self, h: str):
        name = volume_name(h)
        device = f"{self.config.homes_dir.rstrip('/')}/{h}" if self.config.homes_dir else None
        existing = await self.docker.get_or_none(f"/volumes/{name}")
        if existing:
            opts = existing.get("Options") or {}
            if not owned(existing.get("Labels"), h) or opts.get("device") != device:
                raise HTTPException(409, "Volume exists with unexpected settings")
            return
        body = {"Name": name, "Driver": "local", "Labels": {LABEL_MANAGED: "1", LABEL_USER: h}}
        if device:
            # Optional: homes on admin-provided storage, e.g. fixed-size filesystems.
            body["DriverOpts"] = {"type": "none", "o": "bind", "device": device}
        await self.docker.call("POST", "/volumes/create", json=body)

    async def attach_router(self, h: str, network: dict):
        router = await self.docker.get_or_none(f"/containers/{self.config.router_container}/json")
        if not router:
            raise HTTPException(503, "Router container not found")
        if network_name(h) in (router.get("NetworkSettings") or {}).get("Networks", {}):
            return
        await self.docker.call(
            "POST",
            f"/networks/{network_name(h)}/connect",
            json={"Container": router["Id"], "EndpointConfig": {"Aliases": [EGRESS_ALIAS]}},
        )

    async def ensure_container(self, h: str) -> dict:
        spec = self.container_spec(h)
        digest = template_hash(spec)
        name = container_name(h)
        info = await self.docker.get_or_none(f"/containers/{name}/json")
        if info:
            labels = info.get("Config", {}).get("Labels") or {}
            if not owned(labels, h):
                raise HTTPException(409, "Container name is taken by an unmanaged container")
            if labels.get(LABEL_TEMPLATE) == digest:
                return info
            log.info("Recreating %s for a new template", name)
            await self.docker.call("DELETE", f"/containers/{name}", params={"force": "true"})
        async with self._create_lock:
            if len(await self.list()) >= self.config.max_workspaces:
                raise HTTPException(429, "Workspace limit reached")
            body = {**spec, "Labels": {LABEL_MANAGED: "1", LABEL_USER: h, LABEL_TEMPLATE: digest}}
            await self.docker.call("POST", "/containers/create", params={"name": name}, json=body)
        return await self.docker.call("GET", f"/containers/{name}/json")

    # -- operations --------------------------------------------------------

    def lock(self, h: str) -> asyncio.Lock:
        return self.locks.setdefault(h, asyncio.Lock())

    async def ensure(self, h: str) -> dict:
        async with self.lock(h):
            await self.ensure_image()
            network = await self.ensure_network(h)
            await self.ensure_volume(h)
            await self.attach_router(h, network)
            info = await self.ensure_container(h)
            if not info.get("State", {}).get("Running"):
                await self.docker.call("POST", f"/containers/{container_name(h)}/start")
            gateway = network["IPAM"]["Config"][0].get("Gateway") or str(
                ipaddress.ip_network(network["IPAM"]["Config"][0]["Subnet"])[1]
            )
            return {"host": container_name(h), "port": WORKSPACE_PORT, "gateway": gateway}

    async def stop(self, h: str):
        async with self.lock(h):
            info = await self.docker.get_or_none(f"/containers/{container_name(h)}/json")
            if info and owned(info.get("Config", {}).get("Labels"), h) and info.get("State", {}).get("Running"):
                await self.docker.call("POST", f"/containers/{container_name(h)}/stop", params={"t": "10"})

    async def spec(self) -> dict:
        """The workspaces' OpenAPI spec. It depends only on the template, so it is
        rendered once per template and served without starting anyone's workspace."""
        spec = self.spec_render_spec()
        digest = template_hash(spec)
        async with self._spec_lock:
            if self._spec and self._spec[0] == digest:
                return self._spec[1]
            await self.ensure_image()
            info = await self.docker.get_or_none(f"/containers/{SPEC_CONTAINER}/json")
            if info:
                if (info.get("Config", {}).get("Labels") or {}).get(LABEL_MANAGED) != "1":
                    raise HTTPException(409, "Container name is taken by an unmanaged container")
                await self.docker.call("DELETE", f"/containers/{SPEC_CONTAINER}", params={"force": "true"})
            body = {**spec, "Labels": {LABEL_MANAGED: "1", LABEL_TEMPLATE: digest}}
            await self.docker.call("POST", "/containers/create", params={"name": SPEC_CONTAINER}, json=body)
            try:
                await self.docker.call("POST", f"/containers/{SPEC_CONTAINER}/start")
                result = await self.docker.call("POST", f"/containers/{SPEC_CONTAINER}/wait", timeout=120)
                logs = await self.docker.client.get(
                    f"/containers/{SPEC_CONTAINER}/logs", params={"stdout": "1", "stderr": "1"}
                )
            finally:
                await self.docker.call("DELETE", f"/containers/{SPEC_CONTAINER}", params={"force": "true"})
            try:
                if (result or {}).get("StatusCode") != 0:
                    raise ValueError("exit status")
                rendered = json.loads(stdout_of(logs.content))
            except ValueError:
                stderr = stdout_of(logs.content, stream=2).decode(errors="replace")[-500:]
                log.error("Rendering the workspace spec failed (%s): %s", (result or {}).get("StatusCode"), stderr)
                raise HTTPException(503, "Could not read the workspace API spec")
            self._spec = (digest, rendered)
            return rendered

    async def list(self) -> list[dict]:
        containers = await self.docker.call("GET", "/containers/json", params={"all": "true", "filters": labels_filter()})
        return [
            {"user": (c.get("Labels") or {}).get(LABEL_USER), "state": c.get("State")}
            for c in containers or []
            if USER_HASH_RE.fullmatch((c.get("Labels") or {}).get(LABEL_USER, ""))
        ]


def create_app(config: GateConfig, docker: Docker | None = None) -> FastAPI:
    gate = Gate(config, docker or Docker.from_socket(config.docker_socket))
    bearer = HTTPBearer(auto_error=False)
    token = config.token

    async def authorized(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)):
        if not credentials or not same_secret(credentials.credentials, token):
            raise HTTPException(401, "Invalid gate token")

    def checked(h: str) -> str:
        if not USER_HASH_RE.fullmatch(h):
            raise HTTPException(400, "Invalid user")
        return h

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.gate = gate

    async def prepull():
        try:
            await gate.spec()  # pulls the image too
        except Exception:
            log.exception("Pre-pull failed; will retry on first use")

    @app.on_event("startup")
    async def startup():
        # A multi-GB first pull should not happen inside someone's request.
        app.state.prepull = asyncio.create_task(prepull())

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    @app.post("/users/{h}/ensure", dependencies=[Depends(authorized)])
    async def ensure(h: str):
        try:
            return await gate.ensure(checked(h))
        except DockerError as error:
            log.error("ensure %s failed: %s", h, error)
            raise HTTPException(502, "Docker operation failed")

    @app.post("/users/{h}/stop", dependencies=[Depends(authorized)])
    async def stop(h: str):
        try:
            await gate.stop(checked(h))
        except DockerError as error:
            log.error("stop %s failed: %s", h, error)
            raise HTTPException(502, "Docker operation failed")
        return {"status": True}

    @app.get("/spec", dependencies=[Depends(authorized)])
    async def spec():
        try:
            return await gate.spec()
        except DockerError as error:
            log.error("spec failed: %s", error)
            raise HTTPException(502, "Docker operation failed")

    @app.get("/users", dependencies=[Depends(authorized)])
    async def users():
        return await gate.list()

    return app
