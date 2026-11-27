"""Docker gate: the only process with Docker access.

It accepts a user hash (never a container spec) and builds every resource from
its own environment: a fixed image, fixed limits, a per-user bridge network
with a fixed name pattern, and a per-user home volume. Every object it touches
carries the managed label, and it refuses to act on anything else.
"""

import asyncio
import hashlib
import json
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .common import (
    LABEL_MANAGED,
    LABEL_SLOT,
    LABEL_TEMPLATE,
    LABEL_USER,
    USER_HASH_RE,
    USER_KEY_RE,
    bridge_name,
    container_name,
    network_name,
    same_secret,
    volume_name,
)

log = logging.getLogger("open_terminal.gate")

USER_UID = 1000  # the image's "user" account
CONTAINER_PORT = 8000
# Every default capability the image does not need is dropped. Kept: what sudo,
# package installs and the image's setcap'd server binary use.
CAP_ADD = ["CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID", "NET_BIND_SERVICE", "AUDIT_WRITE"]


def _size(value: str) -> int:
    value = value.strip().lower()
    units = {"k": 1 << 10, "m": 1 << 20, "g": 1 << 30}
    if value and value[-1] in units:
        return int(float(value[:-1]) * units[value[-1]])
    return int(value)


@dataclass
class GateConfig:
    token: str
    image: str
    router_container: str = "open-terminal-router"
    homes_dir: str = "/srv/ssd-apps/open-terminal/homes"
    subnet_prefix: str = "10.231"
    memory: int = 3 << 30
    nano_cpus: int = 2_000_000_000
    pids: int = 1024
    shm: int = 1 << 30
    dns: list[str] = field(default_factory=lambda: ["1.1.1.1", "9.9.9.9"])
    isolation_marker: str = "/run/open-terminal-isolation/active"
    home_limit: int = 20 << 30
    rootfs_limit: int = 10 << 30
    quota_interval: float = 600
    docker_socket: str = "/var/run/docker.sock"
    pull: bool = True

    @classmethod
    def from_env(cls, env=os.environ) -> "GateConfig":
        token = env.get("OT_GATE_TOKEN", "")
        image = env.get("OT_GATE_IMAGE", "")
        if len(token) < 32:
            raise SystemExit("OT_GATE_TOKEN must be set (32+ characters)")
        if not image:
            raise SystemExit("OT_GATE_IMAGE must be set")
        prefix = env.get("OT_GATE_SUBNET_PREFIX", "10.231")
        parts = prefix.split(".")
        if len(parts) != 2 or not all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
            raise SystemExit("OT_GATE_SUBNET_PREFIX must look like 10.231")
        return cls(
            token=token,
            image=image,
            router_container=env.get("OT_GATE_ROUTER_CONTAINER", "open-terminal-router"),
            homes_dir=env.get("OT_GATE_HOMES_DIR", "/srv/ssd-apps/open-terminal/homes"),
            subnet_prefix=prefix,
            memory=_size(env.get("OT_GATE_MEMORY", "3g")),
            nano_cpus=int(float(env.get("OT_GATE_CPUS", "2")) * 1e9),
            pids=int(env.get("OT_GATE_PIDS", "1024")),
            shm=_size(env.get("OT_GATE_SHM", "1g")),
            dns=[d.strip() for d in env.get("OT_GATE_DNS", "1.1.1.1,9.9.9.9").split(",") if d.strip()],
            isolation_marker=env.get("OT_GATE_ISOLATION_MARKER", "/run/open-terminal-isolation/active"),
            home_limit=_size(env.get("OT_GATE_HOME_LIMIT", "20g")),
            rootfs_limit=_size(env.get("OT_GATE_ROOTFS_LIMIT", "10g")),
            quota_interval=float(env.get("OT_GATE_QUOTA_INTERVAL", "600")),
            docker_socket=env.get("OT_GATE_DOCKER_SOCKET", "/var/run/docker.sock"),
            pull=env.get("OT_GATE_PULL", "true").lower() in ("1", "true", "yes"),
        )


class DockerError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(f"Docker {status}: {message}")
        self.status = status


class Docker:
    """The handful of Docker Engine API calls the gate makes."""

    def __init__(self, client: httpx.AsyncClient):
        self.client = client

    @classmethod
    def from_socket(cls, path: str) -> "Docker":
        transport = httpx.AsyncHTTPTransport(uds=path)
        return cls(httpx.AsyncClient(transport=transport, base_url="http://docker/v1.45", timeout=120))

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


def labels_filter(**extra) -> str:
    labels = [f"{LABEL_MANAGED}=1"] + [f"{k}={v}" for k, v in extra.items()]
    return json.dumps({"label": labels})


def split_image(ref: str) -> tuple[str, str]:
    if "@" in ref:
        name, digest = ref.split("@", 1)
        return name, digest
    slash = ref.rfind("/")
    colon = ref.rfind(":")
    if colon > slash:
        return ref[:colon], ref[colon + 1 :]
    return ref, "latest"


class Gate:
    def __init__(self, config: GateConfig, docker: Docker):
        self.config = config
        self.docker = docker
        self.locks: dict[str, asyncio.Lock] = {}
        self.over_quota: dict[str, str] = {}
        self._slot_lock = asyncio.Lock()

    # -- specs -------------------------------------------------------------

    def container_spec(self, h: str, key: str) -> dict:
        c = self.config
        return {
            "Image": c.image,
            "Hostname": "workspace",
            "Env": [f"OPEN_TERMINAL_API_KEY={key}"],
            "ExposedPorts": {f"{CONTAINER_PORT}/tcp": {}},
            "HostConfig": {
                "Mounts": [{"Type": "volume", "Source": volume_name(h), "Target": "/home/user"}],
                "NetworkMode": network_name(h),
                "Memory": c.memory,
                "MemorySwap": c.memory,
                "NanoCpus": c.nano_cpus,
                "PidsLimit": c.pids,
                "ShmSize": c.shm,
                "CapDrop": ["ALL"],
                "CapAdd": CAP_ADD,
                "Privileged": False,
                "Dns": c.dns,
                "RestartPolicy": {"Name": "no"},
                "LogConfig": {"Type": "json-file", "Config": {"max-size": "10m", "max-file": "2"}},
                "PublishAllPorts": False,
            },
        }

    def network_spec(self, h: str, slot: int) -> dict:
        prefix = self.config.subnet_prefix
        return {
            "Name": network_name(h),
            "Driver": "bridge",
            "Internal": False,
            "EnableIPv6": False,
            "CheckDuplicate": True,
            "IPAM": {"Config": [{"Subnet": f"{prefix}.{slot}.0/24", "Gateway": f"{prefix}.{slot}.1"}]},
            "Options": {"com.docker.network.bridge.name": bridge_name(h)},
            "Labels": {LABEL_MANAGED: "1", LABEL_USER: h, LABEL_SLOT: str(slot)},
        }

    # -- checks ------------------------------------------------------------

    def isolation_active(self) -> bool:
        return Path(self.config.isolation_marker).is_file()

    def home_path(self, h: str) -> Path:
        return Path(self.config.homes_dir) / h

    def home_usage(self, h: str) -> int:
        total = 0
        for root, dirs, files in os.walk(self.home_path(h)):
            for name in files + dirs:
                try:
                    total += os.lstat(os.path.join(root, name)).st_blocks * 512
                except OSError:
                    pass
        return total

    async def quota_problem(self, h: str) -> str | None:
        usage = await asyncio.to_thread(self.home_usage, h)
        if usage > self.config.home_limit:
            return f"home uses {usage >> 20} MiB, limit {self.config.home_limit >> 20} MiB"
        info = await self.docker.get_or_none(f"/containers/{container_name(h)}/json", params={"size": "true"})
        if info and (info.get("SizeRw") or 0) > self.config.rootfs_limit:
            return f"container writes {info['SizeRw'] >> 20} MiB, limit {self.config.rootfs_limit >> 20} MiB"
        return None

    # -- resources ---------------------------------------------------------

    async def ensure_image(self):
        if await self.docker.get_or_none(f"/images/{self.config.image}/json") is not None:
            return
        if not self.config.pull:
            raise HTTPException(503, "Workspace image is not present")
        name, tag = split_image(self.config.image)
        # The pull streams progress; errors arrive as JSON lines with "error".
        async with self.docker.client.stream(
            "POST", "/images/create", params={"fromImage": name, "tag": tag}, timeout=1800
        ) as response:
            body = (await response.aread()).decode(errors="replace")
        if response.status_code != 200 or '"error"' in body:
            log.error("Image pull failed: %s", body[-500:])
            raise HTTPException(503, "Workspace image pull failed")

    async def ensure_network(self, h: str) -> str:
        name = network_name(h)
        existing = await self.docker.get_or_none(f"/networks/{name}")
        if existing:
            if (existing.get("Labels") or {}).get(LABEL_USER) != h:
                raise HTTPException(409, "Network name is taken by an unmanaged network")
            return name
        async with self._slot_lock:
            networks = await self.docker.call("GET", "/networks", params={"filters": labels_filter()})
            used = {int((n.get("Labels") or {}).get(LABEL_SLOT, 0)) for n in networks or []}
            slot = next((s for s in range(2, 255) if s not in used), None)
            if slot is None:
                raise HTTPException(503, "No free workspace subnets")
            await self.docker.call("POST", "/networks/create", json=self.network_spec(h, slot))
        return name

    async def ensure_volume(self, h: str):
        name = volume_name(h)
        existing = await self.docker.get_or_none(f"/volumes/{name}")
        if existing:
            if (existing.get("Labels") or {}).get(LABEL_USER) != h:
                raise HTTPException(409, "Volume name is taken by an unmanaged volume")
            return
        path = self.home_path(h)
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chown(path, USER_UID, USER_UID)
        await self.docker.call(
            "POST",
            "/volumes/create",
            json={
                "Name": name,
                "Driver": "local",
                "DriverOpts": {"type": "none", "o": "bind", "device": str(path)},
                "Labels": {LABEL_MANAGED: "1", LABEL_USER: h},
            },
        )

    async def attach_router(self, h: str):
        name = network_name(h)
        network = await self.docker.call("GET", f"/networks/{name}")
        if (network.get("Labels") or {}).get(LABEL_MANAGED) != "1":
            raise HTTPException(409, "Refusing to attach to an unmanaged network")
        router = await self.docker.get_or_none(f"/containers/{self.config.router_container}/json")
        if not router:
            raise HTTPException(503, "Router container not found")
        if name in (router.get("NetworkSettings") or {}).get("Networks", {}):
            return
        await self.docker.call("POST", f"/networks/{name}/connect", json={"Container": router["Id"]})

    async def ensure_container(self, h: str, key: str) -> dict:
        spec = self.container_spec(h, key)
        digest = template_hash(spec)
        name = container_name(h)
        info = await self.docker.get_or_none(f"/containers/{name}/json")
        if info:
            labels = info.get("Config", {}).get("Labels") or {}
            if labels.get(LABEL_MANAGED) != "1" or labels.get(LABEL_USER) != h:
                raise HTTPException(409, "Container name is taken by an unmanaged container")
            if labels.get(LABEL_TEMPLATE) != digest:
                log.info("Recreating %s for a new template", name)
                await self.docker.call("DELETE", f"/containers/{name}", params={"force": "true"})
                info = None
        if not info:
            body = {**spec, "Labels": {LABEL_MANAGED: "1", LABEL_USER: h, LABEL_TEMPLATE: digest}}
            await self.docker.call("POST", "/containers/create", params={"name": name}, json=body)
            info = await self.docker.call("GET", f"/containers/{name}/json")
        return info

    # -- operations --------------------------------------------------------

    def lock(self, h: str) -> asyncio.Lock:
        return self.locks.setdefault(h, asyncio.Lock())

    async def ensure(self, h: str, key: str) -> dict:
        if not self.isolation_active():
            raise HTTPException(503, "Host isolation rules are not active")
        async with self.lock(h):
            if h in self.over_quota:
                problem = await self.quota_problem(h)
                if problem:
                    raise HTTPException(507, f"Workspace over quota: {problem}")
                self.over_quota.pop(h, None)
            await self.ensure_image()
            await self.ensure_network(h)
            await self.ensure_volume(h)
            await self.attach_router(h)
            info = await self.ensure_container(h, key)
            if not info.get("State", {}).get("Running"):
                await self.docker.call("POST", f"/containers/{container_name(h)}/start")
            return {"host": container_name(h), "port": CONTAINER_PORT}

    async def stop(self, h: str):
        async with self.lock(h):
            info = await self.docker.get_or_none(f"/containers/{container_name(h)}/json")
            if not info or (info.get("Config", {}).get("Labels") or {}).get(LABEL_USER) != h:
                return
            if info.get("State", {}).get("Running"):
                await self.docker.call("POST", f"/containers/{container_name(h)}/stop", params={"t": "10"})

    async def list(self) -> list[dict]:
        containers = await self.docker.call(
            "GET", "/containers/json", params={"all": "true", "filters": labels_filter()}
        )
        return [
            {"user": (c.get("Labels") or {}).get(LABEL_USER), "state": c.get("State")}
            for c in containers or []
            if USER_HASH_RE.fullmatch((c.get("Labels") or {}).get(LABEL_USER, ""))
        ]

    async def attach_all(self):
        networks = await self.docker.call("GET", "/networks", params={"filters": labels_filter()})
        for network in networks or []:
            h = (network.get("Labels") or {}).get(LABEL_USER, "")
            if USER_HASH_RE.fullmatch(h):
                await self.attach_router(h)

    async def enforce_quotas(self):
        for item in await self.list():
            h = item["user"]
            problem = await self.quota_problem(h)
            if problem:
                log.warning("Stopping %s: %s", h, problem)
                self.over_quota[h] = problem
                await self.stop(h)


def create_app(config: GateConfig, docker: Docker | None = None) -> FastAPI:
    gate = Gate(config, docker or Docker.from_socket(config.docker_socket))
    bearer = HTTPBearer(auto_error=False)

    async def authorized(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)):
        if not credentials or not same_secret(credentials.credentials, config.token):
            raise HTTPException(401, "Invalid gate token")

    def checked(h: str) -> str:
        if not USER_HASH_RE.fullmatch(h):
            raise HTTPException(400, "Invalid user")
        return h

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.gate = gate

    async def quota_loop():
        while True:
            await asyncio.sleep(config.quota_interval)
            try:
                await gate.enforce_quotas()
            except Exception:
                log.exception("Quota check failed")

    @app.on_event("startup")
    async def startup():
        app.state.quota_task = asyncio.create_task(quota_loop())

    @app.get("/health")
    async def health():
        return {"status": "ok", "isolation": gate.isolation_active()}

    @app.post("/users/{h}/ensure", dependencies=[Depends(authorized)])
    async def ensure(h: str, request: Request):
        try:
            body = await request.json()
        except ValueError:
            body = None
        key = body.get("key") if isinstance(body, dict) else None
        if not isinstance(key, str) or not USER_KEY_RE.fullmatch(key):
            raise HTTPException(400, "Invalid key")
        try:
            return await gate.ensure(checked(h), key)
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

    @app.get("/users", dependencies=[Depends(authorized)])
    async def users():
        return await gate.list()

    @app.post("/attach", dependencies=[Depends(authorized)])
    async def attach():
        await gate.attach_all()
        return {"status": True}

    return app
