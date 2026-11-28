"""Egress proxy: workspaces reach the internet only through here.

Workspace networks are internal (no route out, no host address), so this HTTP
CONNECT / plain-HTTP proxy in the router is their only way out. It resolves the
destination itself, refuses unless every address is public IPv4 and not denied,
and connects to the checked address, so DNS rebinding cannot redirect it.
"""

import asyncio
import ipaddress
import logging
import socket
import time
from urllib.parse import urlsplit

import httpx

log = logging.getLogger("open_terminal.egress")

FORBIDDEN = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"


class Policy:
    """Which destinations are allowed. `deny` holds CIDRs and hostnames."""

    def __init__(self, deny: list[str] | None = None, block_own_public_ip: bool = True):
        self.networks = []
        self.hostnames = []
        for item in deny or []:
            try:
                self.networks.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                self.hostnames.append(item)
        self.block_own_public_ip = block_own_public_ip
        self.extra: set[ipaddress.IPv4Address] = set()  # resolved hostnames and our own public address
        self.refreshed = 0.0

    def allowed(self, ip: str) -> bool:
        address = ipaddress.ip_address(ip)
        return (
            address.version == 4
            and address.is_global
            and not address.is_multicast
            and address not in self.extra
            and not any(address in n for n in self.networks)
        )

    async def refresh(self):
        """Resolve deny hostnames and learn the host's public address (hairpin NAT)."""
        extra = set()
        loop = asyncio.get_running_loop()
        for name in self.hostnames:
            try:
                for info in await loop.getaddrinfo(name, None, family=socket.AF_INET):
                    extra.add(ipaddress.ip_address(info[4][0]))
            except OSError:
                log.warning("Could not resolve egress deny host %s", name)
        if self.block_own_public_ip:
            try:
                async with httpx.AsyncClient(timeout=5, trust_env=False) as client:
                    text = (await client.get("https://1.1.1.1/cdn-cgi/trace")).text
                extra.add(ipaddress.ip_address(next(l[3:] for l in text.splitlines() if l.startswith("ip="))))
            except Exception:
                log.warning("Could not learn this host's public address")
                extra |= {a for a in self.extra}  # keep what we knew
        self.extra = extra
        self.refreshed = time.monotonic()


async def resolve(host: str, port: int, policy: Policy) -> str:
    infos = await asyncio.get_running_loop().getaddrinfo(host, port, family=socket.AF_INET, type=socket.SOCK_STREAM)
    addresses = [info[4][0] for info in infos]
    # Every answer must pass, so mixed public/private records cannot slip through.
    if not addresses or not all(policy.allowed(a) for a in addresses):
        raise PermissionError(host)
    return addresses[0]


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    finally:
        writer.close()


def parse_request(head: bytes) -> tuple[str, int, bytes | None]:
    """(host, port, first bytes to send upstream; None for CONNECT)."""
    lines = head.split(b"\r\n")
    method, target, _ = lines[0].decode("latin-1").split(" ", 2)
    if method == "CONNECT":
        host, sep, port = target.rpartition(":")
        if not sep or not port.isdigit():
            raise ValueError(target)
        return host, int(port), None
    url = urlsplit(target)
    if url.scheme != "http" or not url.hostname:
        raise ValueError(target)
    keep = [l for l in lines[1:] if l and not l.lower().startswith((b"proxy-", b"connection:"))]
    path = (url.path or "/") + (f"?{url.query}" if url.query else "")
    # One request per connection, so a reused connection cannot reach another host.
    first = b"\r\n".join([f"{method} {path} HTTP/1.1".encode("latin-1"), *keep, b"Connection: close", b"", b""])
    return url.hostname, url.port or 80, first


def make_handler(policy: Policy, allowed_peers: ipaddress.IPv4Network):
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        peer = writer.get_extra_info("peername")
        try:
            if not peer or ipaddress.ip_address(peer[0]) not in allowed_peers:
                writer.close()
                return
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 15)
            host, port, first = parse_request(head)
            ip = await resolve(host.strip("[]"), port, policy)
            up_reader, up_writer = await asyncio.wait_for(asyncio.open_connection(ip, port), 15)
        except Exception as error:
            log.info("Egress refused for %s: %s", peer and peer[0], type(error).__name__)
            try:
                writer.write(FORBIDDEN)
                await writer.drain()
            except Exception:
                pass
            writer.close()
            return
        if first is None:
            writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        else:
            up_writer.write(first)
        await asyncio.gather(_pipe(reader, up_writer), _pipe(up_reader, writer), return_exceptions=True)

    return handle


async def serve(policy: Policy, allowed_peers: str, port: int, refresh_seconds: float = 900):
    server = await asyncio.start_server(make_handler(policy, ipaddress.ip_network(allowed_peers)), "0.0.0.0", port)

    async def refresher():
        while True:
            try:
                await policy.refresh()
            except Exception:
                log.exception("Egress policy refresh failed")
            await asyncio.sleep(refresh_seconds)

    return server, asyncio.create_task(refresher())
