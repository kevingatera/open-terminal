import asyncio
import ipaddress

import pytest

from open_terminal.router import egress
from open_terminal.router.app import host_absent
from open_terminal.router.egress import Policy, make_handler, parse_request


def test_policy_allows_only_public_ipv4():
    policy = Policy(["203.0.113.0/24", "deny.example"], block_own_public_ip=False)
    policy.extra = {ipaddress.ip_address("8.8.4.4")}
    assert policy.allowed("1.1.1.1")
    for blocked in ["10.0.0.1", "172.17.0.1", "192.168.1.108", "192.168.1.1", "127.0.0.1", "169.254.169.254",
                    "100.64.0.1", "224.0.0.1", "0.0.0.0", "203.0.113.7", "8.8.4.4", "::1", "2606:4700::1111"]:
        assert not policy.allowed(blocked), blocked
    assert policy.hostnames == ["deny.example"]


def test_parse_connect_and_plain_http():
    assert parse_request(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n") == ("example.com", 443, None)
    host, port, first = parse_request(
        b"GET http://example.com/a?b=1 HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: x\r\nConnection: keep-alive\r\n\r\n"
    )
    assert (host, port) == ("example.com", 80)
    assert first.startswith(b"GET /a?b=1 HTTP/1.1\r\n")
    assert b"Proxy-Authorization" not in first and b"keep-alive" not in first and b"Connection: close" in first
    for bad in [b"CONNECT example.com HTTP/1.1\r\n\r\n", b"GET https://example.com/ HTTP/1.1\r\n\r\n", b"GET /x HTTP/1.1\r\n\r\n"]:
        with pytest.raises(ValueError):
            parse_request(bad)


async def _roundtrip(request: bytes, policy: Policy, peers="127.0.0.0/8") -> bytes:
    server = await asyncio.start_server(make_handler(policy, ipaddress.ip_network(peers)), "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(request)
    await writer.drain()
    try:
        data = await asyncio.wait_for(reader.read(200), 5)
    except ConnectionResetError:
        data = b""
    writer.close()
    server.close()
    return data


def test_refuses_private_destinations():
    policy = Policy(block_own_public_ip=False)
    for target in [b"192.168.1.108:8317", b"192.168.1.1:80", b"127.0.0.1:22", b"localhost:22", b"10.231.0.1:9"]:
        data = asyncio.run(_roundtrip(b"CONNECT " + target + b" HTTP/1.1\r\n\r\n", policy))
        assert data.startswith(b"HTTP/1.1 403"), target


def test_ignores_peers_outside_workspace_pool():
    data = asyncio.run(_roundtrip(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n", Policy(block_own_public_ip=False), peers="10.231.0.0/16"))
    assert data == b""


def test_connects_to_the_checked_address(monkeypatch):
    async def scenario():
        async def echo(reader, writer):
            writer.write(b"hello:" + await reader.read(5))
            await writer.drain()
            writer.close()

        upstream = await asyncio.start_server(echo, "127.0.0.1", 0)
        port = upstream.sockets[0].getsockname()[1]
        resolved = []

        async def fake_resolve(host, p, policy):
            resolved.append(host)
            return "127.0.0.1"

        monkeypatch.setattr(egress, "resolve", fake_resolve)
        proxy = await asyncio.start_server(make_handler(Policy(block_own_public_ip=False), ipaddress.ip_network("127.0.0.0/8")), "127.0.0.1", 0)
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy.sockets[0].getsockname()[1])
        writer.write(f"CONNECT public.example:{port} HTTP/1.1\r\n\r\n".encode())
        assert (await reader.readuntil(b"\r\n\r\n")).startswith(b"HTTP/1.1 200")
        writer.write(b"world")
        assert await asyncio.wait_for(reader.read(100), 5) == b"hello:world"
        writer.close()
        proxy.close()
        upstream.close()
        return resolved

    assert asyncio.run(scenario()) == ["public.example"]


def test_resolve_rejects_mixed_answers(monkeypatch):
    async def scenario():
        loop = asyncio.get_running_loop()

        async def fake_getaddrinfo(*args, **kwargs):
            return [(2, 1, 6, "", ("1.1.1.1", 443)), (2, 1, 6, "", ("192.168.1.1", 443))]

        monkeypatch.setattr(loop, "getaddrinfo", fake_getaddrinfo)
        with pytest.raises(PermissionError):
            await egress.resolve("rebind.example", 443, Policy(block_own_public_ip=False))

    asyncio.run(scenario())


def test_host_absent_probe():
    # Something answering (a refusal counts) means the host is on the segment.
    assert asyncio.run(host_absent("127.0.0.1")) is False
    # Nothing at all answers on an unroutable documentation address.
    assert asyncio.run(host_absent("192.0.2.1")) is True
