"""python -m open_terminal.router {router|gate} [--host HOST] [--port PORT]"""

import argparse
import fcntl
import ipaddress
import logging
import os
import socket
import struct

import uvicorn

SIOCGIFADDR = 0x8915


def local_ipv4_addresses() -> list[str]:
    addresses = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for _, name in socket.if_nameindex():
            try:
                packed = fcntl.ioctl(sock.fileno(), SIOCGIFADDR, struct.pack("256s", name[:15].encode()))
            except OSError:
                continue
            addresses.append(socket.inet_ntoa(packed[20:24]))
    return addresses


def bind_address(subnet: str, addresses: list[str]) -> str:
    """The router's address inside Open WebUI's network.

    The router is also attached to every workspace bridge; listening only here
    keeps workspaces from opening connections to it.
    """
    network = ipaddress.ip_network(subnet)
    matches = [a for a in addresses if ipaddress.ip_address(a) in network]
    if len(matches) != 1:
        raise SystemExit(f"Expected one local address in {subnet}, found {matches or 'none'}")
    return matches[0]


def main(argv=None):
    parser = argparse.ArgumentParser(prog="open_terminal.router")
    parser.add_argument("role", choices=["router", "gate"])
    parser.add_argument("--host", default=None)
    parser.add_argument("--port", type=int, default=None)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    if args.role == "router":
        from .app import RouterConfig, create_app

        app = create_app(RouterConfig.from_env())
        port = args.port or 8000
        host = args.host
        if host is None:
            subnet = os.environ.get("OT_ROUTER_BIND_SUBNET")
            if not subnet:
                raise SystemExit("Set OT_ROUTER_BIND_SUBNET to Open WebUI's network, or pass --host")
            host = bind_address(subnet, local_ipv4_addresses())
    else:
        from .gate import GateConfig, create_app

        app = create_app(GateConfig.from_env())
        port = args.port or 8080
        host = args.host or "0.0.0.0"
    uvicorn.run(app, host=host, port=port, proxy_headers=False, server_header=False, ws_max_size=32 * 1024 * 1024)


if __name__ == "__main__":
    main()
