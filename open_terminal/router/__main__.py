"""python -m open_terminal.router {router|gate} [--host HOST] [--port PORT]"""

import argparse
import logging
import socket

import uvicorn

from .common import EGRESS_PORT


def default_route_address() -> str:
    """The router's address on Open WebUI's network: the only network with a default route.

    Workspace networks are internal, so listening here keeps workspaces off the API port.
    No packet is sent; connect() on UDP only picks the source address.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect(("192.0.2.1", 9))
        return sock.getsockname()[0]


def main(argv=None):
    parser = argparse.ArgumentParser(prog="open_terminal.router")
    parser.add_argument("role", choices=["router", "gate"])
    parser.add_argument("--host", default=None)
    parser.add_argument("--port", type=int, default=None)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    if args.role == "router":
        from .app import RouterConfig, create_app

        config = RouterConfig.from_env()
        config.egress_port = EGRESS_PORT
        app = create_app(config)
        host, port = args.host or default_route_address(), args.port or 8000
    else:
        from .gate import GateConfig, create_app

        app = create_app(GateConfig.from_env())
        host, port = args.host or "0.0.0.0", args.port or 8080
    uvicorn.run(app, host=host, port=port, proxy_headers=False, server_header=False, ws_max_size=32 * 1024 * 1024)


if __name__ == "__main__":
    main()
