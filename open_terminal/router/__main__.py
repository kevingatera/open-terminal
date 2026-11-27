"""python -m open_terminal.router {router|gate} [--host HOST] [--port PORT]"""

import argparse
import logging

import uvicorn


def main(argv=None):
    parser = argparse.ArgumentParser(prog="open_terminal.router")
    parser.add_argument("role", choices=["router", "gate"])
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=None)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    if args.role == "router":
        from .app import RouterConfig, create_app

        app = create_app(RouterConfig.from_env())
        port = args.port or 8000
    else:
        from .gate import GateConfig, create_app

        app = create_app(GateConfig.from_env())
        port = args.port or 8080
    uvicorn.run(app, host=args.host, port=port, proxy_headers=False, server_header=False, ws_max_size=32 * 1024 * 1024)


if __name__ == "__main__":
    main()
