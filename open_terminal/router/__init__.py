"""Per-user router: one isolated Open Terminal container per Open WebUI user.

Two processes, deployed as separate containers:

* ``router`` faces Open WebUI. It authenticates the shared connection key,
  maps ``X-User-Id`` to that user's container and proxies HTTP, streaming
  responses and WebSockets to it with the user's own key. It has no Docker
  access.
* ``gate`` holds the Docker socket. It exposes a few fixed operations
  (ensure, stop, list, attach) keyed only by a validated user hash, and
  builds every container, network and volume from its own configuration.

Run with ``python -m open_terminal.router router`` or ``... gate``.
"""
