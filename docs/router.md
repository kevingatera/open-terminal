# Per-user router

The router gives each Open WebUI user their own Open Terminal container. Open WebUI sees one machine. The router reads `X-User-Id`, starts or reuses that user's container, and proxies HTTP, streaming responses and WebSockets to it.

It runs as two processes from the same image:

- `python -m open_terminal.router router` faces Open WebUI. It holds the shared connection key and no Docker access.
- `python -m open_terminal.router gate` is the only process with the Docker socket. It accepts a user hash and creates a container, network and volume from its own fixed configuration.

Images:

- `ghcr.io/kevingatera/open-terminal-router:homelab` (built from `Dockerfile.router`)
- `ghcr.io/kevingatera/open-terminal-workspace:homelab` (built from `Dockerfile`, target `default`)

Both are published by `.github/workflows/homelab.yml` on pushes to the `homelab` branch, tagged `homelab` and `homelab-<full commit sha>`.

## Security model

- The router has no Docker access. It can ask the gate to start or stop a workspace by user hash and nothing else. It listens only on its address in `OT_ROUTER_BIND_SUBNET` (Open WebUI's network), not on the workspace bridges it is attached to.
- The router builds each upstream address from the user's hash, never from a response. It does not follow HTTP or WebSocket redirects, ignores proxy environment variables, and keeps no cookies.
- Workspace responses reach Open WebUI's origin, so the router strips `Set-Cookie` and `Service-Worker-Allowed` and adds `Content-Security-Policy: sandbox ...` without `allow-same-origin` and `X-Content-Type-Options: nosniff`. PDFs and raster images are exempt. Workspace HTML therefore runs in an opaque origin and cannot read Open WebUI's stored token.
- The gate builds every object from its own environment and has its own copy of the user allowlist. It derives each user's key itself as HMAC(`OT_ROUTER_SECRET`, user id), so a compromised router cannot choose keys or start workspaces for unknown users.
- Each user gets a bridge network `ot-net-<hash>` on a `10.231.<slot>.0/24` subnet, with the interface named `otu<first 12 hex of hash>`, and a home volume bound to `OT_GATE_HOMES_DIR/<hash>`. The `<hash>` is the first 16 hex digits of SHA-256 of the user id. The home must be a mount point (a fixed-size filesystem the host provides), never a plain directory or symlink.
- Workspaces run as uid 1000 with `no-new-privileges`, all capabilities dropped, a read-only root filesystem and size-limited tmpfs for `/tmp`, `/var/tmp` and `/run`. They have memory, CPU and PID limits, no privileged mode, no published ports and no Docker socket. System packages must be baked into the image; users install into their home.
- The gate only reuses networks, volumes and containers carrying both its managed label and the right user label, with the expected bridge name, subnet pool and bind path.
- The gate refuses to start workspaces unless the isolation marker file exists, and stops running ones within `OT_GATE_WATCH_INTERVAL` seconds if it disappears or a user leaves the allowlist. The host firewall must block the workspace bridges from the LAN and the host, and write the marker only after that.
- Idle workspaces stop after `OT_ROUTER_IDLE_MINUTES`. Homes are kept.

## Environment variables

Router (`router` role):

| Variable | Default | Notes |
| --- | --- | --- |
| `OT_ROUTER_API_KEY` | none, required | 32+ characters. The key Open WebUI sends. |
| `OT_ROUTER_SECRET` | none, required | 32+ characters. Derives per-user container keys. |
| `OT_GATE_TOKEN` | none, required | 32+ characters. Bearer token the router sends to the gate. Shared with the gate. |
| `OT_ROUTER_USERS` | none, required | Comma-separated allowed Open WebUI user ids. |
| `OT_ROUTER_GATE_URL` | `http://open-terminal-gate:8080` | Gate base URL. |
| `OT_ROUTER_IDLE_MINUTES` | `30` | Stop a workspace after this much idle time. |
| `OT_ROUTER_START_TIMEOUT` | `180` | Seconds to wait for a new workspace to answer `/health`. |
| `OT_ROUTER_REAP_INTERVAL` | `60` | Seconds between idle checks. |
| `OT_ROUTER_BIND_SUBNET` | none, required unless `--host` | CIDR of Open WebUI's network; the router listens only on its address there. |

The three keys must differ.

Gate (`gate` role):

| Variable | Default | Notes |
| --- | --- | --- |
| `OT_GATE_TOKEN` | none, required | 32+ characters. Same value as the router's. |
| `OT_ROUTER_SECRET` | none, required | Same value as the router's. The gate derives each user's key. |
| `OT_ROUTER_USERS` | none, required | Same allowlist as the router's. |
| `OT_GATE_IMAGE` | none, required | Workspace image, pinned by digest in production. |
| `OT_GATE_ROUTER_CONTAINER` | `open-terminal-router` | Router container the gate attaches to each user network. |
| `OT_GATE_HOMES_DIR` | `/srv/ssd-apps/open-terminal/homes` | Host directory of per-user home mount points. |
| `OT_GATE_SUBNET_PREFIX` | `10.231` | First two octets of workspace subnets. |
| `OT_GATE_MEMORY` | `3g` | Memory limit per workspace. |
| `OT_GATE_CPUS` | `2` | CPU limit per workspace. |
| `OT_GATE_PIDS` | `1024` | PID limit per workspace. |
| `OT_GATE_SHM` | `1g` | Shared memory per workspace. |
| `OT_GATE_DNS` | `1.1.1.1,9.9.9.9` | Comma-separated resolvers for workspaces. |
| `OT_GATE_ISOLATION_MARKER` | `/run/open-terminal-isolation/active` | Marker file the host firewall creates. |
| `OT_GATE_WATCH_INTERVAL` | `30` | Seconds between isolation and allowlist checks. |
| `OT_GATE_DOCKER_SOCKET` | `/var/run/docker.sock` | Docker Engine socket path. |
| `OT_GATE_PULL` | `true` | Pull the image when it is missing locally. |

Sizes accept `k`, `m` or `g` suffixes.

## Deployment notes

- The router image runs as user `router` (uid 10001). The gate needs the Docker socket, so run it as root with all capabilities dropped except `DAC_READ_SEARCH`. Nothing in the image makes it root.
- `requirements-router.txt` is hash-locked; CI runs the router tests against it and the image installs it. Regenerate with `uv pip compile --generate-hashes`.
