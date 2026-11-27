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

- The router has no Docker access. It holds the gate token, so it can ask the gate to start or stop a user's workspace, but it cannot send a container spec or touch other Docker objects.
- The gate builds every object from its own environment: a fixed image, fixed limits, and a fixed name pattern. It never accepts a container spec from a caller.
- Each user gets a bridge network `ot-net-<hash>` on a `10.231.<slot>.0/24` subnet, with the interface named `otu<first 12 hex of hash>`. The `<hash>` is the first 16 hex digits of SHA-256 of the user id.
- Each user's container key is an HMAC of the user id under `OT_ROUTER_SECRET`. Only that user's container accepts that key, and the router swaps in the key when it proxies.
- Only user ids in `OT_ROUTER_USERS` are routed. Ids must match a conservative pattern, so nothing unsafe reaches a URL, header or Docker name.
- The gate refuses to start containers unless the isolation marker file (`OT_GATE_ISOLATION_MARKER`) exists. The host firewall must block the workspace subnets from the LAN and create that marker only after the rules are in place.
- The gate acts only on objects labelled as managed by it. It refuses to reuse a network, volume or container with the same name that it did not create.
- Containers drop all capabilities except a short list needed for sudo, package installs and the setcap'd server binary. They have no privileged mode, memory and CPU caps, and a PID limit.
- Disk quotas are soft. Every `OT_GATE_QUOTA_INTERVAL` seconds the gate checks each home directory and container writable layer. An over-quota container is stopped, and it stays stopped until usage drops.
- Idle containers stop after `OT_ROUTER_IDLE_MINUTES`. Their home volumes are kept.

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

The three keys must differ.

Gate (`gate` role):

| Variable | Default | Notes |
| --- | --- | --- |
| `OT_GATE_TOKEN` | none, required | 32+ characters. Same value as the router's. |
| `OT_GATE_IMAGE` | none, required | Workspace image to run, for example the `homelab` tag. |
| `OT_GATE_ROUTER_CONTAINER` | `open-terminal-router` | Router container the gate attaches to each user network. |
| `OT_GATE_HOMES_DIR` | `/srv/ssd-apps/open-terminal/homes` | Host directory holding per-user homes. |
| `OT_GATE_SUBNET_PREFIX` | `10.231` | First two octets of workspace subnets. |
| `OT_GATE_MEMORY` | `3g` | Memory limit per workspace. |
| `OT_GATE_CPUS` | `2` | CPU limit per workspace. |
| `OT_GATE_PIDS` | `1024` | PID limit per workspace. |
| `OT_GATE_SHM` | `1g` | Shared memory per workspace. |
| `OT_GATE_DNS` | `1.1.1.1,9.9.9.9` | Comma-separated resolvers for workspaces. |
| `OT_GATE_ISOLATION_MARKER` | `/run/open-terminal-isolation/active` | Marker file the host firewall creates. |
| `OT_GATE_HOME_LIMIT` | `20g` | Soft limit on each home directory. |
| `OT_GATE_ROOTFS_LIMIT` | `10g` | Soft limit on each container's writable layer. |
| `OT_GATE_QUOTA_INTERVAL` | `600` | Seconds between quota checks. |
| `OT_GATE_DOCKER_SOCKET` | `/var/run/docker.sock` | Docker Engine socket path. |
| `OT_GATE_PULL` | `true` | Pull the image when it is missing locally. |

Sizes accept `k`, `m` or `g` suffixes.

## Deployment notes

- The router image runs as user `router` (uid 10001). The gate needs the Docker socket and changes home ownership, so run it as root. Nothing in the image makes it root.
