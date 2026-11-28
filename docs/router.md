# Per-user router

Gives every Open WebUI user their own Open Terminal container (shell, browser,
desktop, documents), isolated from other users, the LAN and the Docker host.
Open WebUI sees one Machine.

Upstream's `OPEN_TERMINAL_MULTI_USER` shares one container between users and is
not a security boundary. This feature uses the stock single-user image, one
container per user.

## Install

Needs a Linux Docker host and Open WebUI running in Docker on the same host.

1. Copy [`compose.router.yaml`](../compose.router.yaml).
2. Start it with a key and Open WebUI's Docker network
   (`docker inspect open-webui --format '{{json .NetworkSettings.Networks}}'`):

   ```sh
   export OT_API_KEY=$(openssl rand -hex 32) OPEN_WEBUI_NETWORK=openwebui_default
   docker compose -f compose.router.yaml up -d
   ```

3. In Open WebUI, Admin > Settings > Integrations > Open Terminal: add a
   connection with URL `http://open-terminal-router:8000`, Bearer auth and the
   key, then grant access to the users or groups who should have a workspace.
   A connection without grants is admin-only.

The first start pulls the workspace image (several GB) in the background.

## How it works

- `router` faces Open WebUI. It checks the key, takes the user from Open WebUI's
  server-set `X-User-Id`, asks the gate for that user's workspace and proxies
  HTTP, streaming and WebSockets to it with a per-user key. It also runs the
  egress proxy for workspaces. It has no Docker access.
- `gate` holds the Docker socket on an internal network that only the router
  reaches. It takes a user hash, never a container spec, and builds everything
  from its own configuration.
- Per user (`<hash>` = 16 hex digits of SHA-256 of the user id): container
  `ot-u-<hash>`, internal network `ot-net-<hash>` (a /28 from `OT_SUBNET_POOL`),
  home volume `ot-home-<hash>` at `/home/user`.
- Open WebUI reads a shared connection's tool list without naming a user. The
  router answers `GET /openapi.json` with the key alone from the gate, which
  renders the spec once per template in a short-lived container with no
  network and no home. No workspace is started for it.
- Workspaces stop after `OT_IDLE_MINUTES` without an open request or socket
  (0 disables) and start on the next request. Homes persist.

## Isolation

- **Network.** Each workspace network is `internal` (no route out) and created
  with `com.docker.network.bridge.inhibit_ipv4`, so the host has no address on
  it. The only other member is the router. Before serving a workspace, the
  router checks that nothing answers at the network's gateway address, and
  refuses if the host does. Internet access is HTTP(S) only, through the
  router's proxy (`HTTP(S)_PROXY` is set in the workspace). The proxy resolves
  each destination itself and refuses unless every address is public IPv4. It
  also refuses the host's own public address (hairpin NAT) and anything in
  `OT_EGRESS_DENY`. Raw TCP, UDP, ping and QUIC do not leave the workspace.
- **Process.** Workspaces run as uid 1000 with `no-new-privileges`, all
  capabilities dropped, a read-only root filesystem, sized tmpfs for `/tmp`,
  `/var/tmp` and `/run`, and memory, CPU and PID limits. No privileged mode,
  host paths, published ports or Docker socket. There is no sudo. Users install
  with pip and npm into their home. The model is told this through
  `OPEN_TERMINAL_INFO`.
- **Router.** The API listens only on the router's address on Open WebUI's
  network. The router never follows redirects from a workspace, keeps no
  cookies, and builds upstream addresses from the user hash. Workspace
  responses are served on Open WebUI's origin, so the router strips
  `Set-Cookie` and `Service-Worker-Allowed` and adds a
  `Content-Security-Policy: sandbox` without `allow-same-origin`. PDFs and
  raster images are exempt.
- **Gate.** Only touches objects carrying its labels, checks network and volume
  settings before reuse, caps workspaces at `OT_MAX_WORKSPACES`, and derives
  each workspace key from `OT_API_KEY`.

## Residual risk

- Containers share the host kernel. Set `OT_RUNTIME=runsc` where gVisor is
  installed for a stronger boundary.
- The gate's Docker socket is root on the host. Only the router can reach the
  gate, and its API can only express the fixed template.
- Home volumes have no size limit by default. Point `OT_HOMES_DIR` at
  admin-provided per-user directories (for example fixed-size filesystems) to
  bound them.
- The proxy only knows the host's public IPv4 address. Other ways back into
  your network that go through public addresses (a second WAN address, tunnels
  you run) need `OT_EGRESS_DENY` entries or their own access control.
- Open WebUI decides who a request belongs to. When someone shares a chat that
  used a Machine and the recipient continues it, the recipient's requests run
  in the sharer's workspace. Treat sharing such a chat like lending your
  workspace, or turn off chat sharing for users (Admin > Users > Permissions).
  MCP tool calls are different: Open WebUI fills `X-User-Id` with whoever is
  chatting, so a continued shared chat runs in the continuing user's own
  workspace, while the `share_file` links in it still show the sharer's files.
- A `share_file` link lets any allowed Open WebUI user who has it read that one
  file from its owner's workspace, and opening it starts the owner's container
  if it was stopped. See [Shared files](#shared-files).

## Configuration

Only `OT_API_KEY` is required. Both services read the same variables.

| Variable | Default | Meaning |
| --- | --- | --- |
| `OT_API_KEY` | required | Key Open WebUI sends, 32+ characters. The gate token and per-user keys derive from it. |
| `OPEN_WEBUI_NETWORK` | required by the compose file | Open WebUI's Docker network. |
| `OT_USERS` | empty | Optional extra allowlist of Open WebUI user ids. Empty means Open WebUI's access grants decide. |
| `OT_IMAGE` | `ghcr.io/open-webui/open-terminal:latest` | Workspace image. Pin a digest in production. |
| `OT_IDLE_MINUTES` | `60` | Stop idle workspaces. `0` disables. |
| `OT_MAX_WORKSPACES` | `20` | Upper bound on workspaces. |
| `OT_MEMORY`, `OT_CPUS`, `OT_PIDS`, `OT_SHM` | `3g`, `2`, `1024`, `1g` | Per-workspace limits. |
| `OT_RUNTIME` | empty | OCI runtime, for example `runsc`. |
| `OT_HOMES_DIR` | empty | Bind each home to `<dir>/<hash>` instead of a named volume. The directory must exist. |
| `OT_EGRESS_DENY` | empty | Extra CIDRs or hostnames the proxy refuses. |
| `OT_SUBNET_POOL` | `10.231.0.0/16` | Where workspace /28 networks come from. |
| `OT_MCP_FILE_URL` | `https://owui.deployitwith.me/api/v1/machines/workspace/files` | Public base for `share_file` links. Must be http(s). |
| `OT_OWUI_URL` | `http://openwebui:8080` | Open WebUI on the internal network, where `import_attachments` reads chat files. |
| `OT_SHARE_KEY` | derived from `OT_API_KEY` | Signs `share_file` links, 32+ characters. Set it before rotating `OT_API_KEY` to keep old links working. |
| `DOCKER_SOCK` | `/var/run/docker.sock` | Docker socket for the gate. |

## MCP endpoint

`/mcp` gives a chat model tools that run in the calling user's own workspace.
It is a stateless MCP server over streamable HTTP with JSON responses. Both
`/mcp` and `/mcp/` work.

Add it in Open WebUI as an admin tool server, type "MCP (streamable HTTP)", at
`http://open-terminal-router:8000/mcp`. Open WebUI must send on every request:

- the router key, either as `Authorization: Bearer <OT_API_KEY>` (auth type
  "bearer") or, recommended, as `X-Workspace-Key: <OT_API_KEY>` with auth type
  "session", which makes Open WebUI send the user's own token as
  `Authorization`. Only session auth lets `import_attachments` work.
- `X-User-Id: {{USER_ID}}`, the signed-in user
- `X-Session-Id: {{CHAT_ID}}`, which scopes the workspace's working directory
  and the processes `check_command` can see, and names the chat whose
  attachments `import_attachments` reads

The server's instructions tell the model that the workspace is private and
persistent, that deliverables go under `~/outputs/` and are shared with
`share_file`, that attachments come in through `import_attachments`, that
`pip install --user` works, and that user data stays out of third-party APIs.

Tools:

- `run_command(command, cwd?, timeout_seconds=120)`: waits up to 1 to 300
  seconds. Returns status, exit code and the last 20,000 characters of output.
  If the command is still running, it returns a `process_id`.
- `check_command(process_id, wait_seconds=60)`: the same result for a running
  command.
- `read_file(path, start_line?, end_line?)`: text as text. For an image it
  returns only the type and size: Open WebUI forwards tool-result images to
  every model, and a text-only model (GLM 5.3 here) then fails the whole
  request with `invalid_request`. Other binary files return an error that
  points to `run_command`.
- `write_file(path, content)`: creates or overwrites a text file.
- `list_files(directory="~")`: lists a directory. `~` means `/home/user`.
- `share_file(path)`: snapshots the file and returns markdown for the model to
  copy into its reply: image lines that embed a preview, then
  `Download: [name](link)`, followed on the same line by `· [PDF](link)` for
  Office files (one line, so a model can't drop the PDF link alone). An image
  embeds itself. Office files and PDFs get their first three pages rendered as
  previews; spreadsheet pages are rendered at 150 dpi and trimmed to their
  content so the table is readable at chat width. LibreOffice gets 75 seconds.
  If the render fails, the links are still returned with a note.
- `import_attachments()`: copies the files attached to the current chat into
  `~/uploads/` and lists them. With session auth the router reads the chat
  (`GET <OT_OWUI_URL>/api/v1/chats/<chat id>`) and each file
  (`/api/v1/files/<id>/content`) with the user's own token, so Open WebUI
  enforces access, then streams each file into a staging directory through the
  workspace's upload endpoint and moves it into `~/uploads/`. It never
  replaces an entry (a symlink included): an identical copy is reused, otherwise
  the file takes the first
  free `name (2).ext`, `name (3).ext`. The token goes only to `OT_OWUI_URL`,
  never to a workspace, and is not logged. Up to 20 files of at most 100 MB
  each; knowledge collections are skipped. Temporary chats have nothing to read.

Previews are embedded in the reply rather than returned as MCP image content.
Open WebUI files MCP images inside the collapsed tool-call details, where users
miss them, and the router would have to carry the bytes. A markdown image served
by Open WebUI's own file proxy shows in the reply and costs the router nothing.

### Shared files

`share_file` copies the file into `~/.shared/<first 16 hex of its sha256>/`,
with the previews (`page-N.png`) and, for Office files, the converted PDF. Each
version gets its own directory, so an older message keeps showing the version it
was about, and sharing unchanged content reuses the snapshot. Work happens in a
temp directory under `~/.shared`: the file is staged in one folder and the
conversion runs in another, pages and PDF join the staged file only once the
whole render succeeded, and the staged files move in at the end. So a snapshot
only gains complete files, and a failed render is retried on the next share. Files over 200 MB are refused. Names keep letters, digits,
spaces and `.()+,=@~&'!-`; anything else, such as `#`, `?` and `%`, which Open
WebUI's decode-and-forward would cut, becomes `_`.

Links are `<OT_MCP_FILE_URL>/serve/_share/<owner hash>/<snapshot>/<signature>/<name>`.
The signature is an HMAC over owner, snapshot and name with `OT_SHARE_KEY`, so a
link works for any allowed user, which is what makes images show in a shared
chat. For a path under `/files/serve/_share/` the router:

- still needs the bearer key and an allowed `X-User-Id`, so only signed-in Open
  WebUI users can follow a link;
- accepts GET and HEAD only, and returns 404 for a bad signature, an owner who
  is not an allowed user, or a malformed path, without contacting any workspace;
- builds the owner request itself: only the owner's workspace key and
  `Accept-Encoding: identity`, nothing from the viewer;
- passes on the body of a 200 only, with headers it sets; past 256 MB or after
  30 s without data it aborts the connection, so a cut-off file never looks
  complete. The headers: images and PDFs inline, anything else
  `application/octet-stream` as an attachment, always `nosniff` and
  `Referrer-Policy: no-referrer`, and `Content-Security-Policy: sandbox` on
  everything except PDFs, which browsers will not render sandboxed, and
  `Cache-Control: private, max-age=86400`. Any other status becomes a 404 or
  503 with `Cache-Control: no-store`.

The owner runs their own workspace server, so they could change the bytes
behind a link later; the router's headers keep that from becoming script on
Open WebUI's origin, but a viewer's browser may keep a cached copy for a day,
including after signing out in the same browser profile. To revoke links or free space, delete `~/.shared/<snapshot>` (see
`du -sh ~/.shared`). Nothing prunes snapshots automatically, because that would
break the messages they exist for.

Old links from before snapshots (`<base>/serve/home/user/...` and
`<base>/view?path=...`) still work for their owner.

Security:

- `/mcp` runs the same key and user checks as the Machine path. A missing or
  wrong key returns 401, and a missing or unlisted user returns 403. Neither
  reaches the MCP server or any workspace.
- The workspace address comes only from the user hash, through `Router.ready`,
  as for every other request.
- Each workspace call carries that workspace's own key, plus `X-User-Id` and
  `X-Session-Id`. The client's `Authorization` and `Cookie` are never forwarded.
- Only POST reaches the MCP server (405 otherwise), so no idle SSE stream is
  held. A request needs a `Content-Length` of at most 16 MB.
- The router is shared, so workspace responses are read under a cap: 8 MB per
  call, and for `read_file` 2 MB of text (5 MB read for an image's size). Past the cap the
  tool returns an error that asks for a line range or a smaller copy.
  Only identity-encoded responses are accepted, raw chunks are checked
  against the cap before they are kept, and the start-up health check reads
  the status only.
- Shared-file links are covered under [Shared files](#shared-files).
- DNS-rebinding protection is off for this endpoint because the bearer key is
  the access control. Open WebUI reaches it by service name.

## Operate

- List workspaces: `docker ps -a --filter label=open-terminal.router.managed=1`.
- Reset one user: `docker rm -f ot-u-<hash>`. It is recreated on next use.
  Delete `ot-home-<hash>` to wipe their files.
- Update the workspace image: change `OT_IMAGE`. Each workspace is recreated
  on its next start. Homes are kept.

- The first Desktop start in a fresh workspace can exceed upstream's 30 second
  readiness wait and show "xfce desktop did not start". Press Retry.

## Development

`requirements-router.txt` is hash-locked. CI runs `tests/router` against it, and
`Dockerfile.router` installs it. Regenerate it with `uv pip compile --generate-hashes`.
`mcp` is pinned to the 1.x line because `mcp.server.fastmcp` (used by `mcp.py`)
was renamed in 2.x. Its pins are in the lock. Test locally in a Python 3.12 venv:
`pip install --require-hashes -r requirements-router.txt`, then `pip install pytest`
(pytest is not hash-locked), then `python -m pytest -q tests/router`.
