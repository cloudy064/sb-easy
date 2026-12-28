# sb-easy

A self-hosted configuration center for managed sing-box devices. Devices run
their own proxy engines and can join the same Tailscale network as the center.

Managed configuration is owned by the server: one shared **Default** plus a
per-device patch. Unmodified fields inherit future default changes; edits made
on clients are queued durably and synchronized back with server timestamp
versions and conflict checks. See [the product model](docs/concepts.md) and
[the synchronization protocol](docs/config-sync.md).

- **Backend**: C11 (CivetWeb + SQLite + QuickJS), serving the Vue frontend.
- **Data plane**: sing-box (supervised in-process by sb-easy when managed).
- The [shared Native Shell workspace](docs/nsh-workspace.md) renders navigation,
  connection status, settings, lists and actions on Android, iOS, Linux,
  macOS, Windows, the Vue panel and the Svelte Agent console. tvOS uses the
  same Apple page model with SwiftUI remote controls. Devices keep their
  platform VPN, permission, key storage and editing workflows.

[sb-easy Lite](docs/lite.md) is the small, separately packaged gateway for
Android hotspots such as the F50 and x86-64 Linux. The same center controls
node selection, routing and signed upgrades. Start with a local proxy, then
opt in to forwarding on explicitly selected hotspot interfaces.

Build and compatibility notes for the C implementation: [c/README.md](c/README.md).
For this machine's Docker Agent, proxy ports, TUN routing and read-only
diagnostics, see [local runtime notes](docs/local-runtime.md).
The server, Linux agent and Windows native application use C11. The retired
Rust and C++ implementations remain available in Git history.

The development versions are C server and Agent **1.6.0**, Android **1.9.0 (38)**,
Windows **0.13.0**, Linux Desktop **0.3.0**, and macOS/iOS/tvOS **0.3.0 (3)**,
using sing-box **1.14.3**. See the [device guide](docs/device-tools.md)
and [configuration rollout and recovery guide](docs/config-sync.md).

The manual download page offers separate regular and preview channels.
[Android 1.4.1](https://github.com/cloudy064/sb-easy/releases/tag/android-v1.4.1)
uses a test certificate. The verified [1.6.0 preview](https://github.com/cloudy064/sb-easy/releases/tag/v1.6.0-preview.1)
includes Windows 0.13.0, Android 1.9.0 and Linux Desktop 0.3.0.
Android preview APKs are test-signed. Choose the NSH builds for Android 8+
or the native compatibility builds for Android 7 and 32-bit x86.
Windows and Linux preview packages are unsigned. The GitHub release also includes
unsigned iOS, macOS and tvOS app archives for developers. See the
[Apple build and provisioning guide](apple/README.md) before testing on a device.
[Refresh the verified download list](docs/client-releases.md) after publishing.

Build identities and the verified download inventory are maintained in
[config/client-releases.json](config/client-releases.json); core revisions,
archive digests and compatibility policy are in
[config/runtime-versions.json](config/runtime-versions.json).
The panel's Downloads page uses the published artifact URLs, sizes and hashes.
Platform build and acceptance instructions:
[Android](android/README.md), [Windows](windows/README.md),
[Linux desktop](linux/README.md), [macOS/iOS/tvOS](apple/README.md).

The [product assessment](docs/product-gap-analysis-2026-10-23.md) records the
2026-10-23 baseline. The [implementation and evidence ledger](docs/feature-completion.md)
tracks the subsequent work and remaining native-device and publication checks.

## Features
- The management overview shows device status, subscription counts and node
  latency. Use **Ctrl K** or **⌘ K** to find pages available to your account.
  The overview refreshes every 30 seconds while visible. It keeps the last
  successful result on a failed refresh and marks the current status unknown.
- Multi-host central management: register hosts, assign proxies, edit config
  profiles (managed = panel-built, or **full** = paste a complete config).
- Profile-scoped QuickJS rule generation with an enable switch, bounded
  server-side test run, readable output preview, and Agent result provenance.
- Per-host agent token; the image runs the panel as `sb-easy` and preserves
  `sb-easy agent` as a compatibility alias for the dedicated C agent.
- Managed sing-box: in-process lifecycle, reload-on-change and recovery; Clash
  API exposed for live monitoring.
- Tailscale private networking with persistent device identities. The center
  joins using its system Tailscale client. Managed devices can use the embedded
  sing-box endpoint. See the [Tailscale deployment guide](docs/tailscale.md).
- Separate proxy users with SS2022 device credentials, self-service subscription
  links and shared quotas across nodes. Short leases enforce byte limits,
  expiry and revocation in the embedded data plane; see
  [the lease protocol and failure behavior](docs/proxy-user-leases-v1.md).
- MFA/OIDC, device-group access control, session revocation, encrypted preferences
  with conflict handling, historical metrics, alerts and authenticated Prometheus.
- Subscription refresh with failed-update preservation, local routing and health
  policies.
- Live monitor (traffic / connections / logs over WebSocket), proxy-group
  switching, subscriptions, config drift detection, downlink commands
  (reload/restart), RBAC + audit log, dark mode, en/zh i18n.

## Quick start (Docker, recommended)

Compose runs the configuration center and its HTTPS reverse proxy on the host
network. Allow TCP 80/443 for the public HTTPS hostname and certificate.
Join the server to your tailnet using its system Tailscale client.

```sh
python3 scripts/configure-https.py --domain panel.example.com
docker compose up -d --build
```

Open `https://panel.example.com` and log in as `admin` using the generated
`ADMIN_PASSWORD` in `.env`. The helper creates a private file and refuses to
overwrite existing keys. Caddy obtains and renews the certificate, redirects
HTTP to HTTPS, and proxies the panel and WebSockets. The panel itself listens
on `127.0.0.1:51821`. Keep the `caddy_data` volume to preserve certificate state.
For an existing reverse proxy, start only `docker compose up -d sb-easy` and
forward HTTPS and WebSocket traffic to that loopback address.

For the full production topology (server = panel + config sync; each
endpoint = `sb-easy agent`) and how to add agent nodes, see
**[docs/deployment.md](docs/deployment.md)**.

> Behind a registry mirror (no Docker Hub access), pass base images, e.g.:
> ```sh
> docker build \
>   --build-arg C_IMAGE=docker.1ms.run/library/debian:bookworm-slim \
>   --build-arg GO_IMAGE=docker.1ms.run/library/golang:1.26-bookworm \
>   --build-arg GOPROXY=https://goproxy.cn,direct \
>   --build-arg NODE_IMAGE=docker.1ms.run/library/node:20-alpine \
>   --build-arg DEBIAN_IMAGE=docker.1ms.run/library/debian:bookworm-slim \
>   -t sb-easy:latest .
> ```

## Security — do this before exposing it
- **Set a random `JWT_SECRET`** (anyone who knows it can forge admin tokens).
  Never use the example/dev value.
- **Set a strong `ADMIN_PASSWORD`** (only seeds the first admin; change later in
  the Users page).
- Keep the **Clash API on `127.0.0.1:9090`** (not `0.0.0.0`) unless a remote
  host genuinely needs reachback over the tailnet; otherwise firewall 9090.
- Restrict `CORS_ORIGINS` for public deployments.

## Configuration (env)
| var | default | notes |
|-----|---------|-------|
| `PANEL_DOMAIN` | — | required by Compose; public DNS hostname for HTTPS |
| `BIND_ADDR` | `127.0.0.1:51821` (Compose) | panel listen; binary-only default remains `0.0.0.0:51821` |
| `JWT_SECRET` | — | **required**; random |
| `ADMIN_PASSWORD` | required by Compose | first-admin seed only; generated by the setup helper |
| `EXTERNAL_HOSTNAME` | `127.0.0.1` | one-time link hostname |
| `SINGBOX_MANAGED` | `false` (server), `true` (agent) | run the local proxy engine |
| `SINGBOX_BIN` | `sing-box` | subprocess builds only; the default image embeds the engine |
| `SINGBOX_API_URL` / `SINGBOX_API_SECRET` | `http://127.0.0.1:9090` / — | Clash API the panel talks to |
| `AGENT_TOKEN` | — | legacy global agent token (per-host tokens preferred) |
| `CORS_ORIGINS` | `https://${PANEL_DOMAIN}` (Compose) | comma-separated exact origins; binary-only empty/`*` is permissive |
| `LOG_LEVEL` | `info` | `trace`, `debug`, `info`, `warn`, `error`, or `fatal` |

Node mode in the production image remains `sb-easy agent`; it dispatches to the
dedicated C agent with `SB_EASY_SERVER` + `AGENT_TOKEN` (see
`agent/.env.example`). The agent hosts the embedded sing-box engine and
imports explicit legacy egress/override settings into server-owned device
settings on first synchronization. Set a
separate `AGENT_UI_PASSWORD` to enable its local management page on
`0.0.0.0:51822` (`AGENT_UI_BIND` and `AGENT_UI_USERNAME` are configurable).
The local console is an independent Svelte build served from `AGENT_UI_PATH`;
the image sets it to `/usr/share/sb-easy/agent-ui`, while a bare Agent can run
API-only when it is unset. The C service contains no embedded HTML and another
compatible UI can be substituted without rebuilding it. The
page shows live Clash API traffic plus runtime/config status, supports live
selector-group node switching, edits server-owned
device settings with a durable offline queue, and queues refresh/reload/restart operations
without exposing the Agent token. The route test opens a short-lived connection
to report the actual sing-box rule, selector chain and final proxy/direct decision.
The diagnostic page separately checks for a website response with a proxied HEAD
request, without browser credentials, query parameters or redirects.
The configuration page loads raw JSON on demand, edits device patches and resolves
concurrent server/client changes. The panel's device configuration page exposes
the same patch; the Default editor checks the version before saving.

The unified managed-node build keeps the C Agent as the host executable and
links the official sing-box engine into that same process. Go is used only in
the disposable build stage; the deployed machine needs neither Go/GCC nor a
separate `sing-box` executable. The Svelte UI remains replaceable on disk:

```sh
docker build -f c/Dockerfile.unified --target artifacts \
  --output type=local,dest=dist/sb-easy-unified-glibc .
```

The output contains one glibc-linked `sb-easy` service executable, the pinned
version inventories, and the replaceable `agent-ui/` directory. A Debian-based runtime image with all runtime
libraries can be built using `--target runtime`; no compiler is installed in
that image.

## Backup & restore

Run `./scripts/backup.sh` from the Compose project directory for a verified,
online SQLite backup of `./data/sb-easy.db`. Run `./scripts/backup.sh status` to
check the latest copy. Archives contain credentials and are unencrypted.
The Settings page exports selected resources to JSON. Use a full snapshot to
recover shared defaults, device settings and accounts. See the
[backup guide](docs/database-backup.md) for scheduling, isolated restore and rollback.

## Health
- The container has a healthcheck on `/api/health`; `restart: unless-stopped`
  brings it back after crashes/reboots. Wire `docker events` / your monitor to the
  health status for alerting.

## Development

Run `python3 scripts/build-nsh.py web test` before building the web apps to
make the shared workspace the default. Container and Windows builds run
this automatically. Use `?classic=1` for the classic web UI. For Android,
generate the mobile bundle with `python3 scripts/build-nsh.py android` first.
The script checks the pinned 0.11.0 toolchain and caches downloaded components
under `build/nsh/`. See [benchmarks and build instructions](docs/nsh-performance.md),
[Android](android/README.md#nsh-节点与订阅列表) and
[iOS](apple/README.md#shared-nsh-workspace) for mobile builds and compatibility.

```sh
cmake -S c -B build/c -DCMAKE_BUILD_TYPE=Release -DSB_EASY_WARNINGS_AS_ERRORS=ON
cmake --build build/c --parallel 4
ctest --test-dir build/c --output-on-failure --timeout 180 --parallel 4
cd frontend && npm ci && npm run build
```
CI builds and tests the C backend in release and sanitizer configurations,
builds the C agent with embedded sing-box, builds/tests the Windows C11 desktop
and its UI, type-checks/builds the management frontend, and builds the Docker image.
The Docker CI also runs Go race tests and the embedded C suite, including actual
SS2022 traffic against two agents and the center. Download metadata can be
checked with `python3 scripts/client-release.py check`;
`verify-published` compares the reviewed inventory with GitHub release assets.
The C implementation and its tests are authoritative for new development;
features and fixes are not mirrored into the historical implementations.
