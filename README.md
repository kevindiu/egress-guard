# egress-guard

Lightweight, hardened, self-hosted HTTP/HTTPS forward egress proxy with an embedded Web UI for live traffic monitoring and one-click domain allowlist management.

Written in Rust and packaged as a minimal static multi-arch image (`ghcr.io/kevindiu/egress-guard`, `linux/amd64` + `linux/arm64`) on `distroless/static:nonroot`.

## Features

- **Deny-by-default forward proxy** (`:3128`) supporting HTTP and HTTPS `CONNECT` tunneling with hot-reloaded allowlist rules (zero restarts).
- **Exact & wildcard matching**: `api.telegram.org` (exact) and `.openai.com` (matches both `openai.com` and `*.openai.com`), scoped globally (`*`) or per service/client name / IP / CIDR.
- **Network-restricted Admin UI**: bind to a dedicated interface with `ADMIN_BIND_ADDR` and restrict direct TCP peer IPs with `ADMIN_ALLOWED_CIDRS` (always allows loopback for healthchecks, never trusts `X-Forwarded-For`).
- **Strict SSRF & DNS-rebinding protection**: resolves hostnames before dialing, validates **every** resolved IP (unwrapping IPv4-mapped IPv6 and checking NAT64), and dials the validated `SocketAddr` directly. Always blocks loopback, RFC1918, link-local, CGNAT/Tailscale (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`), ULA, unspecified, and multicast ranges — even if a domain is allowlisted.
- **Port restrictions**: HTTP restricted to `80`/`443`; `CONNECT` restricted to `443`.
- **Header hygiene**: strips `Proxy-Authorization`, `Proxy-Connection`, and hop-by-hop headers; never adds `X-Forwarded-For` or `Via`.
- **Embedded Admin Web UI & API** (`:8087`): live SSE traffic stream, paginated history with filters, one-click exact/wildcard Allow from denied rows, allowlist CRUD + plain-text import/export, and manual IP/CIDR source labels on top of Docker reverse DNS.
- **Authentication**: constant-time `APP_PASSWORD` verification + HMAC-SHA256 signed `HttpOnly; SameSite=Lax` session cookies. Never trusts spoofable headers like `X-Forwarded-User`.
- **Hardened SQLite storage**: statically bundled `rusqlite` using `PRAGMA journal_mode=DELETE` (safe on OrbStack/macOS `virtiofs`), automatic log pruning, and built-in `egress-guard healthcheck` subcommand for `distroless`/`scratch` containers.

## Docker Compose Example

> **Note:** `gcr.io/distroless/static-debian13:nonroot` runs as UID/GID `65532:65532`. Ensure your `/data` bind mount or volume is writable by UID `65532`.

```yaml
services:
  egress-guard:
    image: ghcr.io/kevindiu/egress-guard:latest
    container_name: egress-guard
    restart: unless-stopped
    read_only: true
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    mem_limit: 128m
    environment:
      APP_PASSWORD: "${EGRESS_GUARD_PASSWORD}"
      # ADMIN_BIND_ADDR: "0.0.0.0"                       # optional; bind admin UI to a specific IP
      # ADMIN_ALLOWED_CIDRS: "172.30.0.0/24"             # optional; restrict :8087 by direct TCP peer CIDR
      # SESSION_SECRET: "${EGRESS_GUARD_SESSION_SECRET}" # optional; random if unset
      # COOKIE_SECURE: "true"                            # enable behind HTTPS reverse proxy
      ALLOWLIST_SEED_FILE: /config/allowlist-seed.txt
      LOG_RETENTION_ROWS: "10000"
    volumes:
      - ./data:/data
      - ./allowlist-seed.txt:/config/allowlist-seed.txt:ro
    networks:
      - egress_internal # internal: true for app containers
      - egress_wan      # internet access for egress-guard only
      - admin_proxy     # Caddy / Tailscale Serve reaching :8087

  hermes:
    image: your-app:latest
    environment:
      HTTP_PROXY: http://egress-guard:3128
      HTTPS_PROXY: http://egress-guard:3128
      NO_PROXY: localhost,127.0.0.1
    networks:
      - egress_internal

networks:
  egress_internal:
    internal: true
  egress_wan:
  admin_proxy:
    internal: true
```

### Seed File Format (`ALLOWLIST_SEED_FILE`)

Seeded only on first startup when the SQLite allowlist table is empty. Global lines without a prefix default to `client = '*'`. Prefix a domain with `client:` (or comma-separated `client1,client2:`) to scope rules per service/client, and use `!` for explicit `DENY` rules:

```text
# comments and blank lines are ignored
api.telegram.org                          # global (*)
.openai.com                               # global (*), optional note
rclone-manager:.amazonaws.com             # scoped to single client
hermes,moneyeasy:.openai.com              # expands into one rule per client
immich-machine-learning:.huggingface.co   # ML model downloads only
hermes:!.tracker.net                      # scoped DENY rule
```

The legacy space-separated form (`.github.com rclone-manager`) remains supported for backwards compatibility.

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `PROXY_BIND` | `0.0.0.0` | Bind address for forward proxy |
| `PROXY_PORT` | `3128` | Listen port for forward proxy |
| `ADMIN_BIND_ADDR` | `0.0.0.0` | Bind address for Admin Web UI & API (`ADMIN_BIND` accepted as legacy alias) |
| `ADMIN_PORT` | `8087` | Listen port for Admin Web UI & API |
| `ADMIN_ALLOWED_CIDRS` | *(unset)* | Optional comma-separated IPv4/IPv6 CIDRs allowed to reach Admin UI/API (checked against direct TCP peer IP; never trusts `X-Forwarded-For`; loopback `127.0.0.1/8`, `::1/128` always allowed) |
| `DB_PATH` | `/data/egress-guard.db` | SQLite database file path |
| `APP_PASSWORD` | *(unset)* | Password protecting UI/API (logs loud warning if unset) |
| `SESSION_SECRET` | *(random)* | Secret for HMAC-SHA256 session cookies (ephemeral if unset) |
| `SESSION_TTL_SECS` | `604800` | Session cookie lifetime in seconds (minimum `60`) |
| `COOKIE_SECURE` | `false` | Add `Secure` attribute to session cookie |
| `ALLOWLIST_SEED_FILE` | *(unset)* | Optional read-only plain-text seed file loaded when DB is empty |
| `LOG_RETENTION_ROWS` | `10000` | Maximum traffic log rows retained in SQLite |
| `RDNS_TTL_SECS` | `60` | Cache TTL for reverse DNS source identification |
| `RDNS_TIMEOUT_MS` | `500` | Reverse DNS lookup timeout in milliseconds |
| `RDNS_CACHE_MAX_ENTRIES` | `2048` | Maximum entries kept in the reverse DNS cache |
| `PROXY_CONNECT_TIMEOUT_SECS` | `10` | DNS resolution and upstream TCP connect timeout |
| `MAX_CONCURRENT_CONNECTIONS` | `512` | Maximum concurrent client connections accepted by the proxy |
| `PROXY_HEADER_TIMEOUT_SECS` | `30` | HTTP request header read timeout (`0` disables) |
| `PROXY_TUNNEL_IDLE_TIMEOUT_SECS` | `300` | Idle timeout for HTTPS `CONNECT` tunnels (`0` disables) |
| `PROXY_SHUTDOWN_DRAIN_SECS` | `5` | Graceful shutdown drain timeout |
| `SSE_KEEPALIVE_SECS` | `15` | SSE live-monitor keep-alive interval |
| `HEALTHCHECK_TIMEOUT_SECS` | `3` | Timeout used by `egress-guard healthcheck` |
| `AUDIT_MODE` | `false` | Log unallowlisted domains as `WOULD_DENY` instead of blocking (SSRF, port, and explicit `DENY` rules stay enforced) |
| `DEFAULT_ACTION` | `deny` | Default action when no rule matches (`deny` for allowlist mode, `allow` for record-and-block mode) |
| `AUTO_RECORD_DOMAINS` | `false` | In `DEFAULT_ACTION=allow` mode, auto-save newly accessed domains as `ALLOW` rules so any host can be flipped to `DENY` in one click |
| `ALLOWED_HTTP_PORTS` | `80,443` | Comma-separated allowed destination ports for plain HTTP requests |
| `ALLOWED_CONNECT_PORTS` | `443` | Comma-separated allowed destination ports for HTTPS `CONNECT` tunnels |
| `NORMALIZE_COMPOSE_NAMES` | `true` | Simplify Docker Compose PTR names (e.g. `stack-hermes-1` → `hermes`) |
| `METRICS_PUBLIC` | `false` | Expose Prometheus `GET /metrics` without authentication |
| `RUST_LOG` | `info` | Tracing log filter (`error`, `warn`, `info`, `debug`) |

### Flexible Policy Workflow (No Hardcoding)

- **Empty by default**: no domains are pre-allowed unless you provide `ALLOWLIST_SEED_FILE` or add rules via UI/API.
- **Default-Allow + Auto-Record**: set `DEFAULT_ACTION=allow` and `AUTO_RECORD_DOMAINS=true` (or toggle both in the Web UI topbar). New domains are allowed and automatically recorded in **Rules** as `ALLOW` — click the `ALLOW` pill (or **Block** on any Live Traffic row) to flip any domain to `DENY` immediately. Explicit `DENY` rules (`!domain` in plain-text import/export) always override `ALLOW` rules and `default_allow`.
- **Switch back anytime**: once discovered domains are recorded, toggle `Policy` back to `Deny-Default` with zero restart.

### Metrics & Operations

- **Prometheus metrics**: `GET /api/metrics` (authenticated) and `GET /metrics` (authenticated unless `METRICS_PUBLIC=true`) expose `egress_guard_up`, `egress_guard_audit_mode`, `egress_guard_active_connections`, `egress_guard_active_tunnels`, `egress_guard_allowlist_rules_active`, `egress_guard_requests_total`, `egress_guard_bytes_sent_total`, and `egress_guard_bytes_received_total`.
- **Log export & clear**: `GET /api/logs/export?format=csv|json` downloads filtered logs; `DELETE /api/logs` clears traffic history.
- **Live policy settings**: `GET /api/settings` and `PATCH /api/settings` (`default_action`, `auto_record_domains`, `audit_mode`) persist to SQLite and apply immediately without restarting.

### Automated Updates

- **Update workflow** (`.github/workflows/update-deps.yml`): runs **daily at 03:00 UTC** (or manually via `workflow_dispatch`) to check for a new stable Rust release and builder image digest rebuilds (updating `rust-toolchain.toml`, `Cargo.toml`, and `Dockerfile` only after verifying `rust:<version>-trixie` exists on Docker Hub), check `dtolnay/rust-toolchain` commit SHA, run `cargo update`, verify `fmt`/`clippy`/`test` and `docker buildx build --platform linux/amd64`, open a Pull Request with a summary of changed crates, and automatically squash-merge it (can be disabled on manual runs via `auto_merge: false`).
- **Dependabot** (`.github/dependabot.yml`): runs **daily at 05:00 UTC** (staggered from `update-deps.yml` to avoid `Cargo.lock` conflicts) for `cargo` (grouped minor/patch), `docker` (`distroless` digest updates; `rust` is ignored because `update-deps.yml` manages it), and pinned `github-actions` (grouped minor/patch).
- **Dependabot auto-merge** (`.github/workflows/dependabot-auto-merge.yml`): automatically squash-merges verified Dependabot `minor`/`patch`/digest PRs once `CI` passes, while leaving `semver-major` PRs open for manual review.
- **Required repo settings**:
  - Enable **Settings → Actions → General → Allow GitHub Actions to create and approve pull requests** so the update workflow can open PRs.
  - If `main` uses branch protection / required checks, also enable **Settings → General → Pull Requests → Allow auto-merge**.
- **Recommended repo secret (`UPDATE_DEPS_TOKEN`)**: add a fine-grained PAT or GitHub App token with `contents: write`, `pull-requests: write`, and `workflows: write` so `update-deps.yml` PRs trigger `ci.yml`, auto-merged PRs trigger `release.yml` to rebuild & push `:latest`, and Dependabot `.github/workflows/` updates can be auto-merged too.

## Local Development & Testing

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Build the container image:

```bash
docker build -t egress-guard:local .
```
