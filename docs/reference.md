# Configuration Reference

Agbero uses [HCL](https://github.com/hashicorp/hcl) (HashiCorp Configuration Language) for all configuration. HCL is human-readable, supports comments, and allows expressions including environment variable interpolation.

The main configuration file is typically named `agbero.hcl`. Host-specific configurations are separate files placed in the `hosts_dir`.

---

## Value Interpolation

Any `Value`-typed field supports three resolution forms:

| Form | Example | Resolves to |
|------|---------|-------------|
| Plain string | `"hello"` | The literal string `"hello"` |
| Environment variable | `"env.MY_VAR"` | The value of `$MY_VAR` at runtime |
| Keeper secret | `"ss://namespace/key"` | The secret stored in the keeper under `namespace/key` |

**Namespace and key naming rules:**

| Part | Valid characters | Length |
|------|-----------------|--------|
| Namespace | `a-z A-Z 0-9 _ -` | 3–64 characters |
| Key | `a-z A-Z 0-9 _ . -` | 1–128 characters |

**Reserved namespaces** — cannot be accessed via user config or the Keeper API:

| Namespace | Used for |
|-----------|----------|
| `internal` and `internal/*` | Agbero's internal keys (Ed25519 auth key, admin secrets, TOTP seeds) |
| `vault://` scheme | Internally managed vault secrets |

Attempting to set a key in a reserved namespace via the API returns `403 Forbidden`.

```hcl
# All three forms work anywhere a Value is accepted
headers = {
  "X-Static"  = "my-fixed-value"              # plain string
  "X-Env"     = "env.API_KEY"                 # from environment
  "X-Secret"  = "ss://integrations/api-key"   # from keeper
}
```

> **Backwards compatibility:** The legacy `env:VAR` form (colon syntax) is also accepted.

If an environment variable is not set, the literal string is used as-is. If a keeper secret key does not exist, the raw `ss://` reference is used and a warning is logged.

---

## Global Configuration (`agbero.hcl`)

### Top-level fields

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `version` | `int` | `version` | Config file version. Currently `1`. |
| `development` | `bool` | `development` | Enable development/debug mode. |
| `env` | `map[string]Value` | `env` | Global environment variable map. |

### `bind` block

Controls which ports Agbero listens on.

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `http` | `[]string` | `http` | HTTP bind addresses, e.g. `[":80", "0.0.0.0:8080"]` |
| `https` | `[]string` | `https` | HTTPS bind addresses, e.g. `[":443"]` |
| `redirect` | `Enabled` | `redirect` | Auto-redirect HTTP → HTTPS when both are configured |

At least one of `http` or `https` must be provided.

### `timeouts` block

Global default timeouts (can be overridden per-route).

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `read` | `duration` | `10s` | Max time to read the request |
| `write` | `duration` | `30s` | Max time to write the response |
| `idle` | `duration` | `120s` | Keep-alive idle timeout |
| `read_header` | `duration` | `5s` | Max time to read request headers |

### `general` block

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `max_header_bytes` | `int` | `1048576` (1 MB) | Maximum size of HTTP request headers |

### `storage` block

| Field | Type | Description |
|-------|------|-------------|
| `hosts_dir` | `string` | Directory containing host config files |
| `certs_dir` | `string` | Directory for certificate storage |
| `data_dir` | `string` | Directory for runtime data (keeper.db, firewall.db, telemetry store, revocation store, etc.) |
| `work_dir` | `string` | Working directory for workers and git repos |

### `admin` block

See [Admin](#admin-block).

### `api` block

Internal API configuration (used by the admin UI and management endpoints).

### `logging` block

See [Logging](#logging-block).

### `security` block

See [Security](#security-block).

### `rate_limits` block

See [Rate Limiting](#rate_limits-block).

### `gossip` block

See [Gossip / Clustering](#gossip-block).

### `letsencrypt` block

Global Let's Encrypt defaults.

| Field | Type | Description |
|-------|------|-------------|
| `enabled` | `Enabled` | Enable Let's Encrypt |
| `email` | `string` | ACME account email |
| `staging` | `bool` | Use Let's Encrypt staging environment |
| `short_lived` | `bool` | Request short-lived certificates |

### `tunnel` block

Named outbound SOCKS5 proxy pools. A `tunnel` block is declared at global level
and referenced by name from a backend (`backend { via = "tor" }`); all outbound
connections for that backend — including health probes and hedged retries — are
dialled through the pool instead of directly. Multiple blocks are allowed and
each `name` must be unique.

```hcl
tunnel "tor" {
  enabled  = true
  protocol = "socks5"
  servers  = ["127.0.0.1:9050", "127.0.0.1:9051"]
  strategy = "round_robin"   # round_robin (default) or random
}

tunnel "vpn-exit" {
  enabled  = true
  protocol = "socks5"
  servers  = ["vpn.example.com:1080"]
  username = "myuser"
  password = "ss://network/vpn-pass"  # keep credentials in the keeper
}
```

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `enabled` | `Enabled` | `enabled` | Enable this tunnel |
| `name` | `string` | *(label)* | **Required.** Unique name used by `backend.via` |
| `protocol` | `string` | `protocol` | **Required.** Only `"socks5"` is supported |
| `servers` | `[]string` | `servers` | **Required.** One or more `host:port` SOCKS5 endpoints |
| `username` | `Value` | `username` | Optional SOCKS5 username |
| `password` | `Value` | `password` | Optional SOCKS5 password (use a `ss://` reference) |
| `strategy` | `string` | `strategy` | `round_robin` (default) or `random` |
| `timeout` | `Duration` | `timeout` | Dial timeout |

Because the tunnel replaces the transport dialer, `security.block_private_backends`
does **not** apply to tunnelled backends — the proxy resolves the destination, not
agbero. Only use tunnels you control.

### `fallback` block

Global fallback response for unmatched requests. See [Fallback](#fallback-block).

### `error_pages` block

Global custom error pages. See [ErrorPages](#error_pages-block).

---

## Host Configuration

Each host is a separate `.hcl` file in `hosts_dir`. The file may contain multiple `route` and `proxy` blocks.

### `Host` fields

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `domains` | `[]string` | `domains` | **Required.** Domain names this host responds to. Supports wildcards (`*.example.com`). |
| `accept` | `[]AcceptAlias` | `accept` blocks | Optional routing aliases. Each block is `accept "host" {}`; extra Host headers route to this host without becoming certificate identities. Never added to ACME/LE, do not bind, and must not collide with another host's domain. On `tls.mode = "auto"` host aliases are included in the local CA leaf so HTTPS works locally. A block may add `path` and `strip`; the path is matched longest-first and stripped before route matching, with `X-Forwarded-Prefix` set. Host-only and path entries for the same public host cannot be split across hosts. |
| `bind` | `[]string` | `bind` | Specific ports this host binds to (overrides global). |
| `not_found_page` | `string` | `not_found_page` | Path to custom 404 page. |
| `compression` | `bool` | `compression` | Enable gzip compression globally for this host. |
| `tls` | `TLS` | `tls` block | TLS configuration. |
| `limits` | `Limit` | `limits` block | Host-level request limits. |
| `headers` | `Headers` | `headers` block | Headers to inject on all routes. |
| `error_pages` | `ErrorPages` | `error_pages` block | Custom error pages for this host. |
| `routes` | `[]Route` | `route` blocks | HTTP route handlers. **At least one required.** |
| `proxies` | `[]Proxy` | `proxy` blocks | TCP proxy listeners. |

---

## `route` block

Routes match incoming HTTP requests by path prefix. The `path` is a label (positional).

```hcl
route "/api/v1" {
  # ...
}
```

### Route fields

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `enabled` | `Enabled` | `enabled` | Enable/disable this route |
| `path` | `string` | *(label)* | **Required.** Path prefix. Must start with `/`. |
| `env` | `map[string]Value` | `env` | Route-scoped env vars, injected into worker processes. HCL: `env = { "KEY" = "value" }` |
| `strip_prefixes` | `[]string` | `strip_prefixes` | Path prefixes to strip before proxying |
| `allowed_ips` | `[]string` | `allowed_ips` | Restrict access to these IPs/CIDRs |
| `rewrites` | `[]Rewrite` | `rewrite` blocks | URL rewrite rules |

**Exactly one** of the following engine blocks must be set:

| Block | Description |
|-------|-------------|
| `web` | Serve static files |
| `backend` | Reverse proxy to upstream servers |
| `serverless` | Execute local functions/workers |

### Auth blocks (any route)

| Block | Description |
|-------|-------------|
| `basic_auth` | HTTP Basic Authentication |
| `protect` | Agbero-hosted login form with a signed session cookie |
| `forward_auth` | Delegate auth to external service |
| `jwt_auth` | JWT Bearer token validation |
| `o_auth` | OAuth 2.0 / OIDC |

### Middleware blocks (any route)

| Block | Description |
|-------|-------------|
| `headers` | Inject/remove request and response headers |
| `cors` | Cross-Origin Resource Sharing |
| `cache` | Response caching |
| `rate_limit` | Per-route rate limiting |
| `compression` | Response compression |
| `wasm` | WebAssembly middleware |
| `rewrite` | URL path rewrites |
| `firewall` | Per-route firewall rules |
| `error_pages` | Custom error pages |
| `fallback` | Fallback responses |
| `timeouts` | Per-route timeout overrides |
| `health_check` | Upstream health checks (proxy routes only) |
| `circuit_breaker` | Circuit breaker (proxy routes only) |

---

## `backend` block

Configures reverse proxy backends.

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `enabled` | `Enabled` | `enabled` | Enable this backend config |
| `strategy` | `string` | `strategy` | Load balancing strategy (see below) |
| `keys` | `[]string` | `keys` | Custom hash keys for consistent/hash strategies |
| `servers` | `[]Server` | `server` blocks | Upstream backend servers |
| `via` | `string` | `via` | Name of a global `tunnel` block; all outbound connections for this backend go through that SOCKS5 pool |
| `tunnel` | `string` | `tunnel` | Inline single-server SOCKS5 URL, e.g. `"socks5://user:pass@127.0.0.1:9050"`. Mutually exclusive with `via` |
| `idempotent` | `bool` | `idempotent` | Mark the backend safe for speculative (hedged) retries. Only enable for GET/HEAD-style handlers |

**Strategies:** `round_robin` (default), `random`, `least_conn`, `weighted_least_conn`, `ip_hash`, `url_hash`, `least_response_time`, `power_of_two`, `consistent_hash`, `adaptive`, `sticky`.

### `server` block (inside `backend`)

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `address` | `Address` | *(attr)* | **Required.** Backend address. Schemes: `http://`, `https://`, `tcp://`. |
| `weight` | `int` | `weight` | Relative weight (default: `1`) |
| `max_connections` | `int64` | `max_connections` | Maximum concurrent connections to this server. Independently of it, each route of each host serves at most 1024 requests at once; WebSockets, event streams and `streaming` routes do not count. A request that gets no slot within 500 ms is answered with 503 |
| `criteria` | `Criteria` | `criteria` block | Routing criteria for selective targeting |
| `streaming` | `Streaming` | `streaming` block | HTTP streaming configuration |

### `criteria` block

| Field | Type | Description |
|-------|------|-------------|
| `source_ips` | `[]string` | Only route to this server from these IPs/CIDRs |
| `headers` | `map[string]string` | Only route to this server when these headers match |

### `streaming` block

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | `Enabled` | — | Enable streaming mode |
| `flush_interval` | `duration` | `100ms` | How often to flush buffered data |

---

## `web` block

Serves static files from a local directory or Git repository.

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `enabled` | `Enabled` | `enabled` | Enable web serving |
| `root` | `WebRoot` | `root` | **Required** (unless `git` is enabled). Root directory path. |
| `index` | `[]string` | `index` | Index filenames to look up (default: `["index.html"]`) |
| `listing` | `bool` | `listing` | Enable directory listing |
| `spa` | `bool` | `spa` | SPA mode: fall back to `index.html` for unmatched paths |
| `php` | `PHP` | `php` block | PHP-FPM integration |
| `git` | `Git` | `git` block | Primary Git repository source |
| `mount` | `[]WebMount` | `mount` blocks | Additional path-prefix roots or Git deployments |
| `markdown` | `Markdown` | `markdown` block | Markdown rendering |

### `git` block

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `enabled` | `Enabled` | `enabled` | Enable Git source |
| `id` | `string` | `id` | **Required.** Unique identifier for this git source |
| `url` | `string` | `url` | Repository URL. Required for `pull` and `both`; optional for `push` (push-only mode) |
| `branch` | `string` | `branch` | Branch to clone (default: repo default) |
| `mode` | `string` | `mode` | Deployment trigger: `auto` (default), `pull`, `push`, or `both`. `auto` derives the mode from `interval`/`secret` exactly as earlier versions did |
| `secret` | `Value` | `secret` | Webhook secret. Required for `push` and `both` |
| `interval` | `Duration` | `interval` | Polling interval. Required for `pull` and `both` |
| `work_dir` | `string` | `work_dir` | Local directory for git checkout |
| `sub_dir` | `string` | `sub_dir` | Subdirectory within the repo to serve |
| `auth` | `GitAuth` | `auth` block | Repository authentication |

### `web.mount` block

A mount serves one path prefix from its own root or Git deployment. Mounts are
matched longest-prefix-first; the matched prefix is stripped before the request
is resolved against the mount root. Unmatched requests use the primary `web.root`
or `web.git` source.

```hcl
web {
  root = "/var/www/wo"

  mount "/site1" {
    root = "/var/www/wo/site1"
  }

  mount "/site2" {
    git {
      enabled  = "on"
      mode     = "pull"
      id       = "wo-site2"
      url      = "https://github.com/example/site2.git"
      interval = "5m"

      auth {
        type     = "basic"
        username = "x-access-token"
        password = "ss://deploy/github-site2-token"
      }
    }
  }
}
```

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `path` | `string` | *(label)* | **Required.** Path prefix, starting with `/`; `"/"` is not allowed |
| `root` | `string` | `root` | Static directory to serve for this mount |
| `git` | `Git` | `git` block | Git deployment to serve for this mount; overrides `root` |

Either `root` or an enabled `git` block is required. Mount paths must be unique.
Each mount has its own `git.auth` block, so a private mount can use an HTTPS
token, an SSH deploy key, or the SSH agent independently of the other mounts.
Directory listing, SPA, index, markdown, PHP, cache, and nonce settings are
inherited from the parent `web` block.

### `git.auth` block

| Field | Type | Description |
|-------|------|-------------|
| `type` | `string` | Auth type: `basic`, `ssh-key`, `ssh-agent` |
| `username` | `string` | Username for basic auth. For GitHub HTTPS tokens this is a placeholder such as `x-access-token`, **not** the token itself |
| `password` | `Value` | Password or access token. Put the GitHub/GitLab token here |
| `ssh_key` | `Value` | SSH private key (PEM format) |
| `ssh_key_passphrase` | `Value` | Passphrase for encrypted SSH key |

### `markdown` block

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `enabled` | `Enabled` | `enabled` | Enable markdown rendering |
| `unsafe` | `Enabled` | `unsafe` | Allow raw HTML in markdown |
| `toc` | `Enabled` | `toc` | Generate table of contents |
| `extensions` | `[]string` | `extensions` | Goldmark extensions |
| `template` | `string` | `template` | Custom HTML template path |
| `view` | `string` | `view` | Set to `"browse"` to enable directory browse mode |
| `highlight` | `Highlight` | `highlight` block | Code syntax highlighting |

### `php` block

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `enabled` | `Enabled` | `enabled` | Enable PHP-FPM |
| `address` | `string` | `address` | PHP-FPM address: `host:port` or `unix:/path/to/sock` |

---

## `serverless` block

Runs local functions as HTTP endpoints or background workers.

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `enabled` | `Enabled` | `enabled` | Enable serverless mode |
| `root` | `string` | `root` | Root directory for function files |
| `replays` | `[]Replay` | `replay` blocks | Outbound HTTP proxy endpoint definitions |
| `workers` | `[]Work` | `work` blocks | Background worker definitions |

### `replay` block (inside `serverless`)

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `name` | `string` | *(label)* | **Required.** Endpoint name. Reachable at `{route-path}/{name}` |
| `enabled` | `Enabled` | `enabled` | Enable this endpoint |
| `url` | `string` | `url` | **Required.** Target URL |
| `method` | `string` | `method` | HTTP method |
| `headers` | `map[string]string` | `headers` | Static request headers. Values support `env.VAR` and `ss://ns/key` for keeper secrets |
| `query` | `map[string]Value` | `query` | Static query parameters. Values support `env.VAR` and `ss://ns/key` |
| `forward_query` | `bool` | `forward_query` | Forward incoming query params to the upstream |
| `timeout` | `Duration` | `timeout` | Request timeout (default: `30s`) |
| `cache` | `Cache` | `cache` block | Cache upstream responses |
| `env` | `map[string]Value` | `env` | Environment variables for value resolution |
| `allowed_domains` | `[]string` | `allowed_domains` | Allowed outbound domains in relay mode. Supports `*.domain.com` wildcards. Private/loopback IPs always blocked. Never use `"*"` in production. |
| `strip_headers` | `Enabled` | `strip_headers` | Strip upstream CORS and security headers, re-add permissive CORS |
| `referer_mode` | `string` | `referer_mode` | `auto` (default — target origin), `fixed` (use `referer_value`), `forward` (pass client referer), `none` (omit) |
| `referer_value` | `string` | `referer_value` | Fixed Referer value used when `referer_mode = "fixed"` |

### `work` block (inside `serverless`)

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `name` | `string` | *(label)* | **Required.** Worker name |
| `engine` | `string` | `engine` | Runtime hint |
| `command` | `[]string` | `command` | **Required.** Command and arguments |
| `env` | `map[string]Value` | `env` | Environment variables |
| `background` | `bool` | `background` | Run as background process |
| `restart` | `string` | `restart` | Restart policy: `always`, `on-failure`, `never` |
| `run_once` | `bool` | `run_once` | Execute exactly once at startup |
| `schedule` | `string` | `schedule` | Cron schedule expression |
| `timeout` | `Duration` | `timeout` | Execution timeout |
| `cache` | `Cache` | `cache` block | Result caching |

---

## `proxy` block (TCP/L4)

Defines a TCP proxy listener on the host.

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `enabled` | `Enabled` | `enabled` | Enable this proxy |
| `name` | `string` | *(label)* | **Required.** Proxy name |
| `listen` | `string` | `listen` | **Required.** Listen address (e.g. `:5432`) |
| `sni` | `string` | `sni` | SNI hostname pattern for TLS pass-through routing |
| `strategy` | `string` | `strategy` | Load balancing strategy |
| `proxy_protocol` | `bool` | `proxy_protocol` | Enable PROXY protocol |
| `max_connections` | `int64` | `max_connections` | Max concurrent connections |
| `backends` | `[]Server` | `backend` blocks | Upstream TCP backends (use `tcp://` scheme) |
| `health_check` | `TCPHealthCheck` | `health_check` block | TCP health check |

### `health_check` block (TCP)

| Field | Type | Description |
|-------|------|-------------|
| `enabled` | `Enabled` | Enable health checking |
| `interval` | `Duration` | Check interval |
| `timeout` | `Duration` | Check timeout |
| `send` | `string` | String to send to backend |
| `expect` | `string` | Expected response string |

---

## `tls` block

Configures TLS for a host.

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `mode` | `TlsMode` | `mode` | TLS mode: `none`, `local`, `auto`, `letsencrypt`, `custom_ca` |
| `client_auth` | `string` | `client_auth` | mTLS mode: `none`, `request`, `require`, `require_and_verify`, `verify_if_given` |
| `client_cas` | `[]string` | `client_cas` | Absolute paths to client CA PEM files |
| `local` | `LocalCert` | `local` block | Manual certificate paths |
| `letsencrypt` | `LetsEncrypt` | `letsencrypt` block | ACME configuration |
| `custom_ca` | `CustomCA` | `custom_ca` block | Internal CA configuration |

**Default mode:** `letsencrypt` (if not specified).

### `tls.local` block

| Field | Type | Description |
|-------|------|-------------|
| `enabled` | `Enabled` | Enable manual cert |
| `cert_file` | `string` | Absolute path to certificate PEM file |
| `key_file` | `string` | Absolute path to private key PEM file |

### `tls.letsencrypt` block

| Field | Type | Description |
|-------|------|-------------|
| `enabled` | `Enabled` | Enable ACME |
| `email` | `string` | ACME account email |
| `staging` | `bool` | Use staging environment |
| `short_lived` | `bool` | Request short-lived certs |
| `pebble` | `Pebble` | Pebble ACME test server config |

### `tls.custom_ca` block

| Field | Type | Description |
|-------|------|-------------|
| `enabled` | `Enabled` | Enable custom CA |
| `root` | `string` | Absolute path to CA root PEM file |

---

## `health_check` block (HTTP)

Active HTTP health checking for proxy routes.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | `Enabled` | — | Enable health checking |
| `path` | `string` | — | **Required.** Health check URL path |
| `interval` | `Duration` | `10s` | Check interval |
| `timeout` | `Duration` | `5s` | Check timeout (must be ≤ interval) |
| `threshold` | `int` | `3` | Consecutive failures before marking unhealthy |
| `method` | `string` | `GET` | HTTP method |
| `headers` | `map[string]string` | — | Custom headers to send |
| `expected_status` | `[]int` | `[200]` | Acceptable status codes |
| `expected_body` | `string` | — | Expected substring in response body |
| `latency_baseline_ms` | `int32` | — | Baseline latency for degradation detection |
| `latency_degraded_factor` | `float64` | — | Factor above baseline considered degraded |
| `accelerated_probing` | `bool` | `false` | Probe faster after failures |
| `synthetic_when_idle` | `bool` | `false` | Generate synthetic checks when no real traffic |

---

## `circuit_breaker` block

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | `Enabled` | — | Enable circuit breaker |
| `threshold` | `int` | `5` | Failure count to open the circuit |
| `duration` | `Duration` | `30s` | How long the circuit stays open |

---

## `rate_limit` block (per-route)

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `enabled` | `Enabled` | `enabled` | Enable rate limiting |
| `ignore_global` | `bool` | `ignore_global` | Skip global rate limit rules |
| `use_policy` | `string` | `use_policy` | Name of a global policy to apply |
| `rule` | `RateRule` | `rule` block | Inline rate limit rule |

### `rate_limits` block (global)

| Field | Type | Description |
|-------|------|-------------|
| `enabled` | `Enabled` | Enable global rate limiting |
| `ttl` | `Duration` | Entry TTL |
| `max_entries` | `int` | Maximum tracked entries |
| `rules` | `[]RateRule` | `rule` blocks — named global rules |
| `policies` | `[]RatePolicy` | `policy` blocks — named reusable policies |

### `rule` block

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `name` | `string` | *(label)* | Rule name |
| `enabled` | `Enabled` | `enabled` | Enable this rule |
| `prefixes` | `[]string` | `prefixes` | Apply only to these path prefixes |
| `methods` | `[]string` | `methods` | Apply only to these HTTP methods |
| `requests` | `int` | `requests` | Max requests per window |
| `window` | `Duration` | `window` | Time window |
| `burst` | `int` | `burst` | Burst allowance (must be ≥ `requests`) |
| `key` | `string` | `key` | Header name to use as rate-limit key (blank = IP) |

### `policy` block

Same as `rule` but named (via label) for reuse across routes via `use_policy`.

---

## `cors` block

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | `Enabled` | — | Enable CORS |
| `allowed_origins` | `[]string` | — | Allowed origins (use `["*"]` for any) |
| `allowed_methods` | `[]string` | — | Allowed HTTP methods |
| `allowed_headers` | `[]string` | — | Allowed request headers |
| `exposed_headers` | `[]string` | — | Headers exposed to browser |
| `allow_credentials` | `bool` | `false` | Allow cookies/auth (cannot combine with `*` origin) |
| `max_age` | `int` | — | Preflight cache duration in seconds |

---

## `cache` block

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `enabled` | `Enabled` | `enabled` | Enable caching |
| `driver` | `string` | `driver` | `memory` or `redis` |
| `ttl` | `Duration` | `ttl` | Cache entry TTL |
| `methods` | `[]string` | `methods` | HTTP methods to cache |
| `memory` | `MemoryCache` | `memory` block | Memory cache options |
| `redis` | `RedisCache` | `redis` block | Redis cache options |

### `memory` block

| Field | Type | Description |
|-------|------|-------------|
| `max_items` | `int` | Maximum cached items |

### `redis` block (cache)

| Field | Type | Description |
|-------|------|-------------|
| `host` | `string` | Redis host |
| `port` | `int` | Redis port |
| `password` | `string` | Redis password |
| `db` | `int` | Redis database number |
| `key_prefix` | `string` | Key prefix for cache entries |

---

## `compression` block

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | `Enabled` | — | Enable compression |
| `type` | `string` | `gzip` | `gzip` or `brotli` |
| `level` | `int` | — | Compression level. Gzip: 0–9. Brotli: 0–11. |

---

## `headers` block

| Field | Type | Description |
|-------|------|-------------|
| `enabled` | `Enabled` | Enable header manipulation |
| `request` | `Header` | Modify request headers |
| `response` | `Header` | Modify response headers |

### `Header` (request/response)

| Field | Type | Description |
|-------|------|-------------|
| `enabled` | `Enabled` | Enable this direction |
| `set` | `map[string]string` | Set header (overwrite existing) |
| `add` | `map[string]string` | Add header (keep existing) |
| `remove` | `[]string` | Remove headers by name |

---

## `wasm` block

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `enabled` | `Enabled` | `enabled` | Enable WASM middleware |
| `module` | `string` | `module` | **Required.** Absolute path to `.wasm` file |
| `config` | `map[string]string` | `config` | Key-value config passed to module |
| `max_body_size` | `int64` | `max_body_size` | Max body size accessible to module |
| `access` | `[]string` | `access` | Capabilities: `headers`, `body`, `method`, `uri`, `config` |

---

## `firewall` block

### Global (`security.firewall`)

| Field | Type | Description |
|-------|------|-------------|
| `rules` | `[]Rule` | Firewall rules |
| `defaults` | `Defaults` | `dynamic` and `static` blocks: default `action` and `duration` for rules of that type |

### Route-level (`route.firewall`)

| Field | Type | Description |
|-------|------|-------------|
| `status` | `Enabled` | Enable firewall on this route |
| `rules` | `[]Rule` | Route-specific rules |

### `rule` block

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `name` | `string` | *(label)* | **Required.** Rule name |
| `description` | `string` | `description` | Human-readable description |
| `type` | `string` | `type` | `static`, `dynamic`, or `whitelist` |
| `action` | `string` | `action` | `block`, `throttle`, or `allow` |
| `duration` | `Duration` | `duration` | How long a match bans the client. `"0"` = permanent. Unset: the default for the rule type, else 24h |
| `priority` | `int` | `priority` | Lower number = higher priority |
| `match` | `Match` | `match` block | Match conditions |

### `match` block

| Field | Type | Description |
|-------|------|-------------|
| `enabled` | `Enabled` | Enable this match |
| `ip` | `[]string` | IP/CIDR match |
| `path` | `[]string` | Path match |
| `methods` | `[]string` | HTTP method match |
| `any` | `[]Condition` | Match if any condition is true |
| `all` | `[]Condition` | Match if all conditions are true |
| `none` | `[]Condition` | Match if no condition is true |
| `extract` | `Extract` | Extract a value for further matching |
| `threshold` | `Threshold` | Threshold-based matching |

### `Condition` block (`any`/`all`/`none`)

| Field | Type | Description |
|-------|------|-------------|
| `enabled` | `Enabled` | Enable this condition |
| `location` | `string` | Where to look: `ip`, `path`, `method`, `header`, `query`, `body`, `uri`, `bot` |
| `key` | `string` | Header name or query key |
| `operator` | `string` | Comparison operator |
| `value` | `string` | Value to compare |
| `pattern` | `string` | Regex pattern |
| `negate` | `bool` | Negate the match |
| `ignore_case` | `bool` | Case-insensitive comparison |

### `threshold` block (match)

| Field | Type | Description |
|-------|------|-------------|
| `enabled` | `Enabled` | Enable threshold |
| `count` | `int` | Threshold count |
| `window` | `Duration` | Time window |
| `track_by` | `string` | What to track: `ip`, `header:Name`, etc. |
| `group_by` | `string` | Grouping dimension |
| `on_exceed` | `string` | Action when exceeded |

---

## `basic_auth` block

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `enabled` | `Enabled` | `enabled` | Enable Basic Auth |
| `users` | `[]string` | `users` | User list as `"username:$2a$..."` (bcrypt) or `"username:ss://namespace/key"` (Keeper reference) |
| `realm` | `string` | `realm` | Auth realm (shown in browser dialog) |

---

## `protect` block

Route-local login form with a signed, HttpOnly session cookie. The login and
logout endpoints are derived below the route:

- `<route>/_agbero/login`
- `<route>/_agbero/logout`

`protect` is mutually exclusive with `basic_auth`, `forward_auth`,
`jwt_auth`, and `o_auth` on the same route, and requires a concrete (non-wildcard)
route path.

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `enabled` | `Enabled` | `enabled` | Enable the Agbero login form |
| `title` | `string` | `title` | Display title on the login page (HTML-escaped) |
| `users` | `[]string` | `users` | User list as `"username:$2a$..."` (bcrypt) or `"username:ss://namespace/key"` (Keeper reference) |
| `session_ttl` | `Duration` | `session_ttl` | Session lifetime (default `8h`) |
| `cookie_name` | `string` | `cookie_name` | Optional cookie name; Agbero derives a route-scoped name when empty |

The Admin UI's **Intercept** page manages both auth blocks, generates
bcrypt hashes server-side, stores them in Keeper, and rewrites only the targeted
route block with `hclwrite` so comments and unrelated settings are preserved.

---

## `jwt_auth` block

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `enabled` | `Enabled` | `enabled` | Enable JWT auth |
| `secret` | `Value` | `secret` | **Required.** HMAC secret or RSA public key |
| `issuer` | `string` | `issuer` | Expected `iss` claim |
| `audience` | `string` | `audience` | Expected `aud` claim. **Enforced** — a token whose `aud` does not contain this value is rejected with `invalid_audience`, so tokens minted for another service on the same secret cannot be replayed here. Leave empty to skip the check. |
| `claims_to_headers` | `map[string]string` | `claims_to_headers` | Map JWT claim → request header. In JSON payloads (API/admin wizard) the key is `claim_map` — the HCL attribute name is not accepted there. |

---

## `forward_auth` block

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `enabled` | `Enabled` | `enabled` | Enable forward auth |
| `name` | `string` | *(label)* | Auth handler name |
| `url` | `string` | `url` | **Required.** Auth service URL |
| `on_failure` | `string` | `on_failure` | **Required.** `allow` or `deny` |
| `timeout` | `Duration` | `timeout` | **Required.** Request timeout |
| `tls` | `ForwardTLS` | `tls` block | TLS for auth service connection |
| `request` | `ForwardAuthRequest` | `request` block | Request forwarding options |
| `response` | `ForwardAuthResponse` | `response` block | Response handling |

### `forward_auth.request` block

| Field | Type | Description |
|-------|------|-------------|
| `enabled` | `Enabled` | Enable request forwarding config |
| `headers` | `[]string` | Headers to forward to auth service |
| `method` | `string` | Override HTTP method for auth request |
| `forward_method` | `bool` | Forward original request method |
| `forward_uri` | `bool` | Forward original request URI |
| `forward_ip` | `bool` | Forward client IP |
| `body_mode` | `string` | `none`, `metadata`, or `limited` |
| `max_body` | `int64` | Max body bytes to forward (for `limited` mode) |
| `cache_key` | `[]string` | Headers to include in auth cache key |

### `forward_auth.response` block

| Field | Type | Description |
|-------|------|-------------|
| `enabled` | `Enabled` | Enable response handling |
| `copy_headers` | `[]string` | Auth response headers to copy to upstream request |
| `cache_ttl` | `Duration` | How long to cache auth decisions |

### `forward_auth.tls` block

| Field | Type | Description |
|-------|------|-------------|
| `enabled` | `Enabled` | Enable custom TLS for auth connection |
| `insecure_skip_verify` | `bool` | Skip certificate verification |
| `client_cert` | `Value` | Client certificate PEM |
| `client_key` | `Value` | Client key PEM |
| `ca` | `Value` | CA certificate PEM |

---

## `o_auth` block

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `enabled` | `Enabled` | `enabled` | Enable OAuth |
| `provider` | `string` | `provider` | **Required.** `google`, `github`, or `oidc` |
| `client_id` | `string` | `client_id` | **Required.** OAuth client ID |
| `client_secret` | `Value` | `client_secret` | **Required.** OAuth client secret |
| `redirect_url` | `string` | `redirect_url` | **Required.** OAuth callback URL |
| `cookie_secret` | `Value` | `cookie_secret` | **Required.** Session cookie secret (min 16 chars) |
| `auth_url` | `string` | `auth_url` | Authorization endpoint (OIDC) |
| `token_url` | `string` | `token_url` | Token endpoint (OIDC) |
| `user_api_url` | `string` | `user_api_url` | User info endpoint (OIDC) |
| `scopes` | `[]string` | `scopes` | OAuth scopes |
| `email_domains` | `[]string` | `email_domains` | Restrict to these email domains |

---

## `gossip` block

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `enabled` | `Enabled` | `enabled` | Enable gossip clustering |
| `port` | `int` | `port` | Gossip port (default: `7946`) |
| `secret_key` | `Value` | **Required when `enabled`.** AES encryption key: 16, 24, or 32 bytes (or an `env.`/`b64.`/`ss://` reference). An unkeyed cluster would accept unauthenticated config, certificate and secret injection from any peer that can reach the gossip port, so startup is refused. |
| `seeds` | `[]string` | `seeds` | Seed node addresses (`host:port`) |
| `ttl` | `int` | `ttl` | Gossip TTL |
| `shared_state` | `SharedState` | `shared_state` block | Distributed state backend |

### `shared_state` block

| Field | Type | Description |
|-------|------|-------------|
| `enabled` | `Enabled` | Enable shared state |
| `driver` | `string` | `memory` or `redis` |
| `redis` | `RedisState` | `redis` block — Redis connection |

---

## `admin` block

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `enabled` | `Enabled` | `enabled` | Enable admin server |
| `address` | `string` | `address` | **Required.** Bind address (e.g. `:9090`) |
| `allowed_ips` | `[]string` | `allowed_ips` | IP allowlist for admin access |
| `basic_auth` | `BasicAuth` | `basic_auth` block | Basic auth for admin |
| `forward_auth` | `ForwardAuth` | `forward_auth` block | Forward auth for admin |
| `jwt_auth` | `JWTAuth` | `jwt_auth` block | JWT auth for admin |
| `o_auth` | `OAuth` | `o_auth` block | OAuth for admin |
| `totp` | `TOTP` | `totp` block | TOTP two-factor authentication for admin logins |
| `pprof` | `Pprof` | `pprof` block | Go pprof server |
| `telemetry` | `Telemetry` | `telemetry` block | Telemetry export |

### `totp` block

| Field | Type | Description |
|-------|------|-------------|
| `enabled` | `Enabled` | Require TOTP code during admin login |

Setup with `agbero admin totp setup --user <username>`. See [Security Guide](./security.md).

### `pprof` block

| Field | Type | Description |
|-------|------|-------------|
| `enabled` | `Enabled` | Enable pprof |
| `bind` | `string` | Bind address or port (e.g. `:6060`) |

---

## `logging` block

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `enabled` | `Enabled` | `enabled` | Enable access logging |
| `level` | `string` | `level` | `debug`, `info`, `warn`, `error` |
| `diff` | `Enabled` | `diff` | Log only fields that changed between requests |
| `deduplicate` | `Enabled` | `deduplicate` | Suppress duplicate log lines |
| `truncate` | `Enabled` | `truncate` | Truncate long values |
| `bot_checker` | `Enabled` | `bot_checker` | Annotate bot requests |
| `skip` | `[]string` | `skip` | Path prefixes to exclude from logs |
| `include` | `[]string` | `include` | Only log these path prefixes |
| `file` | `FileLog` | `file` block | File-based logging |
| `victoria` | `Victoria` | `victoria` block | VictoriaMetrics/VictoriaLogs export |
| `prometheus` | `Prometheus` | `prometheus` block | Prometheus metrics endpoint |

### `file` block

| Field | Type | Description |
|-------|------|-------------|
| `enabled` | `Enabled` | Enable file logging |
| `path` | `string` | Log file path |
| `batch_size` | `int` | Write batch size |
| `rotate_size` | `int64` | Rotate at this file size (bytes) |

### `victoria` block

| Field | Type | Description |
|-------|------|-------------|
| `enabled` | `Enabled` | Enable Victoria export |
| `url` | `string` | VictoriaMetrics/VictoriaLogs endpoint URL |
| `batch_size` | `int` | Batch size for log shipping |

### `prometheus` block

| Field | Type | Description |
|-------|------|-------------|
| `enabled` | `Enabled` | Enable Prometheus metrics |
| `path` | `string` | Metrics endpoint path (default: `/metrics`) |

---

## `security` block

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `enabled` | `Enabled` | `enabled` | Enable security features |
| `allow` | `Allow` | `allow` block | Trusted proxies and the serverless command allow-list |
| `block_private_backends` | `bool` | `block_private_backends` | Refuse backend connections to private/loopback/link-local IPs (SSRF). Auto-API routes always enforce this |
| `firewall` | `Firewall` | `firewall` block | Global firewall configuration |
| `waf` | `WAF` | `waf` block | Coraza WAF configuration |
| `keeper` | `Keeper` | `keeper` block | Keeper (encrypted secret store) configuration |

### `security.allow` block

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `proxies` | `[]string` | *(empty)* | Trusted upstream proxy IPs/CIDRs. `X-Forwarded-For` is only read when the immediate peer is in this list. **There is no `security.trusted_proxies` key** — an unknown attribute is silently ignored by the decoder. |
| `commands` | `[]string` | `["echo"]` | Bare executable names the serverless orchestrator may run (`^[a-z][a-z0-9_-]*$`). An empty list means nothing can be executed. |
| `serverless_git` | `Enabled` | `off` | Opt in to git-backed serverless workers. A compromised repository is equivalent to remote code execution on the host, so this is off by default. |


### `security.keeper` block

| Field | Type | Description |
|-------|------|-------------|
| `enabled` | `Enabled` | Enable the keeper. Agbero will not start without a usable keeper. |
| `passphrase` | `Value` | Master passphrase to unlock the keeper. Prefer `"env.AGBERO_KEEPER_PASSPHRASE"` or a systemd credential over plaintext. |
| `passphrase_file` | `string` | Legacy/existing path to a passphrase file. New installs do not create one. Resolution order: systemd credential, `passphrase`, `passphrase_file`, `AGBERO_KEEPER_PASSPHRASE`, `AGBERO_PASSPHRASE`, interactive prompt, locked service/manual unlock. |
| `auto_lock` | `Duration` | Automatically lock the keeper after this period of inactivity. When locked, all `ss://` references return their literal string until unlocked via `POST /api/v1/keeper/unlock`. |
| `logging` | `Enabled` | Log every keeper open, read, write, and delete at INFO level. |
| `audit` | `Enabled` | Detailed audit trail: logs the key name on every secret read and write. Higher log volume but useful for compliance. |

---

## `error_pages` block

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `pages` | `map[string]string` | `pages` | Map of HTTP status code → file path |
| `default` | `string` | `default` | Default error page for unmatched codes |

---

## `fallback` block

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `enabled` | `Enabled` | `enabled` | Enable fallback |
| `type` | `string` | `type` | **Required.** `static`, `redirect`, or `proxy` |
| `status_code` | `int` | `status_code` | HTTP status for static fallback |
| `body` | `string` | `body` | Response body for `static` type |
| `content_type` | `string` | `content_type` | Content-Type for `static` type |
| `redirect_url` | `string` | `redirect_url` | Redirect target for `redirect` type |
| `proxy_url` | `string` | `proxy_url` | Proxy target for `proxy` type |
| `cache_ttl` | `int` | `cache_ttl` | Cache duration in seconds |

---

## `rewrite` block

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `pattern` | `string` | `pattern` | **Required.** Go regular expression |
| `target` | `string` | `target` | **Required.** Replacement string (supports capture groups `$1`, `$2`, …) |

---

## `limits` block

| Field | Type | HCL key | Description |
|-------|------|---------|-------------|
| `max_body_size` | `int64` | `max_body_size` | Maximum request body size in bytes |

---

## Type Reference

| Type | Description |
|------|-------------|
| `Enabled` | Boolean-like: `true`/`false` or `"active"`/`"inactive"` |
| `Value` | String supporting `"env.VAR"` (environment variable), `"ss://ns/key"` (keeper secret), or a plain literal. Legacy `"env:VAR"` colon form also accepted. |
| `Duration` | Go duration string: `"10s"`, `"5m"`, `"1h30m"` |
| `Address` | `[scheme://]host[:port]` — scheme: `http`, `https`, `tcp` |
| `WebRoot` | Directory path string |
| `TlsMode` | One of: `none`, `local`, `auto`, `letsencrypt`, `custom_ca` |