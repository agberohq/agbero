# Agbero Global Configuration (agbero.hcl)

This file is the main configuration for the Agbero proxy. Host-specific configurations belong in `hosts.d/*.hcl`.

## Configuration Basics

### Schema Version
```hcl
version = 1
```
The configuration schema version. Must match the version expected by your Agbero binary.

### Development Mode
```hcl
development = true   # or false
```
Enables debug logging, verbose errors, and relaxed TLS settings. **Disable in production.**

---

## Understanding `enabled` Fields

Agbero uses a flexible `Enabled` type that accepts multiple formats:

| Value Type | Active Examples | Inactive Examples | Unknown |
|------------|----------------|-------------------|---------|
| Strings | `"on"`, `"true"`, `"enabled"`, `"enable"`, `"yes"` | `"off"`, `"false"`, `"disabled"`, `"disable"`, `"no"` | `"unknown"`, `"default"`, `""` |
| Booleans | `true` | `false` | - |
| Integers | `1` | `-1` | `0` |

**Examples:**
```hcl
enabled = "on"      # Active
enabled = true      # Active
enabled = 1         # Active
enabled = "off"     # Inactive
enabled = false     # Inactive
enabled = -1        # Inactive
enabled = unknown   # Use default behavior
enabled = ""        # Use default behavior
```

---

## 1. BINDING ADDRESSES

Controls which ports and interfaces Agbero listens on.

```hcl
bind {
  # HTTP listeners (plain text, usually redirects to HTTPS)
  http = [":80", ":8080"]        # Listen on all interfaces
  # http = ["127.0.0.1:80"]      # Listen only on localhost

  # HTTPS/HTTP3 listeners (TLS required)
  https = [":443", ":8443"]

  # Automatically redirect HTTP -> HTTPS
  redirect = "on"   # on, off, true, false, 1, -1
}
```

- **`http`**: List of addresses for HTTP (unencrypted) connections
- **`https`**: List of addresses for HTTPS (TLS) and HTTP/3 connections
- **`redirect`**: When `on`, HTTP requests are redirected to HTTPS. The target is
  built from the **configured** domain for the request, never from the raw `Host`
  header: a request for an unregistered virtual host is answered with `404`, so
  the redirect cannot be used as an open redirect or to poison a shared cache.

**Validation:**
- At least one of `http` or `https` must be configured
- Addresses must be valid `host:port` or `:port` format

---

## 2. TIMEOUTS

Global connection and request timeouts.

```hcl
timeouts {
  enabled     = "on"
  read        = "30s"   # Maximum duration for reading request
  write       = "60s"   # Maximum duration for writing response
  idle        = "120s"  # Maximum idle time between requests
  read_header = "5s"    # Time to read request headers
}
```

**Defaults:**
- `read`: 10s
- `write`: 30s
- `idle`: 120s
- `read_header`: 5s

**Validation:** All timeouts must be non-negative when enabled.

---

## 3. STORAGE DIRECTORIES

Defines where Agbero stores its configuration and data. Paths are resolved relative to the config file unless absolute.

```hcl
storage {
  hosts_dir = "hosts.d"        # Relative to config file
  certs_dir = "/etc/agbero/certs.d"  # Absolute path
  data_dir  = "data.d"
  work_dir  = "work.d"
}
```

| Directory | Purpose |
|-----------|---------|
| `hosts_dir` | Host-specific routing configurations (`.hcl` files) |
| `certs_dir` | TLS certificates (managed automatically) |
| `data_dir` | Internal state (firewall DB, PID files, telemetry DB) |
| `work_dir` | Working directory for Git deployments |

---

## 4. GENERAL SETTINGS

```hcl
general {
  max_header_bytes = 1048576  # 1MB maximum header size
}
```

- **`max_header_bytes`**: Maximum size of request headers (default: 1MB)

---

## 5. ADMIN INTERFACE

The administrative dashboard and API for monitoring and managing Agbero.

```hcl
admin {
  # Enable admin UI and API endpoints
  enabled = "on"

  # Admin interface bind address
  address = ":9090"

  # Enable pprof debugging endpoints (security risk in production)
  pprof = "off"

  # Restrict admin access to specific IPs/CIDRs
  allowed_ips = ["127.0.0.1", "::1", "192.168.1.0/24"]

  # Basic authentication for the /login endpoint
  basic_auth {
    enabled = "on"
    # Format: "username:bcrypt_hash"
    users = [
      "admin:$2a$10$K2ul0gaUotcRRqTWnq4TRu06nxRo0yyO.ky8k..vpu2MgedAFLX4K"
    ]
    realm = "Admin Area"  # Optional
  }

  # JWT authentication for API/programmatic access
  jwt_auth {
    enabled = "on"
    # Secret for signing JWTs (can be raw string, env var, or base64)
    secret = "${env.ADMIN_JWT_SECRET}"
    claims_to_headers = {  # Optional: map claims to headers
      "sub" = "X-User-ID"
    }
    issuer = "agbero-admin"   # Optional: validate issuer
    audience = "api"          # Optional: validate audience
  }

  # Forward authentication (delegate to external service)
  forward_auth {
    enabled = "off"
    name    = "admin-auth"    # Optional identifier
    url     = "http://auth:9000/verify"
    on_failure = "deny"       # "allow" or "deny"
    timeout = "5s"

    tls {                     # Optional: mTLS configuration
      enabled = "off"
      insecure_skip_verify = false
      client_cert = "${env.CLIENT_CERT}"
      client_key  = "${env.CLIENT_KEY}"
      ca = "${env.CA_CERT}"
    }

    request {
      enabled = "on"
      headers = ["Authorization", "Cookie"]
      forward_method = true
      forward_uri = true
      forward_ip = true
      body_mode = "none"      # "none", "metadata", or "limited"
      max_body = 65536        # For "limited" mode
    }

    response {
      enabled = "on"
      copy_headers = ["X-User", "X-Roles"]
      cache_ttl = "1m"        # Cache successful auth decisions
    }
  }

  # OAuth authentication (not typically used for admin)
  o_auth {
    enabled = "off"
  }
}
```

### Admin Authentication Priority

When multiple auth methods are enabled, Agbero uses them in this order:
1. IP allowlist (always applied first)
2. JWT auth (if enabled)
3. Basic auth (if enabled and JWT not used)

---

## 6. PPROF DEBUGGING

Separate pprof listener with no middleware for performance profiling.

```hcl
admin {
  enabled = "on"
  pprof {
    enabled = "on"
    bind    = "localhost:6060"  # Bind address for pprof
  }
}
```

**Warning:** This exposes profiling endpoints with no authentication. Bind to loopback in production.

---

## 7. API CONFIGURATION

Internal API for cluster management.

```hcl
api {
  enabled = "off"
  address = ":9091"
  allowed_ips = ["127.0.0.1", "10.0.0.0/8"]
}
```

---

## 8. LOGGING

Controls logging behavior and destinations.

```hcl
logging {
  enabled = "on"

  # Log level: debug, info, warn, error
  level = "info"

  # Log configuration changes on reload
  diff = "off"

  # Deduplicate repeated log entries
  deduplicate = "on"

  # Truncate long fields (like user agent)
  truncate = "on"

  # Enable bot detection in logs
  bot_checker = "on"

  # Skip logging for these path prefixes
  skip = [
    "/health",
    "/healthz",
    "/metrics",
    "/uptime",
    "/favicon.ico"
  ]

  # File logging (local disk)
  file {
    enabled     = "on"
    path        = "logs.d/agbero.log"  # Relative to config or absolute
    batch_size  = 500      # Number of log entries to batch
    rotate_size = 52428800 # Rotate after 50MB (bytes)
  }

  # VictoriaMetrics integration (for centralized logging)
  victoria {
    enabled    = "off"
    url        = "http://victoria:8428/api/v1/write"
    batch_size = 500
  }

  # Prometheus metrics endpoint
  prometheus {
    enabled = "on"
    path    = "/metrics"   # Default: /metrics
  }
}
```

### Log Levels

| Level | Description |
|-------|-------------|
| `debug` | Detailed debugging information (high volume) |
| `info` | Normal operational information |
| `warn` | Warning conditions that don't affect operation |
| `error` | Error conditions that require attention |

---

## 9. SECURITY & FIREWALL

Global security settings and Web Application Firewall (WAF) configuration.

```hcl
security {
  enabled = "on"

  # Trusted proxy CIDRs for X-Forwarded-For resolution.
  # NOTE: this lives inside the `allow` block. A top-level
  # `trusted_proxies = [...]` key is NOT part of the schema and is silently
  # ignored by the decoder — see docs/security.md#trusted-proxies.
  allow {
    proxies = [
      "127.0.0.0/8",      # localhost
      "10.0.0.0/8",       # private networks
      "172.16.0.0/12",    # private networks
      "192.168.0.0/16",   # private networks
      "::1/128"           # IPv6 localhost
    ]
  }

  # Refuse backend connections to private/loopback/link-local addresses
  # (blocks DNS-rebinding and cloud-metadata SSRF). Routes registered through
  # the auto API always enforce this regardless of this flag.
  block_private_backends = false

  # Web Application Firewall
  firewall {
    enabled = "on"
    mode    = "active"   # active, verbose, monitor

    # Whether to inspect request bodies
    inspect_body = true
    max_inspect_bytes = 8192
    inspect_content_types = [
      "application/json",
      "application/xml",
      "application/x-www-form-urlencoded",
      "text/plain"
    ]

    # Default actions for different rule types
    defaults {
      dynamic {
        action = "ban"
        duration = "24h"
      }
      static {
        action = "deny"
        duration = "0"  # Permanent; IPs listed in a static rule are blocked for as long as they are listed
      }
    }

    # Custom actions
    action "ban" {
      mitigation = "add"  # "add" adds to ban store
      response {
        enabled = true
        status_code = 403
        content_type = "application/json"
        body_template = "{\"error\": \"Access Denied\"}"
        headers = {
          "X-Block-Reason" = "WAF"
        }
      }
    }

    action "rate-limit" {
      mitigation = "add"
      response {
        status_code = 429
        body_template = "Rate limit exceeded"
      }
    }

    # Rules
    rule "block-scanners" {
      name        = "block-scanners"
      type        = "static"      # static, dynamic, whitelist
      action      = "ban"
      priority    = 10

      match {
        enabled = true
        any {
          location = "path"
          pattern = ".*\\.(php|asp|aspx|jsp)$"
        }
        any {
          location = "header"
          key = "User-Agent"
          pattern = "(?i)(nikto|nmap|sqlmap|acunetix)"
        }
      }
    }

    rule "rate-limit-abuse" {
      name   = "rate-limit-abuse"
      type   = "dynamic"
      action = "rate-limit"

      match {
        threshold {
          enabled = true
          count   = 100
          window  = "1m"
          track_by = "ip"
        }
      }
    }
  }
}
```

### Firewall Modes

| Mode | Description |
|------|-------------|
| `active` | Actively blocks malicious requests |
| `verbose` | Logs but doesn't block (for testing rules) |
| `monitor` | Monitors but takes no action |

---

## 10. RATE LIMITS

Global rate limiting policies and rules.

```hcl
rate_limits {
  enabled = "on"
  ttl     = "30m"        # Cache TTL for rate limit entries
  max_entries = 100000   # Maximum entries in cache

  # Named policies that can be referenced by routes via use_policy
  policy "api-strict" {
    requests = 10
    window   = "1m"
    burst    = 15
    key      = "X-API-Key"   # header name to rate-limit by; omit for IP-based
  }

  policy "api-lenient" {
    requests = 1000
    window   = "1h"
    burst    = 200
  }

  # Global rules applied to all requests
  rule "global-limit" {
    enabled  = "on"
    prefixes = ["/api/"]
    methods  = ["GET", "POST"]
    requests = 100
    window   = "1m"
    burst    = 150
  }
}
```

### Rate Limit Key

The `key` field inside a `rule` or `policy` block is a plain HTTP header name. When set, requests are bucketed by the value of that header instead of the client IP. When omitted or empty, the client IP is used.

---

## 11. CLUSTERING (Gossip)

Configuration for cluster communication and distributed operation.

```hcl
gossip {
  enabled = "off"

  # Gossip protocol port (UDP and TCP)
  port = 7946

  # Secret key for encrypting gossip traffic (16, 24, or 32 bytes)
  # Generate with: agbero secret cluster
  secret_key = "b64.xVZ9k2mN8pQrS4tU6vW8xY0zA1bC3dE5fG7hI9jK="

  # Initial seed nodes to join (host:port format)
  seeds = ["10.0.0.2:7946", "10.0.0.3:7946"]

  # TTL for cluster route entries in seconds
  ttl = 30

  # Distributed shared state for rate limiting and firewalls
  shared_state {
    enabled = "off"
    driver  = "redis"   # "memory" or "redis"

    redis {
      host       = "localhost"
      port       = 6379
      password   = "${env.REDIS_PASS}"
      db         = 0
      key_prefix = "agbero:state:"
    }
  }
}
```

### What Gets Synchronized

| Type | Protocol | Description |
|------|----------|-------------|
| Host configs | Reliable TCP to current peers | Route definitions synced to `hosts.d/`; offline peers catch up on join |
| Certificates | Reliable TCP to current peers | TLS certificates and encrypted private keys |
| Keeper secrets | Encrypted gossip | Secret writes/deletes propagated to connected peers |
| ACME challenges | Gossip | Let's Encrypt HTTP-01 challenge tokens |
| Node status | Gossip | Node health/liveness metadata |
| Locks | Gossip | Best-effort coordination, not a consensus lock |

Synchronization is not durable delivery. A node that is offline at write time catches up from a join snapshot when it returns. Traffic distribution and diversion are handled by DNS, an upstream load balancer, or route/backend configuration — not by gossip.

---

## 12. ACME / LET'S ENCRYPT

Automatic TLS certificate provisioning.

```hcl
letsencrypt {
  enabled = "on"

  # Email for registration and expiry notifications
  email = "admin@example.com"

  # Use staging CA for testing (avoids rate limits, untrusted certs)
  staging = true

  # Request short-lived certificates (for testing/ephemeral envs)
  short_lived = false

  # Pebble integration for testing (development only)
  pebble {
    enabled = false
    url = "https://localhost:14000/dir"
    insecure = true
    chall_srv = "http://localhost:8055"
    mgmt_server = "http://localhost:8055"
  }
}
```

### Staging vs Production

| Environment | URL | Certificates | Use Case |
|-------------|-----|--------------|----------|
| Staging (`staging = true`) | `https://acme-staging-v02.api.letsencrypt.org/directory` | Untrusted | Testing, development |
| Production (`staging = false`) | `https://acme-v02.api.letsencrypt.org/directory` | Trusted | Production deployments |

---

## 13. FALLBACK RESPONSES

Default responses when no backend is available.

```hcl
fallback {
  enabled = "off"
  type    = "static"      # static, redirect, proxy
  status_code = 503
  body = "Service Unavailable"
  content_type = "application/json"
  # redirect_url = "https://maintenance.example.com"  # For type=redirect
  # proxy_url = "http://backup:8080"                  # For type=proxy
  cache_ttl = 0
}
```

---

## 14. ERROR PAGES

Custom error pages for HTTP error codes.

```hcl
error_pages {
  pages = {
    "404" = "/etc/agbero/errors/404.html"
    "503" = "/etc/agbero/errors/503.html"
  }
  default = "/etc/agbero/errors/error.html"
}
```

---

## 15. TELEMETRY

Built-in time-series performance collector.

```hcl
telemetry {
  enabled = "off"  # Off by default
}
```

When enabled, samples key metrics every 60 seconds and retains up to 24 hours of history. Accessible via protected admin endpoint `/telemetry/history`.

---

---

## 16. TUNNELS (SOCKS5)

Named outbound proxy pools. Declare a `tunnel` block here, then point a backend at
it with `backend { via = "name" }`; every outbound connection for that backend
(including health probes) is dialled through the pool.

```hcl
tunnel "tor" {
  enabled  = "on"
  protocol = "socks5"
  servers  = ["127.0.0.1:9050", "127.0.0.1:9051"]
  strategy = "round_robin"    # round_robin (default) or random
}

tunnel "vpn-exit" {
  enabled  = "on"
  protocol = "socks5"
  servers  = ["vpn.example.com:1080"]
  username = "myuser"
  password = "ss://network/vpn-pass"   # credentials belong in the keeper
}
```

- **`name`** (label): unique; referenced by `backend.via`
- **`protocol`**: only `socks5` is accepted
- **`servers`**: one or more `host:port` SOCKS5 endpoints
- **`strategy`**: `round_robin` (default) or `random`
- **`username` / `password`**: optional SOCKS5 credentials

Enabling an invalid tunnel is a startup error — agbero refuses to boot rather than
silently sending traffic direct. A `tunnel` replaces the transport dialer, so
`security.block_private_backends` does not apply to tunnelled backends (the proxy
resolves the destination). See [`tunnel` block](./reference.md#tunnel-block) in the
config reference.

---

## 17. KEEPER — Encrypted Secret Store

The keeper is Agbero's built-in encrypted secret store. It is a **required component** — a service will not serve secret-dependent traffic until it is unlocked. Configure it under the `security` block.

```hcl
security {
  keeper {
    # Master passphrase used to encrypt/decrypt keeper.db.
    # Use an env var reference to keep the actual value out of the config file.
    passphrase = "env.AGBERO_PASSPHRASE"

    # Automatically lock the keeper after this period of inactivity.
    # Once locked, ss:// references return their literal string and a warning
    # is logged until you unlock via POST /api/v1/keeper/unlock.
    # Remove or set to "0" to disable auto-locking.
    auto_lock = "2h"

    # Log every keeper open, read, write, and delete operation at INFO level.
    logging = true

    # Detailed audit trail: logs the key name on every secret read and write.
    # Useful for compliance environments. Adds modest log volume.
    audit = true
  }
}
```

### Supplying the Passphrase

Agbero resolves the passphrase in this order:

1. systemd credential `$CREDENTIALS_DIRECTORY/keeper_passphrase`
2. `keeper.passphrase` in `agbero.hcl` — prefer `"env.AGBERO_KEEPER_PASSPHRASE"`
3. legacy `keeper.passphrase_file` (existing deployments only)
4. `AGBERO_KEEPER_PASSPHRASE` environment variable
5. `AGBERO_PASSPHRASE` environment variable
6. interactive terminal prompt
7. a service starts locked and waits for `agbero keeper unlock`

`agbero init` does not write a passphrase file. For system services, use a
systemd encrypted credential or inject the environment variable at runtime.
Direct `systemctl restart` cannot prompt; run `agbero keeper unlock` after it.

```bash
# Service unit file example (systemd)
Environment=AGBERO_PASSPHRASE=mypassphrase

# Docker example
docker run -e AGBERO_PASSPHRASE=mypassphrase agbero/agbero run

# Docker Compose example
environment:
  AGBERO_PASSPHRASE: mypassphrase
```

### Referencing Keeper Secrets in Configuration

Any `Value`-typed field in your HCL can reference a secret stored in the keeper using `ss://namespace/key`. The reference is resolved at request time — the secret never appears in any log or config file.

```hcl
# JWT secret from keeper
jwt_auth {
  secret = "ss://auth/jwt-secret"
}

# OAuth client secret from keeper
o_auth {
  client_secret = "ss://oauth/github-client-secret"
}

# Upstream API key from keeper
serverless {
  replay "stripe" {
    headers = {
      "Authorization" = "Bearer ss://integrations/stripe-key"
    }
  }
}
```

Store secrets with the CLI or the Keeper REST API:
```bash
agbero keeper set auth/jwt-secret "my-jwt-key"
agbero keeper set integrations/stripe-key "sk_live_..."
```

See [Security Guide](./security.md) for the full Keeper REST API reference.

---

## CLI Commands Reference

```bash
# Generate admin password hash
agbero secret hash --password mypassword

# Generate internal auth key
agbero secret key init

# Generate cluster secret
agbero secret cluster

# Validate configuration
agbero config validate

# Reload configuration
sudo agbero config reload
```

## Environment Variables in Configuration

Agbero supports environment variable interpolation in HCL:

```hcl
secret = "${env.JWT_SECRET}"
path   = "${env.CONFIG_DIR}/certs"
```

For base64-encoded secrets, store the decoded value as an env var and reference it directly:
```hcl
secret_key = "env.GOSSIP_SECRET"   # set GOSSIP_SECRET=<16/24/32 raw bytes> in environment
```

If you have a base64-encoded secret and want Agbero to decode it at load time, pass the literal base64 string with the `b64.` prefix:
```hcl
secret_key = "b64.dGhpcyBpcyBhIDMyLWJ5dGUga2V5ISEhISEhISE="
```

## Next Steps

After configuring your global settings, proceed to [Host Configuration](./host.md) to define your routing rules and backends.