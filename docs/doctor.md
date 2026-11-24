# Doctor

`agbero doctor` is a read-only health check for a running (or broken)
installation. It replaces the usual "tail the logs and guess" loop with one
table that shows what is wrong, where, and what to try next.

`agbero health` is an alias.

## Usage

```bash
agbero doctor
agbero doctor --json
agbero doctor --offline          # skip live port/connection probes
agbero doctor --verbose          # do not truncate table details
agbero doctor -n 500             # inspect more log lines
agbero doctor -t 5s              # longer probe timeout
```

`doctor` is read-only: it does not rewrite config, hosts, certificates, or
Keeper state. It briefly tests whether a listener's port is free by binding it,
and writes a tiny temporary file to check that storage directories are
writable; both are released/removed immediately.

## What it checks

| Area | Checks |
|---|---|
| Configuration | Config path and permissions, HCL parse errors, global validation, per-host validation, relay-wide exposure/agent identities, counts of hosts/routes/backends/exposes |
| Storage | Data, hosts, certs, and work directories; existence, permissions, and writability; free disk; Keeper database, passphrase source, and passphrase file permissions |
| Ports | Every configured TCP listener: global HTTP/HTTPS binds, admin, API, pprof, host `bind` ports, and relay listeners. It shows whether each is accepting, free (service not running), in use but not accepting, or cannot bind |
| Connections | Admin `/healthz` and `/status` (including Keeper lock state), backend server reachability, web roots, relay agents |
| Logs | Configured log file or newest file in the log directory, recent errors/warnings/fatal entries, and rotation size |
| TLS | Hosts with TLS disabled, PEM certificate count, parse failures, expired certificates, and certificates expiring within 30 days |
| Process | PID file liveness, stale PID files, data-directory ownership lock |
| System | Memory pressure, load average vs CPU count, Go runtime |

## Table

```text
   ▎ DOCTOR

   Config  │  /etc/agbero/agbero.hcl
   Hosts   │  12

   ╭──────┬─────────────┬─────────────────────┬──────────────────────────────────────────────┬────────────────────────────────────╮
   │Status│Area         │Check                │Detail                                        │Fix                                 │
   ├──────┼─────────────┼─────────────────────┼──────────────────────────────────────────────┼────────────────────────────────────┤
   │PASS  │Configuration│Config file          │/etc/agbero/agbero.hcl (0600)                 │                                    │
   │PASS  │Configuration│Global validation    │global configuration is valid                 │                                    │
   │FAIL  │Ports        │https                │not listening on :443 (port is free)          │start agbero and check the bind     │
   │FAIL  │Connections  │Admin endpoint       │admin is not responding: connection refused   │check the admin listener and firewall│
   │WARN  │Logs         │Log errors           │1 line scanned: 1 error; last: upstream refused│fix the most recent error           │
   ╰──────┴─────────────┴─────────────────────┴──────────────────────────────────────────────┴────────────────────────────────────╯

   ✗  14 pass · 2 warn · 2 fail · 3 info
```

- **PASS** — the check found nothing wrong.
- **WARN** — degraded, stale, or at risk, but the process may still serve traffic.
- **FAIL** — the process or a required dependency is not working.
- **INFO** — context that is not a problem.

## JSON and exit codes

```bash
agbero doctor --json > doctor.json
```

JSON contains the same checks with full, untruncated detail. Exit code is `0`
when there are no `FAIL` checks and `1` when any check fails. Warnings do not
change the exit code.

## Related commands

- `agbero scan` — configuration and security posture findings.
- `agbero relay check` / `agbero relay doctor <agent>` — relay-specific
  connectivity and session checks.
- `agbero log` — tail the log file after doctor has pointed at the error.
