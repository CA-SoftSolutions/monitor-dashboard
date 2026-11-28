# Security Model

## Trust boundaries

```
Project server                Hub
──────────────                ───
agent (untrusted-ish)  ──HTTPS──► ingest API ──► in-memory store ──► dashboard
                                    │
                              dashboard login (admin)
```

- Agents run on machines the hub owner may not fully control → treat agent data as **untrusted input**.
- The hub is the only trusted component; it holds API keys (hashed) and serves the dashboard.

## Agent authentication

- Per-project bearer API key, format `sm_<random-32-bytes-base62>`.
- Hub stores `sha256(key)` only — a hub DB/config leak does not expose usable keys.
- Key shown **once** at project creation; rotation = generate new key, update agent env/config, revoke old.
- Optional per-project **IP allowlist** (agent host's static IP) enforced at ingest.

## Agent is send-only

Agents expose **no inbound listener** (Node agent may optionally expose a tiny `/health` on localhost only, never publicly). Compromising an agent yields: the ability to send fake metrics for that one project — it cannot pivot to the hub or run commands on the host.

## Hub hardening checklist

- [x] Dashboard behind auth: password (scrypt hash) **+ email OTP 2FA** — 6-digit code, 10-min expiry, single-use, max 5 attempts, 60s resend cooldown, hashed (peppered SHA-256) at rest; per-IP throttles on both stages; OTP only ever issued for the configured admin after password verification
- [ ] Ingest endpoints: strict JSON schema, 1 MB body cap, per-key rate limit
- [ ] All secrets (dashboard password, key pepper) via env vars — never committed
- [ ] HTTPS only; HSTS; security headers (CSP, X-Frame-Options)
- [ ] Dependency pinning + `npm audit` in CI
- [ ] Log `line` content rendered as **plain text** in the dashboard (never `dangerouslySetInnerHTML`) — log injection → XSS is the #1 risk here
- [ ] Cardvare: cap distinct endpoints/keys stored per project to bound memory

## Data sensitivity

- Log lines may contain sensitive data (paths, user agents, occasionally tokens in bad logs). Mitigations:
  - Agents support per-source **redaction rules** (regex → `[REDACTED]`) configured per project
  - Hub retention is short (ring buffers) — nothing persists long-term in phase 1
  - Dashboard access = full visibility; keep it admin-only

## cPanel/shared-hosting notes

- PHP agent stores its key in a file **outside web root** (e.g. `~/site-monitor.conf.php` returning an array) or in cron env — never in a publicly readable `.env` under `public_html`.
- The temporary-probe pattern used during OOrum debugging (PHP scripts in docroot) must NOT be repeated for this project — agents live outside `public_html` or in a non-executable directory.

## Man-in-the-middle, replay & data-compromise defenses

HTTPS alone is not sufficient — a valid certificate proves the server, but says nothing about body freshness, replay, or what happens if a key leaks. Defenses are layered:

| Threat | Control |
|---|---|
| Eavesdropping on agent→hub traffic | TLS 1.2+ mandatory; agents MUST verify peer certs (`CURLOPT_SSL_VERIFYPEER`, Node default `rejectUnauthorized`). Plain HTTP rejected hub-side (except `localhost` dev flag) |
| MITM / rogue proxy / DNS spoof | TLS + certificate validation; optional phase-2: certificate pinning per project |
| Downgrade attack | Hub serves HTTPS only + HSTS; agents refuse `http://` hub URLs |
| **Replay attack** (captured request re-sent) | `X-SM-Timestamp` ±300 s window + `X-SM-Nonce` cache (10 min TTL) — replays rejected |
| **Body tampering** in transit | HMAC-SHA256 signature over `method+path+ts+nonce+sha256(body)` — any bit flip invalidates signature |
| Stolen `apiKey` used from another host | Per-project **IP allowlist** + request signing (attacker would also need `signingSecret`) |
| Hub DB/config leak | `apiKey` stored hash-only; `signingSecret` AES-256-GCM encrypted with env KEK; dashboard password hash uses per-password salt + pepper |
| Compromised agent host | Send-only design (no command channel); blast radius = fake metrics for ONE project; anomaly detection flags impossible values |
| Fake-data injection at scale | Per-key rate limits, payload schema caps, cardinality limits, signature-failure counters → auto-suggest revocation |
| Agent config theft (both secrets) | IP allowlist is the remaining control; rotate secrets immediately on suspicion |
| Log content → XSS in dashboard | Log lines rendered as plain text only, length-capped, CSP headers |
| Admin/dashboard takeover | Login rate-limiting, secure+HttpOnly+SameSite cookies, CSRF token on mutations, audit log of admin actions |
| Supply-chain compromise | Pinned deps, audit in CI, prefer packages > 7 days old |

### Key provisioning flow

1. Admin creates project in dashboard (authenticated session over TLS) → hub generates `apiKey` + `signingSecret`
2. Secrets shown **once**; admin copies them to the agent host via a secure channel (SSH, password manager — never email/chat)
3. Agent stores them with `0600` perms outside web root
4. First heartbeat confirms pairing; hub records agent version + source IP (seed for allowlist)

### Audit log (hub)

Hub records security-relevant events to a bounded in-memory log (viewable in dashboard, phase 2 persisted):

- Project created / key rotated / revoked
- Signature failures, replays, stale timestamps (per project, with source IP)
- Dashboard logins (success/failure), admin actions
- Agent version changes, new source IPs seen per key

## Revocation & incident response

1. Project compromised or key leaked → hub: revoke key → agent gets 401 → stops sending.
2. Hub compromised → rotate dashboard credentials; agent keys unaffected (hashed, per-project).
3. Compromised agent → IP allowlist + anomaly detection + revoke key (kills auth AND signing in one step)
4. MITM suspicion → rotate `signingSecret` (invalidates all captured signatures); TLS already protects transit, signing protects against TLS-layer bypass
