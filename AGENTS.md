# AGENTS.md — SiteMonitor Engineering Rules

Binding rules for any agent (human or AI) implementing this project. Read `docs/` before writing code. When a rule conflicts with a shortcut, the rule wins.

---

## 1. Security — non-negotiable

### Agent → Hub

- Agents are **send-only**. NEVER add an inbound HTTP listener, command endpoint, or eval/exec capability to any agent. The protocol in `docs/AGENT_PROTOCOL.md` is the complete contract — do not extend it with remote control.
- API keys AND signing secrets live in env vars (Node) or a config file **outside the web root** (PHP), mode `0600`. NEVER hardcode, commit, or place them under `public_html`.
- TLS verification is MANDATORY: Node uses default `rejectUnauthorized: true`; PHP sets `CURLOPT_SSL_VERIFYPEER => true` and `CURLOPT_SSL_VERIFYHOST => 2`. NEVER disable cert verification — no exceptions, including "self-signed hub cert" cases (fix the cert instead).
- Agents MUST sign every request per `docs/AGENT_PROTOCOL.md` (HMAC-SHA256 over canonical string + `X-SM-Timestamp` + `X-SM-Nonce`). Signing is not optional.
- Agents MUST refuse `http://` hub URLs (except `http://localhost` behind explicit `ALLOW_INSECURE=1` dev flag).
- Validate all hub responses before trusting them; treat hub as potentially hostile in agent code paths that parse responses.

### Hub ingest API

- Every ingest endpoint requires `Authorization: Bearer` validation AND HMAC signature verification (timestamp window ±300 s, nonce replay cache) BEFORE reading/trusting the body. Order: auth → signature → schema → store.
- Keys stored as SHA-256 hash only; `signingSecret` AES-256-GCM encrypted with env KEK. Raw secrets shown exactly once at creation — never log, never return again.
- Signature/timestamp/nonce failures are security events: count per project, log with source IP, surface in dashboard audit view.
- Strict input validation: JSON schema per endpoint, body cap 1 MB, string length caps, array size caps. Reject malformed payloads with `400`.
- Rate-limit per API key. A buggy/malicious agent must not be able to exhaust hub memory — enforce per-project ring-buffer bounds AND request-rate limits.
- Log `line` content is untrusted: cap length (~4 KB), NEVER render as HTML in the dashboard. Always escape / render as text.
- Normalize/whitelist `level`, `source`, `endpoint` values server-side; do not trust agent-supplied enum values blindly.

### Dashboard

- Dashboard auth required for ALL pages including project list. No public endpoints that reveal project names/URLs.
- Dashboard secrets (password hash, pepper) via env vars only. `.env` files gitignored; provide `.env.example` with placeholders.
- Security headers on all responses: CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`.
- Dependencies: pin versions, no `latest`/`*` ranges, run audit before release, prefer packages > 7 days old.

### PHP agent (cPanel)

- Agent file lives OUTSIDE `public_html` (e.g. `/home/<user>/site-monitor/`). If it must be web-accessible for any reason, it must immediately `exit` unless a shared-secret GET param matches — and prefer not being web-accessible at all.
- No `eval`, no dynamic include from request input, no writing files into web root.
- Use `curl` with `CURLOPT_SSL_VERIFYPEER => true`. Never disable TLS verification.
- Cron command uses absolute paths; output appended to a log outside web root.

---

## 2. Protocol compliance

- Implement EXACTLY the schemas in `docs/AGENT_PROTOCOL.md` and `docs/DATA_MODEL.md`. Field names, types, and endpoint paths are a contract — both sides are built against them.
- Agents MUST normalize endpoints (strip query strings, numeric/UUID segments) before sending metrics. Hub MUST also enforce cardinality caps defensively.
- Every payload carries `ts` (ISO 8601 UTC). Hub uses receipt time for freshness; agent `ts` for display only.
- Agents MUST spool failed payloads locally (bounded) and retry with exponential backoff. Never silently drop data; never retry forever without cap.
- Batch limits are hard limits (500 events / 200 KB per logs request). Agents chunk; hub rejects oversized.

## 3. Reliability rules

- Agents must be **resumable**: log tailing tracks byte offsets; on file shrink/rotation, rescan from a safe point. Never lose or duplicate large log volumes silently — dedupe by (file, offset) where feasible.
- Agents must degrade gracefully: if one collector fails (log file missing, check URL times out), continue with the others and report partial data with an `errors` field — do not crash the whole cycle.
- Hub must survive agent misbehavior: malformed JSON, huge arrays, NaN/Infinity numbers, deeply nested objects — validate before storing, isolate per-project so one bad agent can't corrupt others' buffers.
- Timeouts everywhere: agent HTTP calls ≤ 15 s; hub ingest handlers ≤ 5 s; dashboard queries bounded.
- Clock skew: agents send `ts` but hub decides freshness from receipt time. Never trust agent timestamps for "is the agent alive" logic.

## 4. Resource discipline (learned from production incidents)

- **cPanel/LVE**: a cron-PHP agent must spawn ~1 short-lived process per run and exit. NO resident daemons, NO `while(true)` loops, NO persistent Node processes on shared hosting — the account NPROC limit is shared with all web apps.
- Agents must cap memory: stream/tail logs in chunks, never `file_get_contents` a multi-GB log into memory. Read last N bytes for "new lines" via offset seeking.
- Hub ring buffers are bounded by design — do NOT introduce unbounded arrays/maps keyed by user/agent-controlled values (endpoint names, IPs, user agents). Cap distinct keys; evict oldest.
- Dashboard queries must be O(buffer) at worst; no full-history scans per request. Pre-aggregate counters where needed.

## 5. Code quality

- TypeScript strict mode for hub and Node agent; typed payload schemas shared via `shared/` package — single source of truth for the protocol.
- PHP agent: PHP 8.1+ compatible, no framework dependency (single file preferred), defensive `try/catch` around each collector.
- No comments unless needed; match existing style; compact idiomatic code.
- Every ingest endpoint gets a test: valid payload → 200, missing key → 401, malformed → 400, oversized → 413.
- Agent retry/backoff logic gets unit tests (fake timers).

## 6. Git & release

- Conventional commits; never commit secrets, `.env`, agent keys, or `node_modules`.
- Tag releases; agent `agentVersion` reported in heartbeat must match package version.
- Breaking protocol changes require a `PROTOCOL_VERSION` field and hub-side backward-compat handling — agents in the field can't all be updated instantly.

## 7. Definition of done (per feature)

- [ ] Types/schemas updated in `shared/` first
- [ ] Hub validation + auth covered
- [ ] Agent collector handles missing/unreadable files gracefully
- [ ] Tested against a real local project (run agent against localhost hub)
- [ ] Docs updated (`docs/` reflects reality — update them when behavior changes)
- [ ] No new resident processes on cPanel targets; no new inbound ports anywhere
