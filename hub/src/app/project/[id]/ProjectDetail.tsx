"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";

type Project = {
  id: string; name: string; type: string; revoked: boolean; agentVersion?: string;
  lastSeenIp?: string; createdAt: string; authFailures: number;
  config: { checkUrls?: string[]; intervalSec?: number; logPaths?: string[]; docsUrl?: string };
  status: { agent: string; uptime?: { ok: boolean; statusCode?: number; latencyMs?: number; ts?: string; url?: string }; lastHeartbeat?: string };
};

type UptimeSample = { url: string; ok: boolean; statusCode?: number; latencyMs?: number; error?: string; ts?: string };
type MetricPoint = { endpoint: string; method?: string; count: number; errors4xx: number; errors5xx: number; latencyMs?: { p50: number; p95: number; p99: number }; ts: string };
type LogEvent = { ts: string; source: string; level: string; line: string };
type AuditEvent = { ts: string; kind: string; ip?: string; detail?: string };

export default function ProjectDetail({ project }: { project: Project }) {
  const [uptime, setUptime] = useState<UptimeSample[]>([]);
  const [metrics, setMetrics] = useState<MetricPoint[]>([]);
  const [logs, setLogs] = useState<LogEvent[]>([]);
  const [audit, setAudit] = useState<AuditEvent[]>([]);
  const [secrets, setSecrets] = useState<{ apiKey: string; signingSecret: string } | null>(null);
  const [msg, setMsg] = useState("");
  const [showDocs, setShowDocs] = useState(false);
  const logRef = useRef<HTMLDivElement>(null);

  // Log filters — default window is last 6 hours
  const [rangeH, setRangeH] = useState<number | "all">(6);
  const [q, setQ] = useState("");
  const [debouncedQ, setDebouncedQ] = useState("");
  const [level, setLevel] = useState("");
  const [source, setSource] = useState("");

  useEffect(() => {
    const t = setTimeout(() => setDebouncedQ(q.trim()), 350);
    return () => clearTimeout(t);
  }, [q]);

  const load = useCallback(async () => {
    try {
      const params = new URLSearchParams({ limit: "3000" });
      if (rangeH !== "all") params.set("since", new Date(Date.now() - rangeH * 3600_000).toISOString());
      if (debouncedQ) params.set("q", debouncedQ);
      if (level) params.set("level", level);
      if (source) params.set("source", source);
      const res = await fetch(`/api/projects/${project.id}/data?${params}`, { cache: "no-store" });
      if (!res.ok) return;
      const d = await res.json();
      setUptime(d.uptime ?? []);
      setMetrics(d.metrics ?? []);
      setLogs(d.logs ?? []);
      setAudit(d.audit ?? []);
    } catch { /* retry next tick */ }
  }, [project.id, rangeH, debouncedQ, level, source]);

  useEffect(() => {
    load();
    const iv = setInterval(load, 5000);
    return () => clearInterval(iv);
  }, [load]);

  useEffect(() => {
    logRef.current?.scrollTo({ top: logRef.current.scrollHeight });
  }, [logs.length]);

  async function action(act: string) {
    const res = await fetch(`/api/projects/${project.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: act }),
    });
    const d = await res.json();
    if (d.secrets) setSecrets(d.secrets);
    setMsg(`${act} done`);
    setTimeout(() => setMsg(""), 3000);
  }

  async function del() {
    if (!confirm(`Delete project "${project.name}" and all its data?`)) return;
    await fetch(`/api/projects/${project.id}`, { method: "DELETE" });
    location.href = "/";
  }

  // ---- derived ----
  const byUrl = new Map<string, UptimeSample[]>();
  for (const s of uptime) {
    const arr = byUrl.get(s.url) ?? [];
    arr.push(s);
    byUrl.set(s.url, arr);
  }
  const epMap = new Map<string, MetricPoint[]>();
  for (const m of metrics) {
    const arr = epMap.get(m.endpoint) ?? [];
    arr.push(m);
    epMap.set(m.endpoint, arr);
  }
  const endpointRows = [...epMap.entries()].map(([ep, pts]) => {
    const total = pts.reduce((a, p) => a + p.count, 0);
    const e5 = pts.reduce((a, p) => a + p.errors5xx, 0);
    const last = pts[pts.length - 1];
    return { ep, total, e5, last };
  }).sort((a, b) => b.total - a.total).slice(0, 25);

  return (
    <>
      <header className="topbar">
        <div className="brand">
          <Link href="/" className="muted" style={{ fontSize: 18 }}>←</Link>
          <h1>{project.name}</h1>
          <span className={`dot ${project.status.agent === "online" ? "green" : project.status.agent === "offline" ? "red" : "grey"}`} />
          <span className={`badge ${project.status.agent === "online" ? "up" : project.status.agent === "offline" ? "down" : "muted"}`}>{project.status.agent}</span>
          {project.revoked && <span className="badge warn">REVOKED</span>}
        </div>
        <div className="actions">
          {project.config?.docsUrl && (
            <button className="btn ghost small" onClick={() => setShowDocs(true)}>API Docs</button>
          )}
          <button className="btn ghost small" onClick={() => action("rotate")}>Rotate keys</button>
          <button className={`btn small ${project.revoked ? "" : "danger"}`} onClick={() => action(project.revoked ? "unrevoke" : "revoke")}>
            {project.revoked ? "Unrevoke" : "Revoke"}
          </button>
          <button className="btn danger small" onClick={del}>Delete</button>
        </div>
      </header>

      <main className="wrap">
        {msg && <div className="badge up" style={{ marginBottom: 12 }}>{msg}</div>}
        {secrets && (
          <div className="secrets-box">
            <b>New credentials — shown once:</b>
            <code>API key: {secrets.apiKey}</code>
            <code>Signing secret: {secrets.signingSecret}</code>
            <button className="btn small ghost" style={{ marginTop: 8 }} onClick={() => setSecrets(null)}>Dismiss</button>
          </div>
        )}

        <div className="card">
          <div className="stats">
            <div className="stat"><div className="v mono">{project.id}</div><div className="l">Project ID</div></div>
            <div className="stat"><div className="v">{project.agentVersion ?? "—"}</div><div className="l">Agent version</div></div>
            <div className="stat"><div className="v">{project.lastSeenIp ?? "—"}</div><div className="l">Last agent IP</div></div>
            <div className="stat"><div className="v">{project.authFailures}</div><div className="l">Auth failures (1h)</div></div>
            <div className="stat"><div className="v">{project.config.intervalSec ?? 60}s</div><div className="l">Interval</div></div>
          </div>
          {project.config.checkUrls && project.config.checkUrls.length > 0 && (
            <div className="meta">Monitored: {project.config.checkUrls.join(", ")}</div>
          )}
        </div>

        <div className="section">
          <h3>Uptime</h3>
          <div className="card">
            {byUrl.size === 0 && <div className="empty">No uptime data yet — agent hasn&apos;t reported.</div>}
            {[...byUrl.entries()].map(([url, samples]) => {
              const recent = samples.slice(-120);
              const okCount = recent.filter((s) => s.ok).length;
              const pct = recent.length ? Math.round((okCount / recent.length) * 100) : 0;
              return (
                <div key={url} style={{ marginBottom: 14 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", gap: 10, marginBottom: 4 }}>
                    <span className="mono" style={{ fontSize: 12, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", minWidth: 0 }}>{url}</span>
                    <span className="mono muted" style={{ flexShrink: 0 }}>{pct}% ({recent.length})</span>
                  </div>
                  <div className="timeline">
                    {recent.map((s, i) => (
                      <div key={i} className={`cell ${s.ok ? "ok" : "fail"}`} title={`${s.ts} ${s.ok ? "OK" : "FAIL"} ${s.statusCode ?? ""} ${s.latencyMs ?? ""}ms ${s.error ?? ""}`} />
                    ))}
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        <div className="section">
          <h3>Endpoints (from agent metrics)</h3>
          <div className="card">
            {endpointRows.length === 0 ? <div className="empty">No metrics yet.</div> : (
              <div className="table-wrap">
              <table className="table">
                <thead><tr><th>Endpoint</th><th>Hits</th><th>5xx</th><th>Last p50/p95 ms</th></tr></thead>
                <tbody>
                  {endpointRows.map((r) => (
                    <tr key={r.ep}>
                      <td className="mono">{r.ep}</td>
                      <td>{r.total}</td>
                      <td style={{ color: r.e5 > 0 ? "var(--red)" : "inherit" }}>{r.e5}</td>
                      <td className="mono muted">{r.last?.latencyMs ? `${Math.round(r.last.latencyMs.p50)} / ${Math.round(r.last.latencyMs.p95)}` : "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              </div>
            )}
          </div>
        </div>

        <div className="section">
          <h3>Live logs</h3>
          <div className="card">
            <div className="log-filters">
              <div className="range-pills">
                {([[1, "1h"], [6, "6h"], [24, "24h"], [168, "7d"], ["all", "All"]] as const).map(([v, label]) => (
                  <button
                    key={label}
                    className={`pill ${rangeH === v ? "active" : ""}`}
                    onClick={() => setRangeH(v)}
                  >{label}</button>
                ))}
              </div>
              <input
                className="log-search"
                type="search"
                placeholder="Search log lines…"
                value={q}
                onChange={(e) => setQ(e.target.value)}
              />
              <select value={level} onChange={(e) => setLevel(e.target.value)} aria-label="Level filter">
                <option value="">All levels</option>
                <option value="error">error</option>
                <option value="fatal">fatal</option>
                <option value="warn">warn</option>
                <option value="info">info</option>
                <option value="unknown">unknown</option>
              </select>
              <select value={source} onChange={(e) => setSource(e.target.value)} aria-label="Source filter">
                <option value="">All sources</option>
                {[...new Set(logs.map((l) => l.source))].sort().map((s) => (
                  <option key={s} value={s}>{s}</option>
                ))}
              </select>
              {(q || level || source || rangeH !== 6) && (
                <button
                  className="btn ghost small"
                  onClick={() => { setQ(""); setLevel(""); setSource(""); setRangeH(6); }}
                >Reset</button>
              )}
            </div>
            <div className="meta" style={{ marginBottom: 8 }}>
              {logs.length} event{logs.length === 1 ? "" : "s"}
              {rangeH !== "all" ? ` · last ${rangeH}h` : " · all stored"}
              {debouncedQ ? ` · matching “${debouncedQ}”` : ""}
            </div>
          </div>
          <div className="logbox" ref={logRef}>
            {logs.length === 0 && <div className="muted">No log lines received.</div>}
            {logs.map((l, i) => (
              <div key={i} className={`logline ${l.level}`}>
                <span className="ts">{l.ts ? new Date(l.ts).toLocaleTimeString() : ""}</span>
                <span className="src">[{l.source}]</span>
                {l.level !== "unknown" && <span className="src">{l.level}</span>}
                {l.line}
              </div>
            ))}
          </div>
        </div>

        <div className="section">
          <h3>Security events</h3>
          <div className="card">
            <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Time</th><th>Event</th><th>IP</th><th>Detail</th></tr></thead>
              <tbody>
                {audit.length === 0 && <tr><td colSpan={4} className="muted">No events</td></tr>}
                {audit.map((a, i) => (
                  <tr key={i}>
                    <td className="mono">{new Date(a.ts).toLocaleTimeString()}</td>
                    <td><span className={`badge ${a.kind.includes("fail") || a.kind.includes("replay") ? "down" : "muted"}`}>{a.kind}</span></td>
                    <td className="mono">{a.ip ?? "—"}</td>
                    <td className="muted">{a.detail ?? ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            </div>
          </div>
        </div>
      </main>

      {showDocs && project.config?.docsUrl && (
        <div style={{ position: "fixed", inset: 0, background: "rgba(0,0,0,.6)", display: "flex", alignItems: "center", justifyContent: "center", zIndex: 50 }} onClick={() => setShowDocs(false)}>
          <div className="card" style={{ width: "min(1100px, calc(100vw - 24px))", height: "min(720px, calc(100dvh - 48px))", display: "flex", flexDirection: "column", padding: 0, overflow: "hidden" }} onClick={(e) => e.stopPropagation()}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", padding: "10px 16px", borderBottom: "1px solid var(--border)" }}>
              <b>API Docs — {project.name}</b>
              <div style={{ display: "flex", gap: 8 }}>
                <a className="btn ghost small" href={project.config.docsUrl} target="_blank" rel="noreferrer">Open full page ↗</a>
                <button className="btn ghost small" onClick={() => setShowDocs(false)}>Close</button>
              </div>
            </div>
            <iframe src={project.config.docsUrl} title="API documentation" style={{ flex: 1, border: 0, background: "#fff" }} />
          </div>
        </div>
      )}
    </>
  );
}
