"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";

type AuditEvent = { ts: string; kind: string; projectId?: string; ip?: string; detail?: string };
type ProjectOpt = { id: string; name: string };

const CATEGORIES = ["", "auth", "ingest", "project"];
const RANGES: [number | "all", string][] = [[1, "1h"], [6, "6h"], [24, "24h"], [168, "7d"], ["all", "All"]];

export default function SecurityClient({ projects }: { projects: ProjectOpt[] }) {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [project, setProject] = useState("");
  const [cat, setCat] = useState("");
  const [kind, setKind] = useState("");
  const [rangeH, setRangeH] = useState<number | "all">(24);
  const [q, setQ] = useState("");
  const [debouncedQ, setDebouncedQ] = useState("");
  const [loading, setLoading] = useState(false);
  const [page, setPage] = useState(0);
  const nameOf = useRef(new Map(projects.map((p) => [p.id, p.name])));

  useEffect(() => {
    const t = setTimeout(() => setDebouncedQ(q.trim()), 350);
    return () => clearTimeout(t);
  }, [q]);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams({ limit: "1000" });
      if (project) params.set("project", project);
      if (cat) params.set("cat", cat);
      if (kind) params.set("kind", kind);
      if (rangeH !== "all") params.set("since", new Date(Date.now() - rangeH * 3600_000).toISOString());
      if (debouncedQ) params.set("q", debouncedQ);
      const res = await fetch(`/api/security?${params}`, { cache: "no-store" });
      if (res.ok) setEvents((await res.json()).events ?? []);
    } catch { /* retry next tick */ } finally {
      setLoading(false);
    }
  }, [project, cat, kind, rangeH, debouncedQ]);

  useEffect(() => {
    load();
    const iv = setInterval(load, 30000);
    return () => clearInterval(iv);
  }, [load]);

  const filtered = events;
  const PAGE_SIZE = 15;
  const pageCount = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const cur = Math.min(page, pageCount - 1);
  const pageEvents = filtered.slice(cur * PAGE_SIZE, cur * PAGE_SIZE + PAGE_SIZE);
  const kinds = [...new Set(events.map((e) => e.kind))].sort();

  // Reset to first page whenever filters change
  useEffect(() => { setPage(0); }, [project, cat, kind, rangeH, debouncedQ]);

  return (
    <>
      <header className="topbar">
        <div className="brand">
          <Link href="/" className="muted" style={{ fontSize: 18 }}>←</Link>
          <h1>Security events</h1>
        </div>
        <div className="actions">
          <button className="btn ghost small" onClick={load} disabled={loading}>
            {loading ? "Loading…" : "Refresh"}
          </button>
        </div>
      </header>

      <main className="wrap">
        <div className="card">
          <div className="log-filters">
            <div className="range-pills">
              {RANGES.map(([v, label]) => (
                <button key={label} className={`pill ${rangeH === v ? "active" : ""}`} onClick={() => setRangeH(v)}>{label}</button>
              ))}
            </div>
            <input className="log-search" type="search" placeholder="Search kind, IP, detail…" value={q} onChange={(e) => setQ(e.target.value)} />
            <select value={project} onChange={(e) => setProject(e.target.value)} aria-label="Project filter">
              <option value="">All projects</option>
              {projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
            <select value={cat} onChange={(e) => setCat(e.target.value)} aria-label="Category filter">
              <option value="">All categories</option>
              {CATEGORIES.filter(Boolean).map((c) => <option key={c} value={c}>{c}</option>)}
            </select>
            <select value={kind} onChange={(e) => setKind(e.target.value)} aria-label="Event kind filter">
              <option value="">All events</option>
              {kinds.map((k) => <option key={k} value={k}>{k}</option>)}
            </select>
            {(q || project || cat || kind || rangeH !== 24) && (
              <button className="btn ghost small" onClick={() => { setQ(""); setProject(""); setCat(""); setKind(""); setRangeH(24); }}>Reset</button>
            )}
          </div>
          <div className="meta" style={{ marginBottom: 8 }}>
            {filtered.length} event{filtered.length === 1 ? "" : "s"}
            {rangeH !== "all" ? ` · last ${rangeH}h` : " · max 15 days retained"}
            {debouncedQ ? ` · matching “${debouncedQ}”` : ""}
          </div>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr><th>Time</th><th>Event</th><th>Project</th><th>IP</th><th>Detail</th></tr>
              </thead>
              <tbody>
                {pageEvents.length === 0 && <tr><td colSpan={5} className="muted">No events</td></tr>}
                {pageEvents.map((a, i) => (
                  <tr key={i}>
                    <td className="mono">{new Date(a.ts).toLocaleString()}</td>
                    <td><span className={`badge ${a.kind.includes("fail") || a.kind.includes("replay") || a.kind.includes("locked") ? "down" : a.kind.includes("ok") || a.kind.includes("login") ? "up" : "muted"}`}>{a.kind}</span></td>
                    <td className="mono">{a.projectId ? (nameOf.current.get(a.projectId) ?? a.projectId) : "—"}</td>
                    <td className="mono">{a.ip ?? "—"}</td>
                    <td className="muted">{a.detail ?? ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {pageCount > 1 && (
            <div className="log-filters" style={{ marginTop: 10, marginBottom: 0, justifyContent: "flex-end" }}>
              <span className="meta">Page {cur + 1} of {pageCount}</span>
              <button className="btn ghost small" disabled={cur === 0} onClick={() => setPage(cur - 1)}>← Prev</button>
              <button className="btn ghost small" disabled={cur >= pageCount - 1} onClick={() => setPage(cur + 1)}>Next →</button>
            </div>
          )}
        </div>
      </main>
    </>
  );
}
