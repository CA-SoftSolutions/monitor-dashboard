"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import PasskeySection from "./PasskeySection";
import TotpSection from "./TotpSection";

type Status = {
  agent: "online" | "offline" | "never";
  uptime?: { ok: boolean; statusCode?: number; latencyMs?: number; ts?: string; url?: string };
  lastHeartbeat?: string;
};

type Project = {
  id: string;
  name: string;
  type: string;
  createdAt: string;
  revoked: boolean;
  agentVersion?: string;
  lastSeenIp?: string;
  config: { checkUrls?: string[]; intervalSec?: number };
  status: Status;
  authFailures: number;
};

type AuditEvent = { ts: string; kind: string; projectId?: string; ip?: string; detail?: string };

export default function Dashboard({
  initialProjects,
  initialAudit,
}: {
  initialProjects: Project[];
  initialAudit: AuditEvent[];
}) {
  const [projects, setProjects] = useState<Project[]>(initialProjects);
  const [audit, setAudit] = useState<AuditEvent[]>(initialAudit);
  const [showNew, setShowNew] = useState(false);
  const [secrets, setSecrets] = useState<{ apiKey: string; signingSecret: string; name: string } | null>(null);
  const esRef = useRef<EventSource | null>(null);

  useEffect(() => {
    const es = new EventSource("/api/stream");
    esRef.current = es;
    es.onmessage = (e) => {
      try {
        const data = JSON.parse(e.data);
        setProjects(data.projects);
        setAudit(data.audit);
      } catch { /* ignore */ }
    };
    es.onerror = () => { /* browser auto-reconnects */ };
    return () => es.close();
  }, []);

  async function logout() {
    await fetch("/api/auth/logout", { method: "POST" });
    location.href = "/login";
  }

  return (
    <>
      <header className="topbar">
        <div className="brand">
          <span className="dot green" />
          <h1>SiteMonitor</h1>
        </div>
        <div className="actions">
          <Link href="/security" className="btn ghost">Security</Link>
          <button className="btn" onClick={() => setShowNew(true)}>+ Add Project</button>
          <button className="btn ghost" onClick={logout}>Log out</button>
        </div>
      </header>

      <main className="wrap">
        <div className="grid">
          {projects.length === 0 && (
            <div className="card empty" style={{ gridColumn: "1/-1" }}>
              No projects yet. Click <b>Add Project</b> to connect your first site.
            </div>
          )}
          {projects.map((p) => (
            <ProjectCard key={p.id} p={p} />
          ))}
        </div>

        <div className="section">
          <h3>Security audit <Link href="/security" className="muted" style={{ fontSize: 12, fontWeight: 400 }}>view all →</Link></h3>
          <div className="card">
            <div className="table-wrap">
            <table className="table">
              <thead>
                <tr><th>Time</th><th>Event</th><th>Project</th><th>IP</th><th>Detail</th></tr>
              </thead>
              <tbody>
                {audit.slice(0, 15).length === 0 && <tr><td colSpan={5} className="muted">No events</td></tr>}
                {audit.slice(0, 15).map((a, i) => (
                  <tr key={i}>
                    <td className="mono">{new Date(a.ts).toLocaleTimeString()}</td>
                    <td><span className={`badge ${a.kind.includes("fail") || a.kind.includes("replay") ? "down" : "muted"}`}>{a.kind}</span></td>
                    <td className="mono">{a.projectId ?? "—"}</td>
                    <td className="mono">{a.ip ?? "—"}</td>
                    <td className="muted">{a.detail ?? ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            </div>
          </div>
        </div>

        <PasskeySection />
        <TotpSection />
      </main>

      {showNew && <NewProjectModal onClose={() => setShowNew(false)} onCreated={(s) => { setShowNew(false); setSecrets(s); }} />}
      {secrets && <SecretsModal s={secrets} onClose={() => setSecrets(null)} />}
    </>
  );
}

function ProjectCard({ p }: { p: Project }) {
  const up = p.status.uptime;
  const agentDot = p.status.agent === "online" ? "green" : p.status.agent === "offline" ? "red" : "grey";
  return (
    <Link href={`/project/${p.id}`} className="card" style={{ display: "block", color: "inherit" }}>
      <h2>
        <span className={`dot ${agentDot}`} />
        {p.name}
        {p.revoked && <span className="badge warn">REVOKED</span>}
        {p.authFailures > 10 && <span className="badge down">{p.authFailures} auth fails</span>}
      </h2>
      <div className="meta mono">{p.id} · {p.type} · agent v{p.agentVersion ?? "?"}</div>
      <div className="stats">
        <div className="stat">
          <div className="v">{up ? (up.ok ? <span style={{ color: "var(--green)" }}>UP</span> : <span style={{ color: "var(--red)" }}>DOWN</span>) : "—"}</div>
          <div className="l">Last check</div>
        </div>
        <div className="stat">
          <div className="v">{up?.latencyMs != null ? `${Math.round(up.latencyMs)}ms` : "—"}</div>
          <div className="l">Response</div>
        </div>
        <div className="stat">
          <div className="v">{up?.statusCode ?? "—"}</div>
          <div className="l">HTTP</div>
        </div>
      </div>
      <div className="meta">
        agent: <b style={{ color: p.status.agent === "online" ? "var(--green)" : "var(--dim)" }}>{p.status.agent}</b>
        {up?.ts && <> · check {new Date(up.ts).toLocaleTimeString()}</>}
        {p.lastSeenIp && <> · from {p.lastSeenIp}</>}
      </div>
    </Link>
  );
}

function NewProjectModal({ onClose, onCreated }: { onClose: () => void; onCreated: (s: { apiKey: string; signingSecret: string; name: string }) => void }) {
  const [name, setName] = useState("");
  const [type, setType] = useState("php-agent");
  const [checkUrl, setCheckUrl] = useState("");
  const [allowedIps, setAllowedIps] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr("");
    try {
      const res = await fetch("/api/projects", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name,
          type,
          config: { checkUrls: checkUrl ? [checkUrl] : [] },
          allowedIps: allowedIps ? allowedIps.split(",").map((s) => s.trim()).filter(Boolean) : undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok) { setErr(data.error ?? "failed"); return; }
      onCreated({ apiKey: data.secrets.apiKey, signingSecret: data.secrets.signingSecret, name });
    } catch {
      setErr("network error");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div style={overlayStyle} onClick={onClose}>
      <div className="card modal-card" onClick={(e) => e.stopPropagation()}>
        <h2>Add project</h2>
        <form onSubmit={submit} className="mt">
          <div className="form-row">
            <input placeholder="Project name (e.g. OOrum Uravum)" value={name} onChange={(e) => setName(e.target.value)} required />
          </div>
          <div className="form-row">
            <select value={type} onChange={(e) => setType(e.target.value)}>
              <option value="php-agent">PHP agent (cPanel/cron)</option>
              <option value="node-agent">Node agent (VPS/Docker)</option>
              <option value="external-only">External checks only</option>
            </select>
          </div>
          <div className="form-row">
            <input placeholder="Primary URL to monitor (https://…)" value={checkUrl} onChange={(e) => setCheckUrl(e.target.value)} />
          </div>
          <div className="form-row">
            <input placeholder="Allowed agent IPs (comma-separated, optional)" value={allowedIps} onChange={(e) => setAllowedIps(e.target.value)} />
          </div>
          {err && <div style={{ color: "var(--red)", fontSize: 13, marginBottom: 8 }}>{err}</div>}
          <div className="actions">
            <button className="btn" type="submit" disabled={busy}>{busy ? "Creating…" : "Create"}</button>
            <button className="btn ghost" type="button" onClick={onClose}>Cancel</button>
          </div>
        </form>
      </div>
    </div>
  );
}

function SecretsModal({ s, onClose }: { s: { apiKey: string; signingSecret: string; name: string }; onClose: () => void }) {
  return (
    <div style={overlayStyle} onClick={onClose}>
      <div className="card modal-card" onClick={(e) => e.stopPropagation()}>
        <h2>Credentials for {s.name}</h2>
        <p className="muted" style={{ margin: "8px 0" }}>
          <b>Shown once.</b> Copy these now — they cannot be retrieved again. Store the agent config outside the web root.
        </p>
        <div className="secrets-box">
          <label className="muted">API key (Bearer)</label>
          <code>{s.apiKey}</code>
          <label className="muted" style={{ marginTop: 8, display: "block" }}>Signing secret (HMAC)</label>
          <code>{s.signingSecret}</code>
        </div>
        <div className="actions">
          <button className="btn" onClick={onClose}>I saved them</button>
        </div>
      </div>
    </div>
  );
}

const overlayStyle: React.CSSProperties = {
  position: "fixed", inset: 0, background: "rgba(0,0,0,.6)",
  display: "flex", alignItems: "center", justifyContent: "center", zIndex: 50,
};
