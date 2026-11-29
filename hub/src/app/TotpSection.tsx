"use client";

import { useCallback, useEffect, useState } from "react";

type EnrollState = { secret: string; otpauth: string; qr: string } | null;

export default function TotpSection() {
  const [enabled, setEnabled] = useState<boolean | null>(null);
  const [pending, setPending] = useState(false);
  const [enroll, setEnroll] = useState<EnrollState>(null);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [ok, setOk] = useState("");

  const refresh = useCallback(async () => {
    try {
      const res = await fetch("/api/auth/totp");
      const data = await res.json();
      if (res.ok) { setEnabled(data.enabled); setPending(data.pending); }
    } catch { /* ignore */ }
  }, []);

  useEffect(() => { refresh(); }, [refresh]);

  async function startEnroll() {
    setBusy(true); setErr(""); setOk("");
    try {
      const res = await fetch("/api/auth/totp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      const data = await res.json();
      if (!res.ok) { setErr(data.error ?? "failed to start"); return; }
      setEnroll({ secret: data.secret, otpauth: data.otpauth, qr: data.qr });
      setPending(true);
    } catch {
      setErr("network error");
    } finally {
      setBusy(false);
    }
  }

  async function confirmEnroll(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true); setErr(""); setOk("");
    try {
      const res = await fetch("/api/auth/totp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code }),
      });
      const data = await res.json();
      if (!res.ok) { setErr(data.error ?? "verification failed"); return; }
      setOk("Authenticator app enrolled — you'll use its 6-digit codes at login.");
      setEnroll(null); setCode(""); setPending(false); setEnabled(true);
    } catch {
      setErr("network error");
    } finally {
      setBusy(false);
    }
  }

  async function disable() {
    if (!confirm("Disable authenticator-app login? You'll fall back to email codes / passkeys.")) return;
    const res = await fetch("/api/auth/totp", { method: "DELETE" });
    if (res.ok) { setEnabled(false); setOk("Authenticator login disabled."); }
    else setErr("failed to disable");
  }

  return (
    <div className="section">
      <h3>Authenticator app (TOTP)</h3>
      <div className="card">
        <p className="muted" style={{ marginTop: 0 }}>
          Add a second factor that works offline — Google Authenticator, Authy, 1Password, etc.
          {enabled && <> Status: <b style={{ color: "var(--green)" }}>ENABLED</b></>}
          {enabled === false && <> Status: <b>not enrolled</b></>}
        </p>

        {err && <div style={{ color: "var(--red)", fontSize: 13, marginBottom: 8 }}>{err}</div>}
        {ok && <div style={{ color: "var(--green)", fontSize: 13, marginBottom: 8 }}>{ok}</div>}

        {enroll ? (
          <div>
            <p style={{ fontSize: 14 }}>
              1. Scan this QR code with your authenticator app (or enter the key manually):
            </p>
            <div style={{ textAlign: "center", margin: "12px 0" }}>
              {/* eslint-disable-next-line @next/next/no-img-element */}
              <img src={enroll.qr} alt="TOTP QR code" width={220} height={220} />
            </div>
            <p className="mono" style={{ wordBreak: "break-all", fontSize: 12, textAlign: "center" }}>{enroll.secret}</p>
            <p style={{ fontSize: 14 }}>2. Enter the 6-digit code it shows to finish enrollment:</p>
            <form onSubmit={confirmEnroll} style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
              <input
                type="text"
                inputMode="numeric"
                pattern="[0-9]{6}"
                maxLength={6}
                placeholder="000000"
                value={code}
                onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
                required
                style={{ letterSpacing: "0.4em", textAlign: "center", fontSize: "1.2rem", width: 160 }}
              />
              <button className="btn" type="submit" disabled={busy || code.length !== 6}>
                {busy ? "Verifying…" : "Confirm"}
              </button>
              <button className="btn ghost" type="button" onClick={() => { setEnroll(null); setCode(""); setPending(false); }}>
                Cancel
              </button>
            </form>
          </div>
        ) : enabled ? (
          <button className="btn ghost" onClick={disable}>Disable authenticator login</button>
        ) : (
          <button className="btn" onClick={startEnroll} disabled={busy || pending}>
            {busy ? "Generating…" : pending ? "Enrollment pending — restart" : "Set up authenticator app"}
          </button>
        )}
      </div>
    </div>
  );
}
