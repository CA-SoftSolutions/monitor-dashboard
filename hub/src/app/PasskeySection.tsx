"use client";

import { useCallback, useEffect, useState } from "react";
import { startRegistration } from "@simplewebauthn/browser";

type PasskeyInfo = { id: string; deviceType: string; createdAt: string };

export default function PasskeySection() {
  const [passkeys, setPasskeys] = useState<PasskeyInfo[]>([]);
  const [rpID, setRpID] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [ok, setOk] = useState("");

  const refresh = useCallback(async () => {
    try {
      const res = await fetch("/api/auth/passkeys");
      const data = await res.json();
      if (res.ok) { setPasskeys(data.passkeys); setRpID(data.rpID); }
    } catch { /* ignore */ }
  }, []);

  useEffect(() => { refresh(); }, [refresh]);

  async function register() {
    setBusy(true); setErr(""); setOk("");
    try {
      const optRes = await fetch("/api/auth/passkey/register", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
      const opt = await optRes.json();
      if (!optRes.ok) { setErr(opt.error ?? "failed to start"); return; }
      const attResp = await startRegistration({ optionsJSON: opt.options });
      const verRes = await fetch("/api/auth/passkey/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ flowId: opt.flowId, response: attResp }),
      });
      const ver = await verRes.json();
      if (!verRes.ok) { setErr(ver.error ?? "registration failed"); return; }
      setOk("Passkey registered. You can now sign in with it.");
      refresh();
    } catch (e) {
      if (e instanceof Error && e.name === "NotAllowedError") setErr("Cancelled or timed out.");
      else setErr(e instanceof Error ? e.message : "registration failed");
    } finally {
      setBusy(false);
    }
  }

  async function remove(idPrefix: string) {
    if (!confirm("Remove this passkey? You won't be able to use it to sign in.")) return;
    const res = await fetch(`/api/auth/passkeys?id=${encodeURIComponent(idPrefix)}`, { method: "DELETE" });
    if (res.ok) refresh(); else setErr("failed to remove");
  }

  return (
    <div className="section">
      <h3>Sign-in security</h3>
      <div className="card">
        <p className="muted" style={{ marginTop: 0 }}>
          Passkeys let you sign in with your device (Windows Hello, fingerprint, PIN, security key) — no password or email code needed.
          {rpID && <> Bound to domain: <code>{rpID}</code></>} OTP email login remains available as fallback.
        </p>
        {passkeys.length > 0 && (
          <div className="table-wrap">
          <table className="table" style={{ marginBottom: 12 }}>
            <tbody>
              {passkeys.map((p) => (
                <tr key={p.id}>
                  <td className="mono">{p.id}</td>
                  <td>{p.deviceType}</td>
                  <td className="muted">{new Date(p.createdAt).toLocaleDateString()}</td>
                  <td><button className="btn ghost small" onClick={() => remove(p.id.replace("…", ""))}>Remove</button></td>
                </tr>
              ))}
            </tbody>
          </table>
          </div>
        )}
        {err && <div style={{ color: "var(--red)", fontSize: 13, marginBottom: 8 }}>{err}</div>}
        {ok && <div style={{ color: "var(--green)", fontSize: 13, marginBottom: 8 }}>{ok}</div>}
        <button className="btn" onClick={register} disabled={busy}>
          {busy ? "Waiting for device…" : passkeys.length ? "Add another passkey" : "Register a passkey"}
        </button>
      </div>
    </div>
  );
}
