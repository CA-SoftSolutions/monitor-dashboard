"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { startAuthentication } from "@simplewebauthn/browser";

export default function LoginForm() {
  const router = useRouter();
  const [step, setStep] = useState<"credentials" | "otp">("credentials");
  const [method, setMethod] = useState<"email" | "totp" | "setup">("email");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [err, setErr] = useState("");
  const [info, setInfo] = useState("");
  const [busy, setBusy] = useState(false);
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [passkeyErr, setPasskeyErr] = useState("");

  async function loginWithPasskey() {
    setPasskeyBusy(true);
    setPasskeyErr("");
    setErr("");
    try {
      const optRes = await fetch("/api/auth/passkey/login/options", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username }),
      });
      const opt = await optRes.json().catch(() => null);
      if (!optRes.ok || !opt) {
        setPasskeyErr(!opt && optRes.status >= 500 ? "Server temporarily unavailable — try again shortly." : (opt?.error === "no passkeys registered" ? "No passkey registered yet — use password + email code." : opt?.error || "Passkey login unavailable"));
        return;
      }
      const authResp = await startAuthentication({ optionsJSON: opt.options });
      const verRes = await fetch("/api/auth/passkey/login/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, flowId: opt.flowId, response: authResp }),
      });
      const ver = await verRes.json().catch(() => null);
      if (verRes.ok && ver) {
        router.replace("/");
        router.refresh();
      } else {
        setPasskeyErr(ver?.error || (verRes.status >= 500 ? "Server temporarily unavailable — try again shortly." : "Passkey verification failed"));
      }
    } catch (e) {
      if (e instanceof Error && e.name === "NotAllowedError") setPasskeyErr("Cancelled or timed out.");
      else setPasskeyErr(e instanceof Error ? e.message : "Passkey login failed");
    } finally {
      setPasskeyBusy(false);
    }
  }

  async function submitCredentials(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr("");
    try {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.otpRequired) {
        setStep("otp");
        const m = data.method === "totp" ? "totp" : data.method === "setup" ? "setup" : "email";
        setMethod(m);
        setInfo(
          m === "totp" ? "Enter the 6-digit code from your authenticator app."
          : m === "setup" ? "Enter your setup code."
          : "A 6-digit code was sent to your email. It expires in 10 minutes."
        );
        setPassword(""); // don't keep password in memory longer than needed
      } else {
        setErr(data.error === "invalid credentials" ? "Invalid credentials" : data.error || "Login failed");
      }
    } catch {
      setErr("Network error");
    } finally {
      setBusy(false);
    }
  }

  async function submitOtp(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr("");
    try {
      const res = await fetch("/api/auth/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, code }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        router.replace("/");
        router.refresh();
      } else {
        setErr(data.error || "Verification failed");
      }
    } catch {
      setErr("Network error");
    } finally {
      setBusy(false);
    }
  }

  if (step === "otp") {
    const isSetup = method === "setup";
    return (
      <form onSubmit={submitOtp}>
        <p className="muted">{info}</p>
        <input
          type="text"
          inputMode={isSetup ? "text" : "numeric"}
          pattern={isSetup ? undefined : "[0-9]{6}"}
          maxLength={isSetup ? 128 : 6}
          placeholder={isSetup ? "Setup code" : "6-digit code"}
          autoComplete="one-time-code"
          value={code}
          onChange={(e) => setCode(isSetup ? e.target.value : e.target.value.replace(/\D/g, ""))}
          required
          style={isSetup ? { fontSize: "1rem" } : { letterSpacing: "0.4em", textAlign: "center", fontSize: "1.4rem" }}
        />
        <div className="err">{err}</div>
        <button className="btn" type="submit" disabled={busy || (!isSetup && code.length !== 6) || (isSetup && !code)}>
          {busy ? "Verifying…" : "Verify & Sign in"}
        </button>
        <button
          className="btn ghost"
          type="button"
          onClick={() => { setStep("credentials"); setCode(""); setErr(""); setInfo(""); }}
        >
          Back
        </button>
      </form>
    );
  }

  return (
    <form onSubmit={submitCredentials}>
      <input
        type="text"
        placeholder="Username"
        autoComplete="username"
        value={username}
        onChange={(e) => setUsername(e.target.value)}
        required
      />
      <input
        type="password"
        placeholder="Password"
        autoComplete="current-password"
        value={password}
        onChange={(e) => setPassword(e.target.value)}
        required
      />
      <div className="err">{err}</div>
      <button className="btn" type="submit" disabled={busy}>
        {busy ? "Sending code…" : "Sign in"}
      </button>
      <div style={{ display: "flex", alignItems: "center", gap: 10, margin: "10px 0" }}>
        <div style={{ flex: 1, height: 1, background: "var(--border)" }} />
        <span className="muted" style={{ fontSize: 12 }}>or</span>
        <div style={{ flex: 1, height: 1, background: "var(--border)" }} />
      </div>
      <button className="btn ghost" type="button" onClick={loginWithPasskey} disabled={passkeyBusy}>
        {passkeyBusy ? "Waiting for device…" : "Sign in with passkey"}
      </button>
      {passkeyErr && <div className="err" style={{ marginTop: 6 }}>{passkeyErr}</div>}
      <p className="muted" style={{ fontSize: "0.8rem" }}>
        Password + verification code (authenticator app or email), or a registered passkey.
      </p>
    </form>
  );
}
