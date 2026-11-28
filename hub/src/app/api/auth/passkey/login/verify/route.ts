import { NextRequest, NextResponse } from "next/server";
import { verifyAuthentication } from "@/lib/webauthn";
import { SESSION_COOKIE } from "@/lib/auth";
import { createSessionToken } from "@/lib/crypto";
import { env } from "@/lib/env";
import { store } from "@/lib/store";
import type { AuthenticationResponseJSON } from "@simplewebauthn/server";

export const dynamic = "force-dynamic";

// Throttle passkey login attempts: 20 / 5 min per IP
const attempts = new Map<string, { windowStart: number; count: number }>();
const MAX_ATTEMPTS = 20;
const WINDOW_MS = 5 * 60 * 1000;

export async function POST(req: NextRequest) {
  const ip = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ?? "local";
  const now = Date.now();
  const a = attempts.get(ip);
  if (a && now - a.windowStart <= WINDOW_MS && a.count >= MAX_ATTEMPTS) {
    return NextResponse.json({ ok: false, error: "too many attempts" }, { status: 429 });
  }
  if (!a || now - a.windowStart > WINDOW_MS) attempts.set(ip, { windowStart: now, count: 1 });
  else a.count++;

  let body: { username?: string; flowId?: string; response?: AuthenticationResponseJSON };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ ok: false, error: "bad request" }, { status: 400 });
  }

  const username = String(body.username ?? "").slice(0, 100) || env.DASH_USER;
  if (username !== env.DASH_USER || !body.flowId || !body.response) {
    return NextResponse.json({ ok: false, error: "invalid request" }, { status: 400 });
  }

  const result = await verifyAuthentication(username, String(body.flowId).slice(0, 64), body.response);
  if (!result.ok) {
    store.auditEvent({ kind: "ingest.auth_fail", ip, detail: "passkey auth failed" });
    return NextResponse.json({ ok: false, error: "passkey verification failed" }, { status: 401 });
  }

  store.auditEvent({ kind: "auth.login_ok", ip, detail: `passkey login (${result.credentialId}…)` });
  const token = createSessionToken(username);
  const proto = req.headers.get("x-forwarded-proto") ?? req.nextUrl.protocol.replace(":", "");
  const res = NextResponse.json({ ok: true });
  res.cookies.set(SESSION_COOKIE, token, {
    httpOnly: true,
    secure: proto === "https",
    sameSite: "strict",
    path: "/",
    maxAge: 12 * 3600,
  });
  return res;
}
