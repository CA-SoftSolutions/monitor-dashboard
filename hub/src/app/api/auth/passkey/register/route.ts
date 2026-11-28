import { NextRequest, NextResponse } from "next/server";
import { getSession } from "@/lib/auth";
import { registrationOptions, verifyRegistration } from "@/lib/webauthn";
import { store } from "@/lib/store";
import type { RegistrationResponseJSON } from "@simplewebauthn/server";

export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  const session = await getSession();
  if (!session) return NextResponse.json({ ok: false, error: "unauthorized" }, { status: 401 });
  const username = session.sub;
  const ip = req.headers.get("x-forwarded-for") ?? "local";

  let body: { flowId?: string; response?: RegistrationResponseJSON };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ ok: false, error: "bad request" }, { status: 400 });
  }

  // No flowId/response → generate registration options
  if (!body.flowId || !body.response) {
    const { options, flowId } = await registrationOptions(username);
    return NextResponse.json({ ok: true, options, flowId });
  }

  const ok = await verifyRegistration(username, String(body.flowId).slice(0, 64), body.response);
  if (!ok) {
    store.auditEvent({ kind: "auth.otp_fail", ip, detail: "passkey registration failed" });
    return NextResponse.json({ ok: false, error: "passkey registration failed" }, { status: 400 });
  }
  store.auditEvent({ kind: "auth.otp_ok", ip, detail: `passkey registered for ${username}` });
  return NextResponse.json({ ok: true });
}
