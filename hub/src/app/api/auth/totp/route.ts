import { NextRequest, NextResponse } from "next/server";
import { getSession } from "@/lib/auth";
import { isTotpEnabled, disableTotp, startTotpEnrollment, confirmTotpEnrollment, hasPendingEnrollment } from "@/lib/totp";
import { env } from "@/lib/env";
import { store } from "@/lib/store";
import QRCode from "qrcode";

export const dynamic = "force-dynamic";

export async function GET() {
  const session = await getSession();
  if (!session) return NextResponse.json({ ok: false, error: "unauthorized" }, { status: 401 });
  return NextResponse.json({ ok: true, enabled: await isTotpEnabled(), pending: await hasPendingEnrollment() });
}

// POST {} → start enrollment (returns secret + QR). POST {code} → confirm & activate.
export async function POST(req: NextRequest) {
  const session = await getSession();
  if (!session) return NextResponse.json({ ok: false, error: "unauthorized" }, { status: 401 });

  let body: { code?: string } = {};
  try {
    body = await req.json();
  } catch { /* empty body = start enrollment */ }

  if (body.code) {
    const code = String(body.code).replace(/\s+/g, "").slice(0, 12);
    const ok = await confirmTotpEnrollment(code);
    store.auditEvent({
      kind: ok ? "auth.totp_enroll" : "auth.totp_fail",
      ip: req.headers.get("x-forwarded-for")?.split(",")[0]?.trim(),
      detail: `user=${session.sub} enroll ${ok ? "ok" : "bad code"}`,
    });
    if (!ok) return NextResponse.json({ ok: false, error: "invalid code — check your authenticator app and try again" }, { status: 400 });
    return NextResponse.json({ ok: true, enabled: true });
  }

  if (await isTotpEnabled()) {
    return NextResponse.json({ ok: false, error: "authenticator already enrolled — disable it first" }, { status: 409 });
  }
  const { secret, otpauth } = await startTotpEnrollment();
  const qr = await QRCode.toDataURL(otpauth, { margin: 1, width: 220 });
  return NextResponse.json({ ok: true, secret, otpauth, qr, issuer: "SiteMonitor", account: env.DASH_USER });
}

export async function DELETE(req: NextRequest) {
  const session = await getSession();
  if (!session) return NextResponse.json({ ok: false, error: "unauthorized" }, { status: 401 });
  await disableTotp();
  store.auditEvent({ kind: "auth.totp_enroll", ip: req.headers.get("x-forwarded-for")?.split(",")[0]?.trim(), detail: `user=${session.sub} totp disabled` });
  return NextResponse.json({ ok: true });
}
