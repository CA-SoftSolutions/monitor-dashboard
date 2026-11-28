import { NextRequest, NextResponse } from "next/server";
import { authenticationOptions } from "@/lib/webauthn";
import { env } from "@/lib/env";

export const dynamic = "force-dynamic";

// Public endpoint — returns WebAuthn request options for the admin user.
// Username is optional; single-admin deployment uses env.DASH_USER.
export async function POST(req: NextRequest) {
  let body: { username?: string } = {};
  try {
    body = await req.json();
  } catch { /* empty body ok */ }
  const username = String(body.username ?? "").slice(0, 100) || env.DASH_USER;
  if (username !== env.DASH_USER) {
    return NextResponse.json({ ok: false, error: "invalid request" }, { status: 400 });
  }
  const result = await authenticationOptions(username);
  if (!result) {
    return NextResponse.json({ ok: false, error: "no passkeys registered" }, { status: 404 });
  }
  return NextResponse.json({ ok: true, options: result.options, flowId: result.flowId });
}
