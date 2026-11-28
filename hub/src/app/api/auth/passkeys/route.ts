import { NextRequest, NextResponse } from "next/server";
import { getSession } from "@/lib/auth";
import { listPasskeys, removePasskey, passkeyCount } from "@/lib/webauthn";
import { store } from "@/lib/store";
import { env } from "@/lib/env";

export const dynamic = "force-dynamic";

export async function GET() {
  const session = await getSession();
  if (!session) return NextResponse.json({ ok: false, error: "unauthorized" }, { status: 401 });
  return NextResponse.json({ ok: true, passkeys: await listPasskeys(session.sub), rpID: env.RP_ID });
}

export async function DELETE(req: NextRequest) {
  const session = await getSession();
  if (!session) return NextResponse.json({ ok: false, error: "unauthorized" }, { status: 401 });
  const id = new URL(req.url).searchParams.get("id") ?? "";
  if (!id || id.length > 20) return NextResponse.json({ ok: false, error: "bad request" }, { status: 400 });
  if (!(await removePasskey(session.sub, id))) return NextResponse.json({ ok: false, error: "not found" }, { status: 404 });
  store.auditEvent({ kind: "auth.passkey_removed", detail: `passkey removed for ${session.sub} (${id}…)` });
  return NextResponse.json({ ok: true, remaining: await passkeyCount(session.sub) });
}
