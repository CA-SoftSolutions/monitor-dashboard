import { NextRequest, NextResponse } from "next/server";
import { isAuthed } from "@/lib/auth";
import { runExternalChecks } from "@/lib/extcheck";

export const dynamic = "force-dynamic";

// Manual trigger for hub-side external uptime checks (same code the cron runs).
export async function POST(req: NextRequest) {
  if (!(await isAuthed())) return NextResponse.json({ ok: false, error: "unauthorized" }, { status: 401 });
  const started = Date.now();
  await runExternalChecks();
  return NextResponse.json({ ok: true, ms: Date.now() - started });
}
