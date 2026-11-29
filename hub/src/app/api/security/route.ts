import { NextRequest, NextResponse } from "next/server";
import { isAuthed } from "@/lib/auth";
import { store } from "@/lib/store";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  if (!(await isAuthed())) return NextResponse.json({ ok: false, error: "unauthorized" }, { status: 401 });
  const url = new URL(req.url);
  const limit = Math.min(parseInt(url.searchParams.get("limit") ?? "500", 10) || 500, 2000);

  const sinceParam = url.searchParams.get("since");
  const since = sinceParam && !Number.isNaN(Date.parse(sinceParam)) ? new Date(sinceParam).toISOString() : undefined;
  const kindPrefix = url.searchParams.get("cat") || undefined;
  const kind = url.searchParams.get("kind") || undefined;
  const projectId = url.searchParams.get("project") || undefined;
  const query = url.searchParams.get("q")?.slice(0, 200) || undefined;

  const events = await store.getAudit(limit, { projectId, kind, kindPrefix, since, query });
  return NextResponse.json({ ok: true, events });
}
