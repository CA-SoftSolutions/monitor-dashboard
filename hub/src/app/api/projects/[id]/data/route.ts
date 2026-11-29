import { NextRequest, NextResponse } from "next/server";
import { isAuthed } from "@/lib/auth";
import { store, toPublic } from "@/lib/store";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest, { params }: { params: Promise<{ id: string }> }) {
  if (!(await isAuthed())) return NextResponse.json({ ok: false, error: "unauthorized" }, { status: 401 });
  const { id } = await params;
  const p = await store.getProject(id);
  if (!p) return NextResponse.json({ ok: false, error: "not found" }, { status: 404 });

  const url = new URL(req.url);
  const what = url.searchParams.get("what") ?? "all";
  const limit = Math.min(parseInt(url.searchParams.get("limit") ?? "500", 10) || 500, 5000);

  // Log filters — shared by what=logs and the default "all" response
  const sinceParam = url.searchParams.get("since");
  const since = sinceParam && !Number.isNaN(Date.parse(sinceParam)) ? new Date(sinceParam).toISOString() : undefined;
  const levelParam = url.searchParams.get("level") ?? undefined;
  const sourceParam = url.searchParams.get("source") ?? undefined;
  const queryParam = url.searchParams.get("q")?.slice(0, 200) || undefined;
  const logFilter = { since, query: queryParam, source: sourceParam };

  const pub = toPublic(p);
  const base = {
    ok: true,
    project: { ...pub, status: await store.statusOf(pub), authFailures: await store.authFailureCount(id) },
    audit: (await store.getAudit(100)).filter((a) => !a.projectId || a.projectId === id),
  };

  switch (what) {
    case "uptime":
      return NextResponse.json({ ...base, uptime: await store.getUptime(id, url.searchParams.get("url") ?? undefined, limit) });
    case "metrics":
      return NextResponse.json({ ...base, metrics: await store.getMetrics(id, limit) });
    case "logs": {
      return NextResponse.json({ ...base, logs: await store.getLogs(id, limit, levelParam, logFilter) });
    }
    case "status":
      return NextResponse.json({ ok: true, status: await store.statusOf(pub), heartbeat: await store.getHeartbeat(id) });
    default:
      return NextResponse.json({
        ...base,
        uptime: await store.getUptime(id, undefined, 1000),
        metrics: await store.getMetrics(id, 1000),
        logs: await store.getLogs(id, 3000, levelParam, logFilter),
        heartbeat: await store.getHeartbeat(id),
      });
  }
}
