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
      const level = url.searchParams.get("level") ?? undefined;
      return NextResponse.json({ ...base, logs: await store.getLogs(id, limit, level) });
    }
    case "status":
      return NextResponse.json({ ok: true, status: await store.statusOf(pub), heartbeat: await store.getHeartbeat(id) });
    default:
      return NextResponse.json({
        ...base,
        uptime: await store.getUptime(id, undefined, 1000),
        metrics: await store.getMetrics(id, 1000),
        logs: await store.getLogs(id, 300),
        heartbeat: await store.getHeartbeat(id),
      });
  }
}
