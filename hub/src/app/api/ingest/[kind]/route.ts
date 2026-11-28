import { handleIngest } from "@/lib/ingest";
import type { IngestKind } from "@site-monitor/shared";

export const dynamic = "force-dynamic";

const KINDS = new Set<IngestKind>(["heartbeat", "uptime", "metrics", "logs"]);

export async function POST(req: Request, ctx: { params: Promise<{ kind: string }> }) {
  const { kind } = await ctx.params;
  if (!KINDS.has(kind as IngestKind)) {
    return Response.json({ ok: false, error: "unknown endpoint" }, { status: 404 });
  }
  const result = await handleIngest(req, kind as IngestKind);
  return Response.json(
    { ok: result.ok, ...(result.error ? { error: result.error } : {}), serverTs: new Date().toISOString() },
    { status: result.status }
  );
}

// No GET — ingest is write-only
export async function GET() {
  return Response.json({ ok: false, error: "method not allowed" }, { status: 405 });
}
