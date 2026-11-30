import { isAuthed } from "@/lib/auth";
import { store } from "@/lib/store";

export const dynamic = "force-dynamic";

// SSE stream: pushes a compact snapshot every 2s to authenticated dashboard clients.
export async function GET(req: Request) {
  if (!(await isAuthed())) {
    return new Response("unauthorized", { status: 401 });
  }

  const encoder = new TextEncoder();
  let iv: ReturnType<typeof setInterval> | undefined;

  const stream = new ReadableStream({
    start(controller) {
      // Audit changes rarely but costs a D1 scan — refresh it every 15th tick
      // (~30s) instead of every 2s tick. Status payloads stay fresh.
      let auditCache: unknown[] = [];
      let tick = 0;
      const send = async () => {
        try {
          tick++;
          const list = await store.listProjects();
          const projects = await Promise.all(list.map(async (p) => ({
            ...p,
            status: await store.statusOf(p),
            authFailures: await store.authFailureCount(p.id),
          })));
          if (tick === 1 || tick % 15 === 0) {
            auditCache = await store.getAudit(50);
          }
          controller.enqueue(
            encoder.encode(`data: ${JSON.stringify({ ts: Date.now(), projects, audit: auditCache })}\n\n`)
          );
        } catch {
          // stream closed
        }
      };
      void send();
      iv = setInterval(() => void send(), 2000);
      req.signal.addEventListener("abort", () => iv && clearInterval(iv), { once: true });
    },
    cancel() {
      if (iv) clearInterval(iv);
    },
  });

  return new Response(stream, {
    headers: {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    },
  });
}
