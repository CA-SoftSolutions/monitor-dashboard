import { getCloudflareContext } from "@opennextjs/cloudflare";

// Keep a background promise alive until it settles.
// On Workers, a floating promise is dropped when the request ends —
// ctx.waitUntil() is required. Locally (next dev/start) it just floats.
export function bg(p: Promise<unknown>): void {
  try {
    const { ctx } = getCloudflareContext();
    ctx.waitUntil(p);
  } catch {
    p.catch(() => { /* ignore background errors */ });
  }
}
