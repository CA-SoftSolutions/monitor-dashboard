import { NextRequest, NextResponse } from "next/server";
import { isAuthed } from "@/lib/auth";
import { env } from "@/lib/env";

export const dynamic = "force-dynamic";

const HOP_BY_HOP = new Set(["connection", "keep-alive", "transfer-encoding", "upgrade", "host", "content-length"]);

// Authenticated reverse proxy for the OOrum API Swagger UI.
// /apidocs/        -> {upstream}/api/docs/
// /apidocs/docs.json -> {upstream}/api/docs.json
// /apidocs/<asset> -> {upstream}/api/docs/<asset>
// Requires a dashboard session; injects the upstream Basic-auth credentials
// server-side so they never reach the browser.
export async function GET(req: NextRequest, { params }: { params: Promise<{ path?: string[] }> }) {
  if (!(await isAuthed())) {
    return NextResponse.json({ ok: false, error: "unauthorized" }, { status: 401 });
  }
  if (!env.DOCS_AUTH) {
    return NextResponse.json({ ok: false, error: "not found" }, { status: 404 });
  }

  const { path } = await params;
  const segs = path ?? [];
  let upstreamPath: string;
  if (segs.length === 0) {
    upstreamPath = "/api/docs/";
  } else if (segs.length === 1 && segs[0] === "docs.json") {
    upstreamPath = "/api/docs.json";
  } else {
    upstreamPath = "/api/docs/" + segs.map(encodeURIComponent).join("/");
  }
  const qs = req.nextUrl.search;
  const url = env.DOCS_UPSTREAM + upstreamPath + qs;

  const headers = new Headers();
  headers.set("authorization", `Basic ${env.DOCS_AUTH}`);
  headers.set("accept", req.headers.get("accept") ?? "*/*");
  const upstream = await fetch(url, { headers, redirect: "manual", cache: "no-store" });

  const contentType = upstream.headers.get("content-type") ?? "application/octet-stream";
  let body: BodyInit = await upstream.arrayBuffer();

  if (contentType.includes("text/html")) {
    // Next redirects /apidocs/ -> /apidocs, so relative "./asset" URLs in the
    // Swagger UI HTML would resolve to the site root and 404. A <base> tag
    // pins all relative URLs inside the proxy regardless of trailing slash.
    const html = new TextDecoder().decode(body as ArrayBuffer);
    const withBase = /<head[^>]*>/i.test(html)
      ? html.replace(/<head[^>]*>/i, (m) => `${m}<base href="/apidocs/">`)
      : `<base href="/apidocs/">` + html;
    body = withBase
      .replaceAll("/api/docs.json", "/apidocs/docs.json")
      .replaceAll("/api/docs", "/apidocs");
  } else if (contentType.includes("text/") || contentType.includes("javascript") || contentType.includes("json")) {
    const text = new TextDecoder().decode(body as ArrayBuffer);
    const rewritten = text
      .replaceAll("/api/docs.json", "/apidocs/docs.json")
      .replaceAll("/api/docs", "/apidocs")
      // Swagger "Try it out" server URL — point at the real API origin
      .replaceAll('"url":"/api"', `"url":"${env.DOCS_UPSTREAM}/api"`)
      .replaceAll('"url": "/api"', `"url": "${env.DOCS_UPSTREAM}/api"`);
    if (rewritten !== text) body = rewritten;
  }

  const resHeaders = new Headers();
  for (const [k, v] of upstream.headers) {
    if (!HOP_BY_HOP.has(k.toLowerCase())) resHeaders.set(k, v);
  }
  const loc = resHeaders.get("location");
  if (loc) {
    resHeaders.set("location", loc
      .replace(env.DOCS_UPSTREAM + "/api/docs.json", "/apidocs/docs.json")
      .replace(env.DOCS_UPSTREAM + "/api/docs", "/apidocs"));
  }
  resHeaders.set("content-type", contentType);
  resHeaders.set("x-robots-tag", "noindex, nofollow");
  resHeaders.set("cache-control", "private, no-store");
  return new NextResponse(body, { status: upstream.status, headers: resHeaders });
}
