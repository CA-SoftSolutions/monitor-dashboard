import { NextRequest, NextResponse } from "next/server";
import { isAuthed } from "@/lib/auth";
import { store, toPublic, type ProjectConfig } from "@/lib/store";
import { generateSecrets } from "@/lib/crypto";

export const dynamic = "force-dynamic";

type Params = { params: Promise<{ id: string }> };

export async function GET(_req: NextRequest, { params }: Params) {
  if (!(await isAuthed())) return NextResponse.json({ ok: false, error: "unauthorized" }, { status: 401 });
  const { id } = await params;
  const p = await store.getProject(id);
  if (!p) return NextResponse.json({ ok: false, error: "not found" }, { status: 404 });
  const pub = toPublic(p);
  return NextResponse.json({
    ok: true,
    project: { ...pub, status: await store.statusOf(pub), authFailures: await store.authFailureCount(id) },
  });
}

export async function PATCH(req: NextRequest, { params }: Params) {
  if (!(await isAuthed())) return NextResponse.json({ ok: false, error: "unauthorized" }, { status: 401 });
  const { id } = await params;
  const p = await store.getProject(id);
  if (!p) return NextResponse.json({ ok: false, error: "not found" }, { status: 404 });

  let body: { action?: string; name?: string; config?: ProjectConfig; allowedIps?: string[] };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ ok: false, error: "bad request" }, { status: 400 });
  }

  switch (body.action) {
    case "rotate": {
      const secrets = generateSecrets();
      await store.updateProject(id, {
        apiKeyHash: secrets.apiKeyHash,
        signingSecretEnc: secrets.signingSecretEnc,
      });
      store.auditEvent({ kind: "key.rotated", projectId: id });
      return NextResponse.json({
        ok: true,
        secrets: { apiKey: secrets.apiKey, signingSecret: secrets.signingSecret },
      });
    }
    case "revoke":
      await store.updateProject(id, { revoked: true });
      store.auditEvent({ kind: "project.revoked", projectId: id });
      return NextResponse.json({ ok: true });
    case "unrevoke":
      await store.updateProject(id, { revoked: false });
      store.auditEvent({ kind: "project.unrevoked", projectId: id });
      return NextResponse.json({ ok: true });
    case "update": {
      const patch: Partial<typeof p> = {};
      if (typeof body.name === "string" && body.name.trim()) patch.name = body.name.trim().slice(0, 100);
      if (body.config) patch.config = sanitizeConfig(body.config);
      if (Array.isArray(body.allowedIps)) {
        patch.allowedIps = body.allowedIps.map((ip) => String(ip).trim()).filter((ip) => /^[0-9a-fA-F.:]+$/.test(ip)).slice(0, 20);
      }
      await store.updateProject(id, patch);
      return NextResponse.json({ ok: true });
    }
    default:
      return NextResponse.json({ ok: false, error: "unknown action" }, { status: 400 });
  }
}

export async function DELETE(_req: NextRequest, { params }: Params) {
  if (!(await isAuthed())) return NextResponse.json({ ok: false, error: "unauthorized" }, { status: 401 });
  const { id } = await params;
  if (!await store.removeProject(id)) {
    return NextResponse.json({ ok: false, error: "not found" }, { status: 404 });
  }
  return NextResponse.json({ ok: true });
}

function sanitizeConfig(c: ProjectConfig): ProjectConfig {
  const out: ProjectConfig = {};
  if (Array.isArray(c?.checkUrls)) out.checkUrls = c.checkUrls.map((u) => String(u).trim()).filter((u) => /^https?:\/\//.test(u)).slice(0, 20);
  if (typeof c?.intervalSec === "number" && c.intervalSec >= 15 && c.intervalSec <= 3600) out.intervalSec = Math.floor(c.intervalSec);
  if (Array.isArray(c?.logPaths)) out.logPaths = c.logPaths.map((x) => String(x).slice(0, 300)).slice(0, 10);
  if (typeof c?.accessLogPath === "string") out.accessLogPath = c.accessLogPath.slice(0, 300);
  if (typeof c?.docsUrl === "string" && /^\/(?!\/)[^\s]*$/.test(c.docsUrl)) out.docsUrl = c.docsUrl.slice(0, 200);
  if (typeof c?.beaconTokenHash === "string" && /^[0-9a-f]{64}$/i.test(c.beaconTokenHash)) out.beaconTokenHash = c.beaconTokenHash.toLowerCase();
  return out;
}
