import { NextRequest, NextResponse } from "next/server";
import { isAuthed } from "@/lib/auth";
import { store, type Project, type ProjectConfig } from "@/lib/store";
import { generateSecrets } from "@/lib/crypto";

export const dynamic = "force-dynamic";

export async function GET() {
  if (!(await isAuthed())) return NextResponse.json({ ok: false, error: "unauthorized" }, { status: 401 });
  const list = await store.listProjects();
  const projects = await Promise.all(list.map(async (p) => ({
    ...p,
    status: await store.statusOf(p),
    authFailures: await store.authFailureCount(p.id),
  })));
  return NextResponse.json({ ok: true, projects });
}

export async function POST(req: NextRequest) {
  if (!(await isAuthed())) return NextResponse.json({ ok: false, error: "unauthorized" }, { status: 401 });

  let body: { name?: string; type?: string; config?: ProjectConfig; allowedIps?: string[] };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ ok: false, error: "bad request" }, { status: 400 });
  }

  const name = String(body.name ?? "").trim().slice(0, 100);
  const type = String(body.type ?? "node-agent");
  if (!name) return NextResponse.json({ ok: false, error: "name required" }, { status: 400 });
  if (!["node-agent", "php-agent", "external-only"].includes(type)) {
    return NextResponse.json({ ok: false, error: "invalid type" }, { status: 400 });
  }

  const id = slugify(name) + "-" + Math.random().toString(36).slice(2, 6);
  if (await store.getProject(id)) {
    return NextResponse.json({ ok: false, error: "id collision" }, { status: 500 });
  }

  // validate config URLs
  const config = sanitizeConfig(body.config);
  const allowedIps = Array.isArray(body.allowedIps)
    ? body.allowedIps.map((ip) => String(ip).trim()).filter((ip) => /^[0-9a-fA-F.:]+$/.test(ip)).slice(0, 20)
    : undefined;

  const secrets = generateSecrets();
  const project: Project = {
    id,
    name,
    type: type as Project["type"],
    apiKeyHash: secrets.apiKeyHash,
    signingSecretEnc: secrets.signingSecretEnc,
    allowedIps: allowedIps && allowedIps.length ? allowedIps : undefined,
    revoked: false,
    createdAt: new Date().toISOString(),
    config,
  };
  await store.addProject(project);

  // Secrets shown ONCE — never retrievable again
  return NextResponse.json({
    ok: true,
    project: { id, name, type, config, allowedIps, createdAt: project.createdAt },
    secrets: { apiKey: secrets.apiKey, signingSecret: secrets.signingSecret },
  });
}

function slugify(s: string): string {
  return s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40) || "project";
}

function sanitizeConfig(c?: ProjectConfig): ProjectConfig {
  const out: ProjectConfig = {};
  if (Array.isArray(c?.checkUrls)) {
    out.checkUrls = c.checkUrls
      .map((u) => String(u).trim())
      .filter((u) => /^https?:\/\//.test(u))
      .slice(0, 20);
  }
  if (typeof c?.intervalSec === "number" && c.intervalSec >= 15 && c.intervalSec <= 3600) {
    out.intervalSec = Math.floor(c.intervalSec);
  }
  // logPaths/accessLogPath are agent-side hints — store but cap length
  if (Array.isArray(c?.logPaths)) out.logPaths = c.logPaths.map((p) => String(p).slice(0, 300)).slice(0, 10);
  if (typeof c?.accessLogPath === "string") out.accessLogPath = c.accessLogPath.slice(0, 300);
  return out;
}
