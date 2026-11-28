import { randomBytes, createHash, createHmac } from "node:crypto";
import type { AgentConfig } from "./config.js";

function canonicalString(method: string, path: string, timestamp: string, nonce: string, body: string): string {
  const bodyHash = createHash("sha256").update(body, "utf8").digest("hex");
  return [method.toUpperCase(), path, timestamp, nonce, bodyHash].join("\n");
}

export interface PostResult { ok: boolean; status: number; error?: string }

export async function signedPost(cfg: AgentConfig, apiPath: string, payload: unknown): Promise<PostResult> {
  const body = JSON.stringify(payload);
  const timestamp = String(Math.floor(Date.now() / 1000));
  const nonce = randomBytes(16).toString("hex");
  const canon = canonicalString("POST", apiPath, timestamp, nonce, body);
  const signature = createHmac("sha256", cfg.signingSecret).update(canon, "utf8").digest("hex");

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), cfg.requestTimeoutMs);
  try {
    const res = await fetch(cfg.hub + apiPath, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${cfg.apiKey}`,
        "x-sm-timestamp": timestamp,
        "x-sm-nonce": nonce,
        "x-sm-signature": signature,
      },
      body,
      signal: ctrl.signal,
    });
    return { ok: res.ok, status: res.status };
  } catch (e) {
    return { ok: false, status: 0, error: e instanceof Error ? e.message.slice(0, 200) : "network error" };
  } finally {
    clearTimeout(timer);
  }
}
