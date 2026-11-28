import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
  type RegistrationResponseJSON,
  type AuthenticationResponseJSON,
} from "@simplewebauthn/server";
import type { PublicKeyCredentialCreationOptionsJSON, PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/server";
import { env } from "./env";
import { getDb } from "./db";

// ---------- config ----------

function rpID(): string {
  return env.RP_ID;
}
function origin(): string {
  return env.ORIGIN;
}

// ---------- credential store (D1 on Workers, memory fallback locally) ----------

interface StoredCredential {
  id: string;            // base64url credential ID
  publicKey: string;     // base64url public key
  counter: number;
  transports: string[];
  deviceType: string;
  backedUp: boolean;
  createdAt: string;
}

const memoryCreds = new Map<string, StoredCredential[]>();
const g = globalThis as unknown as { __smWebauthnCreds?: Map<string, StoredCredential[]> };
const memCreds = g.__smWebauthnCreds ?? (g.__smWebauthnCreds = memoryCreds);

interface PendingChallenge {
  challenge: string;
  kind: "reg" | "auth";
  username: string;
  expiresAt: number;
}
const CHALLENGE_TTL_MS = 5 * 60 * 1000;
const memChallenges = new Map<string, PendingChallenge>();
const g2 = globalThis as unknown as { __smWebauthnChallenges?: Map<string, PendingChallenge> };
const challenges = g2.__smWebauthnChallenges ?? (g2.__smWebauthnChallenges = memChallenges);

// memory-path GC
function gcMem() {
  const now = Date.now();
  for (const [k, v] of challenges) if (v.expiresAt < now) challenges.delete(k);
}

async function dbOrNull(): Promise<D1Database | null> {
  return getDb();
}

async function getCredentials(username: string): Promise<StoredCredential[]> {
  const db = await dbOrNull();
  if (db) {
    const { results } = await db.prepare(
      "SELECT id,public_key,counter,transports,device_type,backed_up,created_at FROM passkeys WHERE username=?"
    ).bind(username).all<{
      id: string; public_key: string; counter: number; transports: string;
      device_type: string; backed_up: number; created_at: string;
    }>();
    return (results ?? []).map((r) => ({
      id: r.id,
      publicKey: r.public_key,
      counter: r.counter,
      transports: safeJsonArr(r.transports),
      deviceType: r.device_type,
      backedUp: !!r.backed_up,
      createdAt: r.created_at,
    }));
  }
  return memCreds.get(username) ?? [];
}

function safeJsonArr(s: string): string[] {
  try {
    const v = JSON.parse(s);
    return Array.isArray(v) ? v.map(String) : [];
  } catch {
    return [];
  }
}

async function saveCredential(username: string, c: StoredCredential): Promise<void> {
  const db = await dbOrNull();
  if (db) {
    await db.prepare(
      `INSERT INTO passkeys (id,username,public_key,counter,transports,device_type,backed_up,created_at)
       VALUES (?,?,?,?,?,?,?,?)
       ON CONFLICT(id) DO UPDATE SET counter=excluded.counter`
    ).bind(c.id, username, c.publicKey, c.counter, JSON.stringify(c.transports), c.deviceType, c.backedUp ? 1 : 0, c.createdAt).run();
    return;
  }
  const list = memCreds.get(username) ?? [];
  const idx = list.findIndex((x) => x.id === c.id);
  if (idx >= 0) list[idx] = c;
  else list.push(c);
  memCreds.set(username, list);
}

async function deleteCredential(username: string, id: string): Promise<boolean> {
  const db = await dbOrNull();
  if (db) {
    const r = await db.prepare("DELETE FROM passkeys WHERE username=? AND id=?").bind(username, id).run();
    return !!r.meta.changes;
  }
  const list = memCreds.get(username) ?? [];
  const next = list.filter((c) => c.id !== id);
  if (next.length === list.length) return false;
  memCreds.set(username, next);
  return true;
}

async function setChallenge(flowId: string, ch: PendingChallenge): Promise<void> {
  const db = await dbOrNull();
  if (db) {
    await db.prepare(
      "INSERT INTO webauthn_challenges (flow_id,challenge,kind,username,expires_at) VALUES (?,?,?,?,?)"
    ).bind(flowId, ch.challenge, ch.kind, ch.username, ch.expiresAt).run();
    return;
  }
  gcMem();
  challenges.set(flowId, ch);
}

async function takeChallenge(flowId: string): Promise<PendingChallenge | undefined> {
  const db = await dbOrNull();
  if (db) {
    const r = await db.prepare("SELECT challenge,kind,username,expires_at FROM webauthn_challenges WHERE flow_id=?")
      .bind(flowId).first<{ challenge: string; kind: string; username: string; expires_at: number }>();
    if (!r) return undefined;
    await db.prepare("DELETE FROM webauthn_challenges WHERE flow_id=?").bind(flowId).run();
    if (r.expires_at < Date.now()) return undefined;
    return { challenge: r.challenge, kind: r.kind as "reg" | "auth", username: r.username, expiresAt: r.expires_at };
  }
  gcMem();
  const p = challenges.get(flowId);
  if (!p) return undefined;
  challenges.delete(flowId);
  if (p.expiresAt < Date.now()) return undefined;
  return p;
}

function b64url(buf: Uint8Array): string {
  let s = "";
  for (let i = 0; i < buf.length; i += 0x8000) s += String.fromCharCode(...buf.subarray(i, i + 0x8000));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function unb64url(s: string): Uint8Array<ArrayBuffer> {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return new Uint8Array(out.buffer as ArrayBuffer);
}

export async function passkeyCount(username: string): Promise<number> {
  return (await getCredentials(username)).length;
}

export async function listPasskeys(username: string) {
  return (await getCredentials(username)).map((c) => ({
    id: c.id.slice(0, 12) + "…",
    deviceType: c.deviceType,
    createdAt: c.createdAt,
  }));
}

export async function removePasskey(username: string, idPrefix: string): Promise<boolean> {
  const list = await getCredentials(username);
  const target = list.find((c) => c.id.startsWith(idPrefix));
  if (!target) return false;
  return deleteCredential(username, target.id);
}

// ---------- registration ----------

export async function registrationOptions(username: string): Promise<{ options: PublicKeyCredentialCreationOptionsJSON; flowId: string }> {
  const existing = await getCredentials(username);
  const options = await generateRegistrationOptions({
    rpName: "SiteMonitor",
    rpID: rpID(),
    userID: new TextEncoder().encode(username),
    userName: username,
    userDisplayName: "SiteMonitor Admin",
    attestationType: "none",
    excludeCredentials: existing.map((c) => ({ id: c.id, transports: c.transports as never })),
    authenticatorSelection: {
      residentKey: "preferred",
      userVerification: "required",
    },
    supportedAlgorithmIDs: [-8, -7, -257], // EdDSA, ES256, RS256
  });
  const flowId = crypto.randomUUID();
  await setChallenge(flowId, { challenge: options.challenge, kind: "reg", username, expiresAt: Date.now() + CHALLENGE_TTL_MS });
  return { options, flowId };
}

export async function verifyRegistration(username: string, flowId: string, response: RegistrationResponseJSON): Promise<boolean> {
  const p = await takeChallenge(flowId);
  if (!p || p.kind !== "reg" || p.username !== username) return false;
  try {
    const v = await verifyRegistrationResponse({
      response,
      expectedChallenge: p.challenge,
      expectedOrigin: origin(),
      expectedRPID: rpID(),
      requireUserVerification: true,
    });
    if (!v.verified || !v.registrationInfo) return false;
    const info = v.registrationInfo;
    const wc = info.credential;
    const stored: StoredCredential = {
      id: wc.id,
      publicKey: b64url(wc.publicKey),
      counter: wc.counter,
      transports: wc.transports ?? response.response.transports ?? [],
      deviceType: String(info.credentialDeviceType),
      backedUp: info.credentialBackedUp,
      createdAt: new Date().toISOString(),
    };
    await saveCredential(username, stored);
    return true;
  } catch {
    return false;
  }
}

// ---------- authentication (login) ----------

export async function authenticationOptions(username: string): Promise<{ options: PublicKeyCredentialRequestOptionsJSON; flowId: string } | null> {
  const creds = await getCredentials(username);
  if (!creds.length) return null;
  const options = await generateAuthenticationOptions({
    rpID: rpID(),
    allowCredentials: creds.map((c) => ({ id: c.id, transports: c.transports as never })),
    userVerification: "required",
  });
  const flowId = crypto.randomUUID();
  await setChallenge(flowId, { challenge: options.challenge, kind: "auth", username, expiresAt: Date.now() + CHALLENGE_TTL_MS });
  return { options, flowId };
}

export async function verifyAuthentication(username: string, flowId: string, response: AuthenticationResponseJSON): Promise<{ ok: boolean; credentialId?: string }> {
  const p = await takeChallenge(flowId);
  if (!p || p.kind !== "auth" || p.username !== username) return { ok: false };

  const creds = await getCredentials(username);
  const cred = creds.find((c) => c.id === response.id);
  if (!cred) return { ok: false };

  try {
    const v = await verifyAuthenticationResponse({
      response,
      expectedChallenge: p.challenge,
      expectedOrigin: origin(),
      expectedRPID: rpID(),
      requireUserVerification: true,
      credential: {
        id: cred.id,
        publicKey: unb64url(cred.publicKey),
        counter: cred.counter,
        transports: cred.transports as never,
      },
    });
    if (!v.verified) return { ok: false };
    // persist updated sign counter (clone detection)
    cred.counter = v.authenticationInfo.newCounter;
    await saveCredential(username, cred);
    return { ok: true, credentialId: cred.id.slice(0, 12) };
  } catch {
    return { ok: false };
  }
}
