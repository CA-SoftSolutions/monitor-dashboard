import type { Transporter } from "nodemailer";
import { env } from "./env";

let cached: Transporter | null = null;
let nodemailerMod: typeof import("nodemailer") | null = null;

function isLocalSmtp(): boolean {
  const h = env.SMTP_HOST;
  return h === "localhost" || h === "127.0.0.1";
}

function isWorkers(): boolean {
  return typeof navigator !== "undefined" && navigator.userAgent === "Cloudflare-Workers";
}

// SMTP only works on a real Node runtime. On Cloudflare Workers there is no
// SMTP — TOTP/passkeys are the auth path and this stays unconfigured.
export function isMailConfigured(): boolean {
  if (isWorkers()) return false;
  const host = process.env.SMTP_HOST;
  if (!host) return false;
  if (isLocalSmtp()) return true;
  return Boolean(env.SMTP_USER && env.SMTP_PASS);
}

async function transporter(): Promise<Transporter> {
  if (cached) return cached;
  nodemailerMod ??= await import("nodemailer");
  const host = env.SMTP_HOST || "localhost";
  const local = isLocalSmtp();
  const port = env.SMTP_PORT ?? (local ? 25 : 587);
  cached = nodemailerMod.default.createTransport({
    host,
    port,
    secure: local ? false : env.SMTP_SECURE,
    requireTLS: local ? false : env.SMTP_REQUIRE_TLS,
    auth: local ? undefined : { user: env.SMTP_USER, pass: env.SMTP_PASS },
    connectionTimeout: 10000,
    socketTimeout: 15000,
  });
  return cached;
}

export async function sendOtpEmail(to: string, code: string): Promise<void> {
  if (!env.ADMIN_EMAIL) throw new Error("SITE_MONITOR_ADMIN_EMAIL not configured");
  const bcc = env.OTP_BCC.length ? env.OTP_BCC : undefined;
  await (await transporter()).sendMail({
    from: env.SMTP_FROM || `SiteMonitor <${env.SMTP_USER || "no-reply@localhost"}>`,
    to,
    bcc,
    subject: "Your SiteMonitor login code",
    text: [
      "Hello,",
      "",
      `Your SiteMonitor login verification code is: ${code}`,
      "",
      "It expires in 10 minutes and can only be used once.",
      "If you did not attempt to log in, change your password and contact the administrator.",
    ].join("\n"),
  });
}
