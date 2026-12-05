// What is configured and working on this server. Shown on the home page and
// at GET /api/celomem/health while setting up, and in full (with a storage
// round trip and the raw error messages) by `celomem status`, which asks
// through the signed admin API.

import { publicKeyStatus } from "./auth";
import { checkStorage, storageName } from "./blob";
import { SCHEMA_VERSION, SERVER_VERSION, clientIpHeader, emailConfig, env, onVercel, storageKind, supabaseConfig } from "./config";
import { db } from "./server";

export interface Check {
  id: "public_key" | "database" | "storage" | "email" | "visitor_ip";
  ok: boolean;
  /** Optional checks (email) don't keep the server from being ready. */
  required: boolean;
  summary: string;
  /** What to do about it, when not ok. */
  fix?: string;
}

export interface HealthReport {
  celomem: true;
  version: string;
  schema: number;
  ready: boolean;
  storage: string;
  checks: Check[];
}

const MIGRATIONS = "run the SQL files in supabase/migrations/ in the Supabase SQL editor (or `supabase db push`)";

function publicKeyCheck(): Check {
  const status = publicKeyStatus();
  return {
    id: "public_key",
    required: true,
    ok: status === "ok",
    summary: { ok: "set", missing: "CELOMEM_PUBLIC_KEY is not set", invalid: "CELOMEM_PUBLIC_KEY is not a valid key" }[status],
    fix: status === "ok" ? undefined : "set CELOMEM_PUBLIC_KEY to the output of `celomem pubkey`, then redeploy",
  };
}

async function databaseCheck(detailed: boolean): Promise<Check> {
  const base = { id: "database" as const, required: true };
  if (!supabaseConfig()) {
    return {
      ...base,
      ok: false,
      summary: "not configured",
      fix: "set SUPABASE_URL and SUPABASE_SECRET_KEY (or SUPABASE_SERVICE_ROLE_KEY)",
    };
  }
  let result: { data: unknown; error: { code?: string; message: string } | null };
  try {
    result = await db().rpc("celomem_schema_version");
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return { ...base, ok: false, summary: detailed ? `unreachable: ${message}` : "unreachable", fix: "check SUPABASE_URL" };
  }
  const { data, error } = result;
  if (error) {
    const detail = detailed ? `: ${error.message}` : "";
    if (error.code === "PGRST202" || error.code === "42883" || error.code === "PGRST205") {
      return { ...base, ok: false, summary: "celomem's tables are not installed", fix: MIGRATIONS };
    }
    if (/api key|jwt|unauthori[sz]ed|permission/i.test(error.message)) {
      return {
        ...base,
        ok: false,
        summary: `the database key was refused${detail}`,
        fix: "use the secret (service_role) key, not the publishable (anon) key",
      };
    }
    return { ...base, ok: false, summary: `query failed${detail}`, fix: "check SUPABASE_URL and the key" };
  }
  const version = Number(data);
  if (version < SCHEMA_VERSION) {
    return { ...base, ok: false, summary: `schema version ${version}, this server needs ${SCHEMA_VERSION}`, fix: MIGRATIONS };
  }
  return { ...base, ok: true, summary: `ok (schema version ${version})` };
}

async function storageCheck(roundTrip: boolean): Promise<Check> {
  const base = { id: "storage" as const, required: true };
  const kind = storageKind();
  if (!kind) {
    return {
      ...base,
      ok: false,
      summary: env("CELOMEM_STORAGE") ? "CELOMEM_STORAGE must be s3 or vercel" : "not configured",
      fix: "run `celomem setup` for the CELOMEM_S3_* variables, or connect a Vercel Blob store to the project",
    };
  }
  const name = kind === "s3" ? "S3 bucket" : "Vercel Blob";
  if (!roundTrip) return { ...base, ok: true, summary: `${name} (configured)` };
  const result = await checkStorage();
  return result.ok
    ? { ...base, ok: true, summary: `${name}: write, read and delete ok (${result.ms} ms)` }
    : { ...base, ok: false, summary: `${name}: ${result.error}`, fix: "check the bucket name, endpoint, region and key permissions" };
}

function emailCheck(): Check {
  const email = emailConfig();
  const base = { id: "email" as const, required: false };
  if (!email.apiKey) {
    return { ...base, ok: false, summary: "off (optional)", fix: "set RESEND_API_KEY and CELOMEM_OWNER_EMAIL for `toggle-notify` and `link send`" };
  }
  if (!email.ownerEmail) {
    return { ...base, ok: false, summary: "CELOMEM_OWNER_EMAIL is not set", fix: "set CELOMEM_OWNER_EMAIL to your address" };
  }
  return {
    ...base,
    ok: true,
    summary: email.testSender
      ? "on, with Resend's test sender (reaches only your own Resend address)"
      : "on",
    fix: email.testSender ? "verify a domain in Resend and set CELOMEM_EMAIL_FROM to send links to others" : undefined,
  };
}

function visitorIpCheck(): Check {
  const header = clientIpHeader();
  const base = { id: "visitor_ip" as const, required: false };
  if (header) {
    return { ...base, ok: true, summary: onVercel() && !env("CELOMEM_IP_HEADER") ? "from Vercel" : `from the ${header} header` };
  }
  return {
    ...base,
    ok: false,
    summary: "not set up (optional): the log shows every visitor as unknown",
    fix: "have your reverse proxy set X-Real-IP, then set CELOMEM_IP_HEADER=x-real-ip (see the README)",
  };
}

/**
 * `detailed`: for the signed admin API only. Adds a storage round trip and
 * raw error messages, which may name hosts or buckets.
 */
export async function healthReport(detailed: boolean): Promise<HealthReport> {
  const [database, storage] = await Promise.all([databaseCheck(detailed), storageCheck(detailed)]);
  const checks = [publicKeyCheck(), database, storage, emailCheck(), visitorIpCheck()];
  return {
    celomem: true,
    version: SERVER_VERSION,
    schema: SCHEMA_VERSION,
    ready: checks.every((c) => c.ok || !c.required),
    storage: storageName(),
    checks,
  };
}
