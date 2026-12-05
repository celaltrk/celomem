// Server configuration, all from environment variables (see .env.example).
// `celomem setup` writes these for you.

export const SERVER_VERSION = "1.0.1";
/** Bumped together with a new file in supabase/migrations/ (see celomem_schema_version()). */
export const SCHEMA_VERSION = 1;

export function env(name: string): string | undefined {
  const value = process.env[name]?.trim();
  return value ? value : undefined;
}

// ---------------------------------------------------------------- database

/**
 * Supabase project URL and a key that bypasses row-level security. The names
 * the Vercel ↔ Supabase integration sets are accepted too.
 */
export function supabaseConfig(): { url: string; key: string } | null {
  const url = env("SUPABASE_URL") ?? env("NEXT_PUBLIC_SUPABASE_URL");
  const key = env("SUPABASE_SECRET_KEY") ?? env("SUPABASE_SERVICE_ROLE_KEY");
  return url && key ? { url, key } : null;
}

// ------------------------------------------------------------- visitors

export const onVercel = () => process.env.VERCEL === "1";

/**
 * The request header that holds the visitor's IP, set by a proxy you trust
 * (CELOMEM_IP_HEADER, e.g. x-real-ip). On Vercel, x-real-ip, which Vercel sets
 * itself. Otherwise none: any such header could come from the visitor.
 */
export function clientIpHeader(): string | null {
  const configured = env("CELOMEM_IP_HEADER")?.toLowerCase();
  if (configured) return configured;
  return onVercel() ? "x-real-ip" : null;
}

// ----------------------------------------------------------------- storage

export type StorageKind = "vercel" | "s3";

export interface S3Config {
  endpoint: string;
  bucket: string;
  accessKeyId: string;
  secretAccessKey: string;
  region: string;
}

export function s3Config(): S3Config | null {
  const endpoint = env("CELOMEM_S3_ENDPOINT");
  const bucket = env("CELOMEM_S3_BUCKET");
  const accessKeyId = env("CELOMEM_S3_KEY");
  const secretAccessKey = env("CELOMEM_S3_SECRET");
  if (!endpoint || !bucket || !accessKeyId || !secretAccessKey) return null;
  return {
    endpoint: (/^https?:\/\//.test(endpoint) ? endpoint : `https://${endpoint}`).replace(/\/+$/, ""),
    bucket,
    accessKeyId,
    secretAccessKey,
    region: env("CELOMEM_S3_REGION") ?? "auto",
  };
}

export function vercelBlobConfigured() {
  return Boolean(env("BLOB_READ_WRITE_TOKEN") || env("BLOB_STORE_ID"));
}

/**
 * Which store holds the ciphertext: CELOMEM_STORAGE if set, otherwise
 * whichever one is configured (an S3 bucket wins over Vercel Blob).
 */
export function storageKind(): StorageKind | null {
  const explicit = env("CELOMEM_STORAGE")?.toLowerCase();
  if (explicit === "s3" || explicit === "vercel") return explicit;
  if (explicit) return null;
  if (s3Config()) return "s3";
  if (vercelBlobConfigured()) return "vercel";
  return null;
}

// ------------------------------------------------------------------- email

/** IANA time zone for times in emails (CELOMEM_TIMEZONE, default UTC). */
export function timeZone(): string {
  const zone = env("CELOMEM_TIMEZONE") ?? "UTC";
  try {
    new Intl.DateTimeFormat("en", { timeZone: zone });
    return zone;
  } catch {
    return "UTC";
  }
}

/** "(UTC)" or "(Europe/Berlin time)", after a time from when(). */
export function timeZoneNote(): string {
  const zone = timeZone();
  return zone === "UTC" ? "(UTC)" : `(${zone} time)`;
}

/** Optional. Without RESEND_API_KEY, `toggle-notify` and `link send` are unavailable. */
export function emailConfig() {
  const apiKey = env("RESEND_API_KEY");
  // Resend's test sender only delivers to the Resend account's own address.
  const from = env("CELOMEM_EMAIL_FROM") ?? "onboarding@resend.dev";
  const address = from.match(/<([^>]+)>/)?.[1] ?? from;
  const ownerEmail = env("CELOMEM_OWNER_EMAIL") ?? null;
  const ownerName = env("CELOMEM_OWNER_NAME") ?? ownerEmail ?? "Someone";
  return {
    apiKey: apiKey ?? null,
    /** Where visit notifications go, and the reply-to of emailed links. */
    ownerEmail,
    ownerName,
    /** Sender of visit notifications. */
    notifyFrom: `celomem <${address}>`,
    /** Sender of `link send` emails. */
    shareFrom: `${ownerName.replace(/[<>"]/g, "")} <${address}>`,
    testSender: address === "onboarding@resend.dev",
  };
}
