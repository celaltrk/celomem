// Server-side helpers for celomem: hashing, visitor info, the token RPCs and
// the access log.

import { createHash, randomBytes } from "node:crypto";
import { createClient, type PostgrestError, type SupabaseClient } from "@supabase/supabase-js";
import { supabaseConfig } from "./config";

/** Thrown when a required environment variable is missing. */
export class ConfigError extends Error {}

let client: SupabaseClient | null = null;

/** The Supabase client, with a key that bypasses row-level security (server only). */
export function db(): SupabaseClient {
  if (client) return client;
  const config = supabaseConfig();
  if (!config) {
    throw new ConfigError("the database is not configured: set SUPABASE_URL and SUPABASE_SECRET_KEY");
  }
  client = createClient(config.url, config.key, {
    auth: { persistSession: false, autoRefreshToken: false },
  });
  return client;
}

export const sha256hex = (value: string | Uint8Array) =>
  createHash("sha256").update(value).digest("hex");

export const randomId = (bytes: number) => randomBytes(bytes).toString("base64url");

export const isProduction = process.env.NODE_ENV === "production";

export function str(value: unknown, max = 1000): string {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}

// ---------------------------------------------------------------- visitors

export interface Visitor {
  ip: string;
  user_agent: string | null;
  country: string | null;
  region: string | null;
  city: string | null;
  postal_code: string | null;
  latitude: number | null;
  longitude: number | null;
  timezone: string | null;
  language: string | null;
  referrer: string | null;
}

function decoded(value: string | null) {
  if (!value) return null;
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function coordinate(value: string | null) {
  const n = value ? Number.parseFloat(value) : NaN;
  return Number.isFinite(n) ? n : null;
}

/**
 * IP and location from the request headers. Location comes from Vercel's
 * x-vercel-ip-* headers (and the country from Cloudflare's cf-ipcountry);
 * elsewhere it stays empty. Behind your own reverse proxy, make sure it sets
 * X-Real-IP or X-Forwarded-For, or every visitor shares one IP.
 */
export function visitorFrom(headers: Headers, referrer: string | null): Visitor {
  const forwardedFor = headers.get("x-forwarded-for");
  return {
    ip:
      headers.get("x-real-ip") ??
      headers.get("cf-connecting-ip") ??
      forwardedFor?.split(",")[0]?.trim() ??
      "unknown",
    user_agent: headers.get("user-agent")?.slice(0, 500) ?? null,
    country: headers.get("x-vercel-ip-country") ?? headers.get("cf-ipcountry"),
    region: headers.get("x-vercel-ip-country-region"),
    city: decoded(headers.get("x-vercel-ip-city")),
    postal_code: headers.get("x-vercel-ip-postal-code"),
    latitude: coordinate(headers.get("x-vercel-ip-latitude")),
    longitude: coordinate(headers.get("x-vercel-ip-longitude")),
    timezone: headers.get("x-vercel-ip-timezone"),
    language: headers.get("accept-language")?.split(",")[0]?.slice(0, 50) ?? null,
    referrer: referrer ? referrer.slice(0, 500) : null,
  };
}

// Link-preview fetchers and crawlers. The page itself never consumes a use
// (that takes JavaScript), so this only guards against headless previewers.
const BOT_RE =
  /bot\b|bot\/|crawler|spider|facebookexternalhit|headlesschrome|whatsapp\/|skypeuripreview|bingpreview|embedly|iframely|google-inspectiontool|python-requests|curl\/|wget\//i;

export function isLikelyBot(userAgent: string | null) {
  return !userAgent || BOT_RE.test(userAgent);
}

// -------------------------------------------------------------- token RPCs

export type DenyReason =
  | "invalid"
  | "revoked"
  | "link_expired"
  | "exhausted"
  | "bot"
  | "session_expired"
  | "no_session";

export type OpenResult =
  | {
      status: "denied";
      reason: DenyReason;
      token_id?: string;
      token_hint?: string;
    }
  | { status: "available"; token_id: string; token_hint: string }
  | {
      status: "active";
      resumed: boolean;
      via: "cookie" | "ip" | "new";
      set_cookie: boolean;
      session_id: string;
      expires_at: string;
      token_id: string;
      token_hint: string;
      dir_id: string;
    };

export async function openShare(args: {
  dir: string;
  tokenHash: string;
  cookieHash: string | null;
  newCookieHash: string | null;
  consume: boolean;
  visitor: Visitor;
  source: string | null;
}): Promise<OpenResult> {
  const { data, error } = await db().rpc("celomem_open", {
    p_dir: args.dir,
    p_token_hash: args.tokenHash,
    p_cookie_hash: args.cookieHash,
    p_new_cookie_hash: args.newCookieHash,
    p_ip: args.visitor.ip,
    p_consume: args.consume,
    p_visitor: { ...args.visitor, source: args.source },
  });
  if (error) throw error;
  return data as OpenResult;
}

export interface ActiveSession {
  session_id: string;
  token_id: string;
  token_hint: string;
  dir_id: string;
  expires_at: string;
  source: string | null;
}

export async function activeSession(
  dir: string,
  tokenHash: string,
  cookieHash: string
): Promise<ActiveSession | null> {
  const { data, error } = await db().rpc("celomem_session", {
    p_dir: dir,
    p_token_hash: tokenHash,
    p_cookie_hash: cookieHash,
  });
  if (error) throw error;
  return (data as ActiveSession[] | null)?.[0] ?? null;
}

// -------------------------------------------------------------- access log

export interface LogEntry {
  event: "open" | "resume" | "download" | "denied" | "ask_open" | "ask_upload" | "notify" | "send";
  reason?: string | null;
  dir_name?: string | null;
  token_id?: string | null;
  token_hint?: string | null;
  session_id?: string | null;
  file_id?: string | null;
  ask_id?: string | null;
  source?: string | null;
  /** Absent for the owner's own actions (e.g. `link send`). */
  visitor?: Visitor;
}

/** Never throws: logging must not break a download. Call it inside after(). */
export async function logAccess({ visitor, ...entry }: LogEntry) {
  try {
    const { error } = await db()
      .from("celomem_access_log")
      .insert({ ...entry, ...visitor });
    if (error) console.error("celomem log", error.message);
  } catch (error) {
    console.error("celomem log", error);
  }
}

// ------------------------------------------------------------------ queries

type Page<T> = PromiseLike<{ data: T[] | null; error: PostgrestError | null }>;

/** Reads past PostgREST's 1000-row cap. The query must have a stable order. */
export async function selectAll<T>(query: (from: number, to: number) => Page<T>) {
  const rows: T[] = [];
  for (let from = 0; ; from += 1000) {
    const { data, error } = await query(from, from + 999);
    if (error) throw error;
    rows.push(...(data ?? []));
    if (!data || data.length < 1000) return rows;
  }
}

export interface ManifestFile {
  id: string;
  path_enc: string;
  size: number;
  chunk_size: number;
  chunk_count: number;
  content_salt: string;
  completed_at: string | null;
}

/** Finished files of a directory, as the browser needs them (paths still encrypted). */
export function manifest(dirId: string) {
  return selectAll<ManifestFile>((from, to) =>
    db()
      .from("celomem_files")
      .select("id, path_enc, size, chunk_size, chunk_count, content_salt, completed_at")
      .eq("dir_id", dirId)
      .eq("status", "ready")
      .order("id")
      .range(from, to)
  );
}
