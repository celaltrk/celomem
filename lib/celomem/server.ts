// Server-side helpers for celomem: hashing, visitor info, the token RPCs and
// the access log.

import { createHash, randomBytes } from "node:crypto";
import { createClient, type PostgrestError, type SupabaseClient } from "@supabase/supabase-js";
import { clientIpHeader, onVercel, supabaseConfig } from "./config";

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

const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f]/g;

/** One line of untrusted text: trimmed, cut to max, without control characters. */
export function oneLine(value: unknown, max = 1000): string {
  return typeof value === "string" ? value.replace(CONTROL_RE, " ").trim().slice(0, max) : "";
}

/**
 * IP and location of a visitor. Only headers from infrastructure we trust
 * count, since a visitor can send any header: the IP from clientIpHeader()
 * (Vercel's, or what CELOMEM_IP_HEADER names), location only from Vercel
 * (x-vercel-ip-*) or, for the country, Cloudflare (cf-ipcountry).
 */
export function visitorFrom(headers: Headers, referrer: string | null): Visitor {
  const header = clientIpHeader();
  const raw = header ? headers.get(header) : null;
  // A proxy appends the address it saw to X-Forwarded-For, so its last entry is
  // the one to trust; earlier entries are whatever the client sent.
  const ip = header === "x-forwarded-for" ? raw?.split(",").at(-1) : raw?.split(",")[0];
  const vercel = onVercel();
  const fromVercel = (name: string) => (vercel ? headers.get(name) : null);
  return {
    ip: oneLine(ip, 64) || "unknown",
    user_agent: oneLine(headers.get("user-agent"), 500) || null,
    country: oneLine(fromVercel("x-vercel-ip-country") ?? (header === "cf-connecting-ip" ? headers.get("cf-ipcountry") : null), 8) || null,
    region: oneLine(fromVercel("x-vercel-ip-country-region"), 16) || null,
    city: oneLine(decoded(fromVercel("x-vercel-ip-city")), 100) || null,
    postal_code: oneLine(fromVercel("x-vercel-ip-postal-code"), 16) || null,
    latitude: coordinate(fromVercel("x-vercel-ip-latitude")),
    longitude: coordinate(fromVercel("x-vercel-ip-longitude")),
    timezone: oneLine(fromVercel("x-vercel-ip-timezone"), 64) || null,
    language: oneLine(headers.get("accept-language")?.split(",")[0], 50) || null,
    referrer: oneLine(referrer, 500) || null,
  };
}

/**
 * The IP to match sessions by. When it's unknown, a value no other visitor
 * has, so visitors without an IP never share a session.
 */
export const matchableIp = (visitor: Visitor) =>
  visitor.ip === "unknown" ? `unknown:${randomId(12)}` : visitor.ip;

/**
 * Reads a request body of at most max bytes. Null when it is larger, without
 * reading more than that (a declared Content-Length is refused up front).
 */
export async function readBody(request: Request, max: number): Promise<Uint8Array | null> {
  const declared = Number(request.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > max) return null;
  if (!request.body) return new Uint8Array(0);
  const reader = request.body.getReader();
  const parts: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      await reader.cancel().catch(() => {});
      return null;
    }
    parts.push(value);
  }
  const body = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    body.set(part, offset);
    offset += part.byteLength;
  }
  return body;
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
    p_ip: matchableIp(args.visitor),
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

// Failed attempts need no valid link, so anyone could write rows with them.
// Per server instance: at most 20 a minute per IP and 200 a minute in all.
const deniedWindow = { start: 0, total: 0, perIp: new Map<string, number>() };

function deniedBudget(ip: string) {
  const now = Date.now();
  if (now - deniedWindow.start > 60_000) {
    deniedWindow.start = now;
    deniedWindow.total = 0;
    deniedWindow.perIp.clear();
  }
  const used = deniedWindow.perIp.get(ip) ?? 0;
  if (used >= 20 || deniedWindow.total >= 200) return false;
  deniedWindow.perIp.set(ip, used + 1);
  deniedWindow.total++;
  return true;
}

/** Never throws: logging must not break a download. Call it inside after(). */
export async function logAccess({ visitor, ...entry }: LogEntry) {
  try {
    if (entry.event === "denied") {
      // Matched no link or ask: worth a row only for a share that exists.
      if (!entry.token_id && !entry.ask_id) {
        if (!entry.dir_name) return;
        const { data } = await db().from("celomem_dirs").select("id").eq("name", entry.dir_name).maybeSingle();
        if (!data) return;
      }
      if (!deniedBudget(visitor?.ip ?? "-")) return;
    }
    for (const key of ["reason", "source", "dir_name", "token_hint"] as const) {
      if (typeof entry[key] === "string") entry[key] = oneLine(entry[key], 500);
    }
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
