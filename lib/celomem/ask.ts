// celomem ask: one-off upload links (/celomem/upload/<token>#<key>).
//
// The CLI creates an ask, prints the link and keeps polling (each poll is a
// heartbeat). The uploader's browser claims the ask, encrypts files with the
// key from the #fragment and uploads them in chunks. The CLI downloads and
// decrypts each finished file, then closes the ask, which deletes everything
// from Blob. When the CLI is stopped it cancels the ask; when it is killed the
// heartbeat stops and the ask expires within HEARTBEAT_SECONDS.

import { NextResponse, after } from "next/server";
import { askPrefix, deleteBlobs, putChunk, readChunk, removeChunk } from "./blob";
import {
  MAX_CHUNK_SIZE,
  TAG_BYTES,
  TOKEN_RE,
  UUID_RE,
  chunkCipherLength,
  expectedChunkCount,
} from "./constants";
import {
  db,
  isLikelyBot,
  isProduction,
  logAccess,
  matchableIp,
  randomId,
  readBody,
  sha256hex,
  str,
  visitorFrom,
  type Visitor,
} from "./server";

export const HEARTBEAT_SECONDS = 20;

export const askCookieName = (tokenHash: string) => `celomem_ask_${tokenHash.slice(0, 16)}`;

export type AskDenyReason =
  | "invalid"
  | "expired"
  | "cancelled"
  | "complete"
  | "received"
  | "in_use"
  | "not_opened"
  | "bot";

export type AskAccess =
  | {
      status: "ok";
      ask_id: string;
      token_hint: string;
      via?: "new" | "cookie" | "ip";
      set_cookie?: boolean;
    }
  | { status: "denied"; reason: AskDenyReason; ask_id?: string; token_hint?: string };

export async function askAccess(args: {
  tokenHash: string;
  cookieHash: string | null;
  newCookieHash: string | null;
  mode: "peek" | "claim" | "use";
  visitor: Visitor;
}): Promise<AskAccess> {
  const { data, error } = await db().rpc("celomem_ask_access", {
    p_token_hash: args.tokenHash,
    p_cookie_hash: args.cookieHash,
    p_new_cookie_hash: args.newCookieHash,
    p_ip: matchableIp(args.visitor),
    p_mode: args.mode,
    p_visitor: args.visitor,
    p_heartbeat_seconds: HEARTBEAT_SECONDS,
  });
  if (error) throw error;
  return data as AskAccess;
}

// ------------------------------------------------------------------ cleanup

async function purge(askId: string) {
  await deleteBlobs(askPrefix(askId));
  const { error } = await db().from("celomem_ask_files").delete().eq("ask_id", askId);
  if (error) throw error;
}

/**
 * Removes the blobs and file rows of asks that ended, or whose CLI stopped
 * sending heartbeats (killed), and marks the latter expired.
 */
export async function sweepAsks(onlyId?: string) {
  let query = db()
    .from("celomem_asks")
    .select("id, status, heartbeat_at, expires_at")
    .eq("cleaned", false);
  if (onlyId) query = query.eq("id", onlyId);
  const { data, error } = await query;
  if (error) throw error;

  const now = Date.now();
  for (const ask of data ?? []) {
    const ended = ["closed", "cancelled", "expired"].includes(ask.status);
    const dead =
      Date.parse(ask.heartbeat_at) < now - HEARTBEAT_SECONDS * 1000 ||
      (ask.expires_at !== null && Date.parse(ask.expires_at) <= now);
    if (!ended && !dead) continue;
    await purge(ask.id);
    await db()
      .from("celomem_asks")
      .update(ended ? { cleaned: true } : { cleaned: true, status: "expired", ended_at: new Date().toISOString() })
      .eq("id", ask.id);
  }
}

/** Fire-and-forget cleanup after a response (never throws). */
function sweepLater(askId?: string) {
  after(async () => {
    try {
      await sweepAsks(askId);
    } catch (error) {
      console.error("celomem ask sweep", error);
    }
  });
}

// ------------------------------------------------------- CLI (admin) side

export class AskError extends Error {
  constructor(
    public status: number,
    message: string
  ) {
    super(message);
  }
}

type Input = Record<string, unknown>;

function intIn(value: unknown, min: number, max: number, name: string) {
  const n = typeof value === "number" ? value : NaN;
  if (!Number.isInteger(n) || n < min || n > max) {
    throw new AskError(400, `${name} must be an integer in [${min}, ${max}]`);
  }
  return n;
}

function askId(input: Input) {
  const id = str(input.ask_id, 64);
  if (!UUID_RE.test(id)) throw new AskError(400, "bad ask_id");
  return id;
}

export async function adminCreate(input: Input) {
  try {
    await sweepAsks();
  } catch (error) {
    console.error("celomem ask sweep", error);
  }
  const label = str(input.label_enc, 600) || null;
  if (label && !/^[A-Za-z0-9_-]+$/.test(label)) throw new AskError(400, "label_enc must be base64url");
  const timeout =
    input.timeout_minutes == null ? null : intIn(input.timeout_minutes, 1, 7 * 24 * 60, "timeout_minutes");
  const token = randomId(16);
  const { data, error } = await db()
    .from("celomem_asks")
    .insert({
      token_hash: sha256hex(token),
      token_hint: token.slice(0, 6),
      label_enc: label,
      max_bytes: intIn(input.max_bytes ?? 2 ** 31, 1, 2 ** 40, "max_bytes"),
      max_files: intIn(input.max_files ?? 1000, 1, 100_000, "max_files"),
      expires_at: timeout ? new Date(Date.now() + timeout * 60_000).toISOString() : null,
    })
    .select("id, token_hint")
    .single();
  if (error) throw error;
  return NextResponse.json({ ask_id: data.id, token, token_hint: data.token_hint, heartbeat_seconds: HEARTBEAT_SECONDS });
}

/** Heartbeat + state: who opened it, which files are there, how far uploads got. */
export async function adminPoll(input: Input) {
  const id = askId(input);
  const now = new Date().toISOString();
  await db().from("celomem_asks").update({ heartbeat_at: now }).eq("id", id).in("status", ["open", "complete"]);
  const { data: ask, error } = await db()
    .from("celomem_asks")
    .select("status, claimed_at, visitor, completed_at, max_bytes, max_files")
    .eq("id", id)
    .maybeSingle();
  if (error) throw error;
  if (!ask) throw new AskError(404, "no such ask");
  const { data: files, error: filesError } = await db()
    .from("celomem_ask_files")
    .select("id, path_enc, content_salt, size, chunk_size, chunk_count, uploaded_bytes, status, created_at")
    .eq("ask_id", id)
    .order("created_at");
  if (filesError) throw filesError;
  const visitor = ask.visitor as Visitor | null;
  return NextResponse.json({
    status: ask.status,
    claimed_at: ask.claimed_at,
    visitor: visitor && {
      city: visitor.city,
      country: visitor.country,
      user_agent: visitor.user_agent,
      ip: visitor.ip,
    },
    completed_at: ask.completed_at,
    files: files ?? [],
  });
}

/** One encrypted chunk of an uploaded file, for the CLI to decrypt. */
export async function adminChunk(input: Input) {
  const id = askId(input);
  const fileId = str(input.file_id, 64);
  if (!UUID_RE.test(fileId)) throw new AskError(400, "bad file_id");
  const index = intIn(input.index, 0, 10_000_000, "index");
  const { data: file, error } = await db()
    .from("celomem_ask_files")
    .select("id, ask_id, size, chunk_size, chunk_count, status")
    .eq("id", fileId)
    .maybeSingle();
  if (error) throw error;
  if (!file || file.ask_id !== id || file.status !== "ready" || index >= file.chunk_count) {
    throw new AskError(404, "no such chunk");
  }
  const body = await readChunk(
    askPrefix(id),
    fileId,
    index,
    chunkCipherLength(file.size, file.chunk_size, file.chunk_count, index)
  );
  if (body === null) throw new AskError(404, "chunk missing");
  if (body === "short") throw new AskError(502, "chunk incomplete");
  await db().from("celomem_asks").update({ heartbeat_at: new Date().toISOString() }).eq("id", id).in("status", ["open", "complete"]);
  return new NextResponse(body, {
    headers: { "content-type": "application/octet-stream", "content-length": String(body.byteLength) },
  });
}

/** Ends an ask (`closed` when everything arrived, `cancelled` on Ctrl-C) and deletes its blobs. */
export async function adminEnd(input: Input, status: "closed" | "cancelled") {
  const id = askId(input);
  const { error } = await db()
    .from("celomem_asks")
    .update({ status, ended_at: new Date().toISOString() })
    .eq("id", id)
    .in("status", ["open", "complete", "expired"]);
  if (error) throw error;
  await purge(id);
  await db().from("celomem_asks").update({ cleaned: true }).eq("id", id);
  return NextResponse.json({ ok: true, status });
}

// --------------------------------------------------- uploader (browser) side

const noStore = { "cache-control": "no-store" };
const B64URL_RE = /^[A-Za-z0-9_-]+$/;

function b64(value: unknown, name: string, max: number) {
  const s = str(value, max + 1);
  if (!s || s.length > max || !B64URL_RE.test(s)) throw new AskError(400, `${name} must be base64url`);
  return s;
}

/**
 * Handles POST/PUT /api/celomem/ask/<op> from the upload page:
 *   open        claim the ask (first visitor) and get its settings
 *   status      is it still accepting uploads? (polled by the page)
 *   file        announce a file           {path_enc, content_salt, size, chunk_size, chunk_count}
 *   chunk       PUT ?file=<id>&i=<n>      one encrypted chunk
 *   file-done   {file_id}                 all chunks of a file are up
 *   finish                                no more files: the CLI may finish
 * The token is sent in the x-celomem-token header.
 */
export async function handleUpload(op: string, request: Request) {
  const headers = request.headers;
  const token = headers.get("x-celomem-token") ?? "";
  if (!TOKEN_RE.test(token)) {
    return NextResponse.json({ error: "forbidden", reason: "invalid" }, { status: 403, headers: noStore });
  }
  const tokenHash = sha256hex(token);
  const cookieName = askCookieName(tokenHash);
  const cookie = headers
    .get("cookie")
    ?.split(/;\s*/)
    .find((c) => c.startsWith(`${cookieName}=`))
    ?.slice(cookieName.length + 1);
  const visitor = visitorFrom(headers, null);

  const deny = (reason: AskDenyReason, extra: { ask_id?: string; token_hint?: string } = {}) => {
    if (op === "open" || reason === "in_use" || reason === "bot") {
      after(() => logAccess({ event: "denied", reason, visitor, ...extra }));
    }
    if (reason === "expired" && extra.ask_id) sweepLater(extra.ask_id);
    return NextResponse.json({ error: "forbidden", reason }, { status: 403, headers: noStore });
  };

  if (op === "open" && isLikelyBot(visitor.user_agent)) return deny("bot");

  const newCookie = op === "open" ? randomId(32) : null;
  const access = await askAccess({
    tokenHash,
    cookieHash: cookie ? sha256hex(cookie) : null,
    newCookieHash: newCookie ? sha256hex(newCookie) : null,
    mode: op === "open" ? "claim" : "use",
    visitor,
  });
  if (access.status !== "ok") {
    return deny(access.reason, { ask_id: access.ask_id, token_hint: access.token_hint });
  }
  const id = access.ask_id;

  try {
    switch (op) {
      case "open": {
        const { data: ask, error } = await db()
          .from("celomem_asks")
          .select("label_enc, max_bytes, max_files")
          .eq("id", id)
          .single();
        if (error) throw error;
        after(() =>
          logAccess({ event: "ask_open", reason: access.via, ask_id: id, token_hint: access.token_hint, visitor })
        );
        const response = NextResponse.json(
          {
            labelEnc: ask.label_enc,
            maxBytes: ask.max_bytes,
            maxFiles: ask.max_files,
            chunkSize: MAX_CHUNK_SIZE,
          },
          { headers: noStore }
        );
        if (access.set_cookie && newCookie) {
          response.cookies.set(cookieName, newCookie, {
            httpOnly: true,
            secure: isProduction,
            sameSite: "lax",
            path: "/",
            maxAge: 24 * 3600,
          });
        }
        return response;
      }

      case "status":
        return NextResponse.json({ status: "open" }, { headers: noStore });

      case "file": {
        const input = await request.json().catch(() => ({}));
        const size = intIn(input.size, 0, Number.MAX_SAFE_INTEGER, "size");
        const chunkSize = intIn(input.chunk_size, 1, MAX_CHUNK_SIZE, "chunk_size");
        const chunkCount = intIn(input.chunk_count, 1, 10_000_000, "chunk_count");
        if (chunkCount !== expectedChunkCount(size, chunkSize)) throw new AskError(400, "chunk_count does not match size");

        const [{ data: ask }, { data: existing }] = await Promise.all([
          db().from("celomem_asks").select("max_bytes, max_files").eq("id", id).single(),
          db().from("celomem_ask_files").select("size").eq("ask_id", id),
        ]);
        const used = (existing ?? []).reduce((sum, f) => sum + Number(f.size), 0);
        if ((existing?.length ?? 0) + 1 > ask!.max_files) throw new AskError(413, `at most ${ask!.max_files} files`);
        if (used + size > ask!.max_bytes) throw new AskError(413, `at most ${ask!.max_bytes} bytes in total`);

        const { data, error } = await db()
          .from("celomem_ask_files")
          .insert({
            ask_id: id,
            path_enc: b64(input.path_enc, "path_enc", 4096),
            content_salt: b64(input.content_salt, "content_salt", 64),
            size,
            chunk_size: chunkSize,
            chunk_count: chunkCount,
          })
          .select("id")
          .single();
        if (error) throw error;
        // Parallel requests can all pass the check above; count again with this
        // file included, and take it back if that went over a limit.
        const { data: all } = await db().from("celomem_ask_files").select("size").eq("ask_id", id);
        const files = all?.length ?? 0;
        const bytes = (all ?? []).reduce((sum, f) => sum + Number(f.size), 0);
        if (files > ask!.max_files || bytes > ask!.max_bytes) {
          await db().from("celomem_ask_files").delete().eq("id", data.id);
          throw new AskError(413, files > ask!.max_files ? `at most ${ask!.max_files} files` : `at most ${ask!.max_bytes} bytes in total`);
        }
        return NextResponse.json({ fileId: data.id }, { headers: noStore });
      }

      case "chunk": {
        const url = new URL(request.url);
        const fileId = url.searchParams.get("file") ?? "";
        const indexText = url.searchParams.get("i") ?? "";
        if (!UUID_RE.test(fileId) || !/^\d{1,9}$/.test(indexText)) throw new AskError(400, "bad chunk address");
        const index = Number(indexText);
        const body = await readBody(request, MAX_CHUNK_SIZE + TAG_BYTES);
        if (!body) throw new AskError(413, "chunk too large");

        const { data: file, error } = await db()
          .from("celomem_ask_files")
          .select("id, ask_id, size, chunk_size, chunk_count, status")
          .eq("id", fileId)
          .maybeSingle();
        if (error) throw error;
        if (!file || file.ask_id !== id) throw new AskError(404, "no such file");
        if (file.status !== "uploading") throw new AskError(409, "file already complete");
        if (index >= file.chunk_count) throw new AskError(400, "chunk index out of range");
        const expected = chunkCipherLength(file.size, file.chunk_size, file.chunk_count, index);
        if (body.byteLength !== expected) throw new AskError(400, `chunk ${index} must be ${expected} bytes`);

        await putChunk(askPrefix(id), fileId, index, Buffer.from(body.buffer, body.byteOffset, body.byteLength));
        // The ask may have ended while this chunk was uploading (cancelled or
        // expired, and already cleaned up): then don't leave the chunk behind.
        const { data: current } = await db().from("celomem_asks").select("status, cleaned").eq("id", id).maybeSingle();
        if (!current || current.cleaned || !["open", "complete"].includes(current.status)) {
          await removeChunk(askPrefix(id), fileId, index);
          return deny(current?.status === "cancelled" ? "cancelled" : "expired", { ask_id: id });
        }
        await db().rpc("celomem_ask_progress", { p_file_id: fileId, p_bytes: body.byteLength - TAG_BYTES });
        return NextResponse.json({ ok: true }, { headers: noStore });
      }

      case "file-done": {
        const input = await request.json().catch(() => ({}));
        const fileId = str(input.file_id, 64);
        if (!UUID_RE.test(fileId)) throw new AskError(400, "bad file_id");
        const { data, error } = await db()
          .from("celomem_ask_files")
          .update({ status: "ready" })
          .eq("id", fileId)
          .eq("ask_id", id)
          .select("id, size")
          .maybeSingle();
        if (error) throw error;
        if (!data) throw new AskError(404, "no such file");
        await db().from("celomem_ask_files").update({ uploaded_bytes: data.size }).eq("id", fileId);
        after(() =>
          logAccess({ event: "ask_upload", ask_id: id, token_hint: access.token_hint, file_id: fileId, visitor })
        );
        return NextResponse.json({ ok: true }, { headers: noStore });
      }

      case "finish": {
        const { count, error } = await db()
          .from("celomem_ask_files")
          .select("id", { count: "exact", head: true })
          .eq("ask_id", id)
          .eq("status", "uploading");
        if (error) throw error;
        if (count) throw new AskError(409, `${count} file(s) are still uploading`);
        const { error: updError } = await db()
          .from("celomem_asks")
          .update({ status: "complete", completed_at: new Date().toISOString() })
          .eq("id", id)
          .eq("status", "open");
        if (updError) throw updError;
        return NextResponse.json({ ok: true }, { headers: noStore });
      }
    }
    return NextResponse.json({ error: "unknown operation" }, { status: 404, headers: noStore });
  } catch (error) {
    if (error instanceof AskError) {
      return NextResponse.json({ error: error.message }, { status: error.status, headers: noStore });
    }
    throw error;
  }
}

/** Page-level check for /celomem/upload/<token>: may this visitor see the upload page? */
export async function peekAsk(token: string, cookieValue: string | undefined, visitor: Visitor) {
  const result = await askAccess({
    tokenHash: sha256hex(token),
    cookieHash: cookieValue ? sha256hex(cookieValue) : null,
    newCookieHash: null,
    mode: "peek",
    visitor,
  });
  if (result.status === "denied" && result.reason === "expired" && result.ask_id) sweepLater(result.ask_id);
  return result;
}
