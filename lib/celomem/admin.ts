// Admin operations for the celomem CLI. Every request is already
// signature-checked (lib/celomem/auth.ts) before it reaches dispatch().
//
//   POST ping                 {detailed?}              check the key works (+ the full health report)
//   POST dirs/list            {}
//   POST dirs/create          {name, ephemeral_minutes?, delete_in_seconds?}   (quickshare: self-deleting)
//   POST dirs/get             {name}                   files (encrypted paths) + links
//   POST dirs/delete          {name}
//   POST dirs/notify          {name, on?}              email on new visitors (toggles without `on`)
//   POST files/create         {dir, path_enc, path_mac, content_salt, size, chunk_size, chunk_count}
//   PUT  chunk/<file id>/<i>  raw ciphertext of chunk i
//   POST files/chunk          {dir, file_id, index}    raw ciphertext back (browse: open, get)
//   POST files/rename         {dir, renames: [{file_id, path_enc, path_mac}]}   browse: mv
//   POST files/complete       {file_id}                replaces an older file at the same path
//   POST files/delete         {dir, file_ids}
//   POST tokens/create        {dir, token, token_enc, max_uses, session_minutes, ip_reuse, source, expires_in_seconds}
//   POST tokens/revoke        {dir, hints?, all?}
//   POST tokens/delete        {dir, hints?, all?}      remove links entirely (log entries stay)
//   POST tokens/update        {dir, hints?, all?, max_uses?, session_minutes?, expires_in_seconds?, never_expires?}
//   POST tokens/send          {dir, url, to: [email], message?}   email a link (link send)
//   POST log                  {dir?, limit?}
//   POST storage/migrate      {cursor?}                copy Vercel Blob -> S3 bucket (see blob.ts)
//   POST storage/verify       {}                       compare both stores
//   POST asks/create          {label_enc?, max_bytes?, max_files?, timeout_minutes?}   celomem ask
//   POST asks/poll            {ask_id}                 heartbeat + uploaded files
//   POST asks/chunk           {ask_id, file_id, index} raw ciphertext of one chunk
//   POST asks/close|cancel    {ask_id}                 end it and delete its blobs

import { NextResponse } from "next/server";
import { Resend } from "resend";
import {
  DIR_NAME_RE,
  MAX_CHUNK_SIZE,
  SOURCE_MAX,
  TOKEN_RE,
  UUID_RE,
  chunkCipherLength,
  expectedChunkCount,
} from "./constants";
import {
  deleteBlobs,
  dirPrefix,
  migrateBatch,
  putChunk,
  readChunk,
  removeChunk,
  s3Configured,
  storageName,
  verifyMigration,
} from "./blob";
import { adminChunk, adminCreate, adminEnd, adminPoll } from "./ask";
import { SERVER_VERSION, emailConfig } from "./config";
import { healthReport } from "./health";
import { renderShareEmail } from "./share-email";
import { sweepDirsLater } from "./sweep";
import { db, logAccess, randomId, selectAll, sha256hex, str } from "./server";

export class AdminError extends Error {
  constructor(
    public status: number,
    message: string
  ) {
    super(message);
  }
}

type Input = Record<string, unknown>;

const ok = (data: unknown = { ok: true }) => NextResponse.json(data);
const B64URL_RE = /^[A-Za-z0-9_-]+$/;

function check<T>(value: T | null | undefined | false, status: number, message: string): T {
  if (value === null || value === undefined || value === false) {
    throw new AdminError(status, message);
  }
  return value;
}

function intIn(value: unknown, min: number, max: number, name: string) {
  const n = typeof value === "number" ? value : NaN;
  check(Number.isInteger(n) && n >= min && n <= max, 400, `${name} must be an integer in [${min}, ${max}]`);
  return n;
}

function b64(value: unknown, name: string, max = 4096) {
  const s = str(value, max + 1);
  check(s.length > 0 && s.length <= max && B64URL_RE.test(s), 400, `${name} must be base64url`);
  return s;
}

function dirName(value: unknown) {
  const name = str(value, 100);
  check(DIR_NAME_RE.test(name), 400, "directory names use letters, digits, '.', '_' and '-' (max 64)");
  return name;
}

async function findDir(name: string) {
  const { data, error } = await db()
    .from("celomem_dirs")
    .select("id, name, key_salt, created_at, updated_at")
    .eq("name", name)
    .maybeSingle();
  if (error) throw error;
  return check(data, 404, `no shared directory named '${name}'`);
}

async function touchDir(dirId: string) {
  await db().from("celomem_dirs").update({ updated_at: new Date().toISOString() }).eq("id", dirId);
}

// ------------------------------------------------------------------ dirs

async function listDirs() {
  const { data, error } = await db()
    .from("celomem_dir_overview")
    .select("*")
    .order("name");
  if (error) throw error;
  return ok({ dirs: data });
}

async function createDir(input: Input) {
  const name = dirName(input.name);
  const row: Record<string, unknown> = { name, key_salt: randomId(16) };
  if (input.ephemeral_minutes != null) {
    row.ephemeral_minutes = intIn(input.ephemeral_minutes, 1, 366 * 24 * 60, "ephemeral_minutes");
  }
  if (input.delete_in_seconds != null) {
    const seconds = intIn(input.delete_in_seconds, 60, 366 * 24 * 3600, "delete_in_seconds");
    row.delete_at = new Date(Date.now() + seconds * 1000).toISOString();
  }
  const { data, error } = await db()
    .from("celomem_dirs")
    .insert(row)
    .select("id, name, key_salt, created_at")
    .single();
  if (error?.code === "23505") {
    throw new AdminError(409, `'${name}' already exists (to add files and get a link: celomem share ${name} FILE…)`);
  }
  if (error) throw error;
  return ok({ dir: data });
}

async function getDir(input: Input) {
  const dir = await findDir(dirName(input.name));
  const [files, tokens, sessions] = await Promise.all([
    selectAll((from, to) =>
      db()
        .from("celomem_files")
        .select("id, path_enc, path_mac, content_salt, size, chunk_size, chunk_count, status, created_at, completed_at")
        .eq("dir_id", dir.id)
        .order("id")
        .range(from, to)
    ),
    selectAll((from, to) =>
      db()
        .from("celomem_tokens")
        .select("*")
        .eq("dir_id", dir.id)
        .order("created_at")
        .range(from, to)
    ),
    selectAll<{ token_id: string; started_at: string; expires_at: string }>((from, to) =>
      db()
        .from("celomem_sessions")
        .select("token_id, started_at, expires_at, celomem_tokens!inner(dir_id)")
        .eq("celomem_tokens.dir_id", dir.id)
        .order("id")
        .range(from, to)
    ),
  ]);

  const now = Date.now();
  const links = tokens.map((row) => {
    const t: Record<string, unknown> = { ...row };
    delete t.token_hash; // never sent out
    delete t.dir_id;
    const own = sessions.filter((s) => s.token_id === t.id);
    return {
      ...t,
      active_sessions: own.filter((s) => Date.parse(s.expires_at) > now).length,
      last_opened_at: own.map((s) => s.started_at).sort().at(-1) ?? null,
    };
  });
  return ok({ dir, files, links });
}

async function toggleNotify(input: Input) {
  const dir = await findDir(dirName(input.name));
  const { data, error } = await db().from("celomem_dirs").select("notify").eq("id", dir.id).single();
  if (error) throw error;
  const on = typeof input.on === "boolean" ? input.on : !data.notify;
  const { error: updError } = await db().from("celomem_dirs").update({ notify: on }).eq("id", dir.id);
  if (updError) throw updError;
  const email = emailConfig();
  return ok({
    name: dir.name,
    notify: on,
    to: email.ownerEmail,
    email_configured: Boolean(email.apiKey && email.ownerEmail),
    test_sender: email.testSender,
  });
}

async function deleteDir(input: Input) {
  const dir = await findDir(dirName(input.name));
  const blobs = await deleteBlobs(dirPrefix(dir.id));
  const { error } = await db().from("celomem_dirs").delete().eq("id", dir.id);
  if (error) throw error;
  return ok({ deleted: dir.name, blobs });
}

// ----------------------------------------------------------------- files

async function createFile(input: Input) {
  const dir = await findDir(dirName(input.dir));
  const size = intIn(input.size, 0, Number.MAX_SAFE_INTEGER, "size");
  const chunkSize = intIn(input.chunk_size, 1, MAX_CHUNK_SIZE, "chunk_size");
  const chunkCount = intIn(input.chunk_count, 1, 10_000_000, "chunk_count");
  check(chunkCount === expectedChunkCount(size, chunkSize), 400, "chunk_count does not match size");

  const { data, error } = await db()
    .from("celomem_files")
    .insert({
      dir_id: dir.id,
      path_enc: b64(input.path_enc, "path_enc"),
      path_mac: b64(input.path_mac, "path_mac", 64),
      content_salt: b64(input.content_salt, "content_salt", 64),
      size,
      chunk_size: chunkSize,
      chunk_count: chunkCount,
    })
    .select("id")
    .single();
  if (error) throw error;
  return ok({ file_id: data.id });
}

/** One encrypted chunk of a finished file, for open and get in `celomem browse` (the CLI decrypts). */
async function downloadChunk(input: Input) {
  const dir = await findDir(dirName(input.dir));
  const fileId = str(input.file_id, 64);
  check(UUID_RE.test(fileId), 400, "bad file_id");
  const index = intIn(input.index, 0, 10_000_000, "index");
  const { data, error } = await db()
    .from("celomem_files")
    .select("id, dir_id, size, chunk_size, chunk_count, status")
    .eq("id", fileId)
    .maybeSingle();
  if (error) throw error;
  const file = check(data, 404, "no such file");
  check(file.dir_id === dir.id && file.status === "ready" && index < file.chunk_count, 404, "no such chunk");
  const body = await readChunk(
    dirPrefix(dir.id),
    fileId,
    index,
    chunkCipherLength(file.size, file.chunk_size, file.chunk_count, index)
  );
  check(body, 404, "chunk missing");
  check(body !== "short", 502, "chunk incomplete");
  return new NextResponse(body as Uint8Array<ArrayBuffer>, {
    headers: { "content-type": "application/octet-stream", "content-length": String((body as Uint8Array).byteLength) },
  });
}

async function uploadChunk(fileId: string, indexText: string, body: Uint8Array) {
  check(UUID_RE.test(fileId) && /^\d{1,9}$/.test(indexText), 400, "bad chunk address");
  const index = Number(indexText);
  const { data, error } = await db()
    .from("celomem_files")
    .select("id, dir_id, size, chunk_size, chunk_count, status")
    .eq("id", fileId)
    .maybeSingle();
  if (error) throw error;
  const file = check(data, 404, "no such file");
  check(file.status === "uploading", 409, "file is already complete");
  check(index < file.chunk_count, 400, "chunk index out of range");
  const expected = chunkCipherLength(file.size, file.chunk_size, file.chunk_count, index);
  check(body.byteLength === expected, 400, `chunk ${index} must be ${expected} bytes, got ${body.byteLength}`);

  await putChunk(dirPrefix(file.dir_id), file.id, index, Buffer.from(body.buffer, body.byteOffset, body.byteLength));
  // Deleted while this chunk was uploading? Then don't leave the chunk behind.
  const { data: still } = await db().from("celomem_files").select("id").eq("id", file.id).maybeSingle();
  if (!still) {
    await removeChunk(dirPrefix(file.dir_id), file.id, index);
    throw new AdminError(404, "the file was deleted during the upload");
  }
  return ok();
}

async function completeFile(input: Input) {
  const fileId = str(input.file_id, 64);
  check(UUID_RE.test(fileId), 400, "bad file_id");
  const { data, error } = await db()
    .from("celomem_files")
    .select("id, dir_id, path_mac, status")
    .eq("id", fileId)
    .maybeSingle();
  if (error) throw error;
  const file = check(data, 404, "no such file");
  if (file.status === "ready") return ok({ replaced: 0 });

  // An upload to an existing path replaces the old file only once it's complete.
  const { data: old, error: oldError } = await db()
    .from("celomem_files")
    .select("id")
    .eq("dir_id", file.dir_id)
    .eq("path_mac", file.path_mac)
    .eq("status", "ready");
  if (oldError) throw oldError;
  const oldIds = (old ?? []).map((f) => f.id as string);
  if (oldIds.length) {
    await deleteBlobs(dirPrefix(file.dir_id), oldIds);
    const { error: delError } = await db().from("celomem_files").delete().in("id", oldIds);
    if (delError) throw delError;
  }

  const { error: updError } = await db()
    .from("celomem_files")
    .update({ status: "ready", completed_at: new Date().toISOString() })
    .eq("id", file.id);
  if (updError) throw updError;
  await touchDir(file.dir_id);
  return ok({ replaced: oldIds.length });
}

/**
 * mv in `celomem browse`: new encrypted paths for files of one directory. The CLI
 * encrypts the new names; all rows change in one upsert, so a rename is all or
 * nothing, and the unique index refuses a path that is already taken.
 */
async function renameFiles(input: Input) {
  const dir = await findDir(dirName(input.dir));
  const list = Array.isArray(input.renames) ? input.renames : [];
  check(list.length > 0 && list.length <= 10_000, 400, "renames must be a non-empty list");
  const wanted = new Map<string, { path_enc: string; path_mac: string }>();
  for (const raw of list) {
    const item = (raw ?? {}) as Input;
    const id = str(item.file_id, 64);
    check(UUID_RE.test(id), 400, "bad file_id");
    wanted.set(id, { path_enc: b64(item.path_enc, "path_enc"), path_mac: b64(item.path_mac, "path_mac", 64) });
  }
  const ids = [...wanted.keys()];
  const rows: Record<string, unknown>[] = [];
  for (let i = 0; i < ids.length; i += 200) {
    const { data, error } = await db()
      .from("celomem_files")
      .select("*")
      .eq("dir_id", dir.id)
      .eq("status", "ready")
      .in("id", ids.slice(i, i + 200));
    if (error) throw error;
    rows.push(...(data ?? []));
  }
  check(rows.length === ids.length, 404, "some of those files no longer exist");

  const { error } = await db()
    .from("celomem_files")
    .upsert(rows.map((row) => ({ ...row, ...wanted.get(row.id as string) })), { onConflict: "id" });
  if (error?.code === "23505") throw new AdminError(409, "a file already exists at one of the new paths");
  if (error) throw error;
  await touchDir(dir.id);
  return ok({ renamed: rows.length });
}

async function deleteFiles(input: Input) {
  const dir = await findDir(dirName(input.dir));
  const ids = Array.isArray(input.file_ids) ? input.file_ids.map((v) => str(v, 64)) : [];
  check(ids.length > 0 && ids.every((id) => UUID_RE.test(id)), 400, "file_ids must be a non-empty list of ids");

  const blobs = await deleteBlobs(dirPrefix(dir.id), ids);
  let deleted = 0;
  for (let i = 0; i < ids.length; i += 200) {
    const { data, error } = await db()
      .from("celomem_files")
      .delete()
      .eq("dir_id", dir.id)
      .in("id", ids.slice(i, i + 200))
      .select("id");
    if (error) throw error;
    deleted += data?.length ?? 0;
  }
  await touchDir(dir.id);
  return ok({ deleted, blobs });
}

// ---------------------------------------------------------------- tokens

async function createToken(input: Input) {
  const dir = await findDir(dirName(input.dir));
  const maxUses = intIn(input.max_uses ?? 1, 1, 1_000_000, "max_uses");
  const sessionMinutes = intIn(input.session_minutes ?? 30, 1, 366 * 24 * 60, "session_minutes");
  const expiresIn =
    input.expires_in_seconds == null
      ? null
      : intIn(input.expires_in_seconds, 60, 366 * 24 * 3600, "expires_in_seconds");
  const source = str(input.source, SOURCE_MAX) || null;
  // The CLI may bring its own random token together with an encrypted copy
  // (token_enc, readable only with the share's key) so `link show` can show the
  // link again later. The database only ever stores the hash and that copy.
  const proposed = str(input.token, 100);
  const token = TOKEN_RE.test(proposed) ? proposed : randomId(16);
  const tokenEnc = str(input.token_enc, 400) || null;

  const row: Record<string, unknown> = {
    dir_id: dir.id,
    token_hash: sha256hex(token),
    token_hint: token.slice(0, 6),
    max_uses: maxUses,
    session_minutes: sessionMinutes,
    ip_reuse: input.ip_reuse !== false,
    source,
    expires_at: expiresIn ? new Date(Date.now() + expiresIn * 1000).toISOString() : null,
  };
  if (tokenEnc && /^[A-Za-z0-9_-]+$/.test(tokenEnc)) row.token_enc = tokenEnc;
  const { data, error } = await db()
    .from("celomem_tokens")
    .insert(row)
    .select("id, token_hint, max_uses, session_minutes, ip_reuse, source, expires_at")
    .single();
  if (error?.code === "23505") throw new AdminError(409, "that token is taken; try again");
  if (error) throw error;
  return ok({ token, link: data });
}

/** `celomem link SHARE edit`: more opens, a later expiry, or another access window. */
async function updateTokens(input: Input) {
  const dir = await findDir(dirName(input.dir));
  const hints = Array.isArray(input.hints) ? input.hints.map((h) => str(h, 100).slice(0, 6)) : [];
  check(input.all === true || hints.length > 0, 400, "name the links to change, or pass all");

  const patch: Record<string, unknown> = {};
  if (input.max_uses != null) patch.max_uses = intIn(input.max_uses, 1, 1_000_000, "max_uses");
  if (input.session_minutes != null) {
    patch.session_minutes = intIn(input.session_minutes, 1, 366 * 24 * 60, "session_minutes");
  }
  if (input.never_expires === true) patch.expires_at = null;
  else if (input.expires_in_seconds != null) {
    const seconds = intIn(input.expires_in_seconds, 60, 366 * 24 * 3600, "expires_in_seconds");
    patch.expires_at = new Date(Date.now() + seconds * 1000).toISOString();
  }
  check(Object.keys(patch).length > 0, 400, "nothing to change");

  let query = db()
    .from("celomem_tokens")
    .select("id, token_hint, uses, revoked_at")
    .eq("dir_id", dir.id);
  if (input.all !== true) query = query.in("token_hint", hints);
  const { data: links, error } = await query;
  if (error) throw error;
  check((links ?? []).length > 0, 404, "no such link");

  const live = (links ?? []).filter((l) => !l.revoked_at);
  if (typeof patch.max_uses === "number") {
    const tooLow = live.find((l) => l.uses > (patch.max_uses as number));
    check(!tooLow, 400, `${tooLow?.token_hint} was already opened ${tooLow?.uses} times, so --ttl must be at least that`);
  }
  if (live.length) {
    const { error: updError } = await db().from("celomem_tokens").update(patch).in("id", live.map((l) => l.id));
    if (updError) throw updError;
  }
  return ok({
    updated: live.map((l) => l.token_hint),
    skipped_revoked: (links ?? []).filter((l) => l.revoked_at).map((l) => l.token_hint),
  });
}

/** `link delete`: removes links entirely. Their access-log entries stay (with the link id). */
async function deleteTokens(input: Input) {
  const dir = await findDir(dirName(input.dir));
  const hints = Array.isArray(input.hints) ? input.hints.map((h) => str(h, 100).slice(0, 6)) : [];
  check(input.all === true || hints.length > 0, 400, "name the links to delete, or pass all");
  let query = db().from("celomem_tokens").delete().eq("dir_id", dir.id);
  if (input.all !== true) query = query.in("token_hint", hints);
  const { data, error } = await query.select("token_hint");
  if (error) throw error;
  return ok({ deleted: (data ?? []).map((t) => t.token_hint) });
}

async function revokeTokens(input: Input) {
  const dir = await findDir(dirName(input.dir));
  const hints = Array.isArray(input.hints) ? input.hints.map((h) => str(h, 100).slice(0, 6)) : [];
  check(input.all === true || hints.length > 0, 400, "name the links to revoke, or pass all");

  let query = db()
    .from("celomem_tokens")
    .update({ revoked_at: new Date().toISOString() })
    .eq("dir_id", dir.id)
    .is("revoked_at", null);
  if (input.all !== true) query = query.in("token_hint", hints);
  const { data, error } = await query.select("token_hint");
  if (error) throw error;
  return ok({ revoked: (data ?? []).map((t) => t.token_hint) });
}

// ------------------------------------------------------------------- log

const EMAIL_RE = /^[^\s@<>(),;:"]+@[^\s@<>(),;:"]+\.[^\s@<>(),;:"]+$/;

/**
 * `link SHARE send LINK --to EMAIL`: emails a link to people, one email each.
 * The CLI rebuilds the full link (with its #key) from the stored copy; it is
 * checked against this share's links, used for the email and not kept.
 */
async function sendToken(input: Input) {
  const name = dirName(input.dir);
  const dir = await findDir(name);

  let url: URL;
  try {
    url = new URL(str(input.url, 2000));
  } catch {
    throw new AdminError(400, "url must be a share link");
  }
  const local = url.hostname === "localhost" || url.hostname === "127.0.0.1";
  check(url.protocol === "https:" || (local && url.protocol === "http:"), 400, "the link must use https");
  check(url.pathname === `/celomem/${name}`, 400, "that link belongs to another share");
  check(/^#[A-Za-z0-9_-]{43}$/.test(url.hash), 400, "the link has no key");
  const token = url.searchParams.get("token") ?? "";
  check(TOKEN_RE.test(token), 400, "the link has no token");

  const { data: row, error } = await db()
    .from("celomem_tokens")
    .select("id, token_hint, uses, max_uses, session_minutes, expires_at, revoked_at, source")
    .eq("dir_id", dir.id)
    .eq("token_hash", sha256hex(token))
    .maybeSingle();
  if (error) throw error;
  const link = check(row, 404, "that link isn't one of this share's links");
  const hint = link.token_hint;
  check(!link.revoked_at, 409, `${hint} is revoked`);
  check(!link.expires_at || new Date(link.expires_at) > new Date(), 409,
    `${hint} has expired (link edit ${hint} --expires 30d)`);
  check(link.uses < link.max_uses, 409, `${hint} is used up (link edit ${hint} --ttl ${link.max_uses + 1})`);

  const to = (Array.isArray(input.to) ? input.to : []).map((t) => str(t, 254).trim());
  check(to.length >= 1 && to.length <= 10, 400, "send to 1 to 10 addresses");
  const bad = to.find((t) => !EMAIL_RE.test(t));
  check(!bad, 400, `'${bad}' is not an email address`);
  const message = str(input.message, 2000).trim() || null;
  const config = emailConfig();
  const apiKey = check(config.apiKey, 503, "RESEND_API_KEY is not set on the server");

  const { data: overview } = await db()
    .from("celomem_dir_overview")
    .select("files, bytes")
    .eq("id", dir.id)
    .maybeSingle();
  const email = renderShareEmail({
    owner: config.ownerName,
    dir: name,
    url: url.toString(),
    files: overview?.files ?? null,
    bytes: overview?.bytes ?? null,
    opensLeft: link.max_uses - link.uses,
    windowMinutes: link.session_minutes,
    expiresAt: link.expires_at,
    message,
  });

  const resend = new Resend(apiKey);
  const sent: { to: string; id: string | null; error: string | null }[] = [];
  for (const address of to) {
    const { data, error: sendError } = await resend.emails.send({
      from: config.shareFrom,
      to: address,
      ...(config.ownerEmail ? { replyTo: config.ownerEmail } : {}),
      subject: email.subject,
      html: email.html,
      text: email.text,
    });
    const failure = sendError ? sendError.message.slice(0, 300) : null;
    sent.push({ to: address, id: data?.id ?? null, error: failure });
    await logAccess({
      event: "send",
      reason: failure ? `failed to ${address}: ${failure}` : `to ${address}`,
      dir_name: name,
      token_id: link.id,
      token_hint: hint,
      source: link.source,
    });
  }
  return ok({ hint, sent });
}

async function accessLog(input: Input) {
  const limit = intIn(input.limit ?? 50, 1, 1000, "limit");
  let query = db()
    .from("celomem_access_log")
    .select("*")
    .order("created_at", { ascending: false })
    .limit(limit);
  if (input.dir) query = query.eq("dir_name", dirName(input.dir));
  const { data, error } = await query;
  if (error) throw error;
  return ok({ entries: data });
}

// -------------------------------------------------------------- dispatch

const POST_ROUTES: Record<string, (input: Input) => Promise<NextResponse>> = {
  ping: async (input) =>
    ok({
      ok: true,
      server_time: new Date().toISOString(),
      storage: storageName(),
      version: SERVER_VERSION,
      ...(input.detailed === true ? { health: await healthReport(true) } : {}),
    }),
  "storage/migrate": async (input) => {
    check(s3Configured(), 400, "set the CELOMEM_S3_* variables on the server first");
    const cursor = typeof input.cursor === "string" ? input.cursor : undefined;
    return ok(await migrateBatch(cursor));
  },
  "storage/verify": async () => {
    check(s3Configured(), 400, "set the CELOMEM_S3_* variables on the server first");
    return ok({ storage: storageName(), ...(await verifyMigration()) });
  },
  "dirs/list": listDirs,
  "dirs/create": createDir,
  "dirs/get": getDir,
  "dirs/delete": deleteDir,
  "dirs/notify": toggleNotify,
  "files/create": createFile,
  "files/complete": completeFile,
  "files/delete": deleteFiles,
  "files/chunk": downloadChunk,
  "files/rename": renameFiles,
  "tokens/create": createToken,
  "tokens/revoke": revokeTokens,
  "tokens/delete": deleteTokens,
  "tokens/update": updateTokens,
  "tokens/send": sendToken,
  log: accessLog,
  "asks/create": adminCreate,
  "asks/poll": adminPoll,
  "asks/chunk": adminChunk,
  "asks/close": (input) => adminEnd(input, "closed"),
  "asks/cancel": (input) => adminEnd(input, "cancelled"),
};

export async function dispatch(method: string, op: string[], body: Uint8Array) {
  sweepDirsLater();
  if (method === "PUT" && op.length === 3 && op[0] === "chunk") {
    return uploadChunk(op[1], op[2], body);
  }
  const handler = POST_ROUTES[op.join("/")];
  check(handler, 404, `unknown operation '${op.join("/")}'`);
  check(method === "POST", 405, "use POST");

  let input: Input;
  try {
    const parsed = body.byteLength ? JSON.parse(new TextDecoder().decode(body)) : {};
    input = parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch {
    throw new AdminError(400, "body must be JSON");
  }
  return handler(input);
}
