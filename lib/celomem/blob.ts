// Ciphertext storage. Pathnames (the same in every backend):
//   celomem/<dir id>/<file id>/<chunk index>        shared directories
//   celomem-ask/<ask id>/<file id>/<chunk index>    uploads waiting for `celomem ask`
//   celomem-health/<random>                         `celomem status` round trips
// Directories are pseudo: they exist only as a pathname prefix (and a DB row).
// Stored objects never reach a browser; every read goes through an API route
// that checks access first.
//
// Backends (see storageKind() in config.ts and docs/storage.md):
//   s3      any S3-compatible bucket: Cloudflare R2, Backblaze B2, AWS S3,
//           Filebase, MinIO… CELOMEM_S3_ENDPOINT, CELOMEM_S3_BUCKET,
//           CELOMEM_S3_KEY, CELOMEM_S3_SECRET, CELOMEM_S3_REGION (default auto)
//   vercel  a private Vercel Blob store (BLOB_READ_WRITE_TOKEN or OIDC)
// Moving from Vercel Blob to a bucket only copies objects under the same
// pathnames (migrateBatch below), so links and files stay exactly the same.

import { del, get, list, put } from "@vercel/blob";
import { AwsClient } from "aws4fetch";
import { randomBytes } from "node:crypto";
import { s3Config, storageKind } from "./config";
import { ConfigError } from "./server";

export const dirPrefix = (dirId: string) => `celomem/${dirId}/`;
export const askPrefix = (askId: string) => `celomem-ask/${askId}/`;

const chunkPathname = (prefix: string, fileId: string, index: number) =>
  `${prefix}${fileId}/${index}`;

interface Storage {
  name: string;
  put(pathname: string, body: Uint8Array): Promise<void>;
  get(pathname: string): Promise<Uint8Array<ArrayBuffer> | null>;
  size(pathname: string): Promise<number | null>;
  /** One page of a prefix listing; pass the returned cursor to continue. */
  list(prefix: string, cursor?: string): Promise<{ items: { pathname: string; size: number }[]; cursor?: string }>;
  remove(pathnames: string[]): Promise<void>;
}

// ------------------------------------------------------------- Vercel Blob

const vercelStorage: Storage = {
  name: "vercel",
  async put(pathname, body) {
    await put(pathname, Buffer.from(body.buffer, body.byteOffset, body.byteLength), {
      access: "private",
      addRandomSuffix: false,
      allowOverwrite: true, // a retried chunk upload rewrites the same bytes
      contentType: "application/octet-stream",
    });
  },
  async get(pathname) {
    // The Blob CDN omits Content-Length on responses above ~1 KB (get() then
    // reports size 0), so always read the body and count it.
    const result = await get(pathname, { access: "private" });
    if (!result || result.statusCode !== 200) return null;
    return new Uint8Array(await new Response(result.stream).arrayBuffer());
  },
  async size(pathname) {
    const page = await list({ prefix: pathname, limit: 1 });
    const hit = page.blobs.find((b) => b.pathname === pathname);
    return hit ? hit.size : null;
  },
  async list(prefix, cursor) {
    const page = await list({ prefix, cursor, limit: 1000 });
    return {
      items: page.blobs.map((b) => ({ pathname: b.pathname, size: b.size })),
      cursor: page.hasMore ? page.cursor : undefined,
    };
  },
  async remove(pathnames) {
    for (let i = 0; i < pathnames.length; i += 500) await del(pathnames.slice(i, i + 500));
  },
};

// ------------------------------------------------------- S3-compatible bucket

let s3Cached: Storage | null = null;

export function s3Configured() {
  return s3Config() !== null;
}

function s3Storage(): Storage {
  if (s3Cached) return s3Cached;
  const config = s3Config();
  if (!config) {
    throw new ConfigError(
      "S3 storage needs CELOMEM_S3_ENDPOINT, CELOMEM_S3_BUCKET, CELOMEM_S3_KEY and CELOMEM_S3_SECRET"
    );
  }
  const { endpoint, bucket } = config;
  const client = new AwsClient({
    accessKeyId: config.accessKeyId,
    secretAccessKey: config.secretAccessKey,
    service: "s3",
    region: config.region,
    retries: 3,
  });
  const objectUrl = (pathname: string) =>
    `${endpoint}/${bucket}/${pathname.split("/").map(encodeURIComponent).join("/")}`;
  const fail = async (what: string, response: Response) =>
    new Error(`S3 ${what}: HTTP ${response.status} ${(await response.text()).slice(0, 300)}`);

  s3Cached = {
    name: "s3",
    async put(pathname, body) {
      const response = await client.fetch(objectUrl(pathname), {
        method: "PUT",
        body: body as Uint8Array<ArrayBuffer>,
        headers: { "content-type": "application/octet-stream" },
      });
      if (!response.ok) throw await fail(`PUT ${pathname}`, response);
    },
    async get(pathname) {
      const response = await client.fetch(objectUrl(pathname));
      if (response.status === 404) return null;
      if (!response.ok) throw await fail(`GET ${pathname}`, response);
      return new Uint8Array(await response.arrayBuffer());
    },
    async size(pathname) {
      const response = await client.fetch(objectUrl(pathname), { method: "HEAD" });
      if (response.status === 404) return null;
      if (!response.ok) throw await fail(`HEAD ${pathname}`, response);
      return Number(response.headers.get("content-length"));
    },
    async list(prefix, cursor) {
      const query = new URLSearchParams({ "list-type": "2", prefix, "max-keys": "1000" });
      if (cursor) query.set("continuation-token", cursor);
      const response = await client.fetch(`${endpoint}/${bucket}?${query}`);
      if (!response.ok) throw await fail(`LIST ${prefix}`, response);
      const xml = await response.text();
      const items = [...xml.matchAll(/<Contents>([\s\S]*?)<\/Contents>/g)].map((m) => ({
        pathname: m[1].match(/<Key>([\s\S]*?)<\/Key>/)![1].replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">"),
        size: Number(m[1].match(/<Size>(\d+)<\/Size>/)?.[1] ?? 0),
      }));
      const truncated = /<IsTruncated>true<\/IsTruncated>/.test(xml);
      const next = xml.match(/<NextContinuationToken>([\s\S]*?)<\/NextContinuationToken>/)?.[1];
      return { items, cursor: truncated && next ? next.replace(/&amp;/g, "&") : undefined };
    },
    async remove(pathnames) {
      // One DELETE per object (not every provider supports multi-object delete), 8 at a time.
      for (let i = 0; i < pathnames.length; i += 8) {
        await Promise.all(
          pathnames.slice(i, i + 8).map(async (pathname) => {
            const response = await client.fetch(objectUrl(pathname), { method: "DELETE" });
            if (!response.ok && response.status !== 404) throw await fail(`DELETE ${pathname}`, response);
          })
        );
      }
    },
  };
  return s3Cached;
}

function storage(): Storage {
  const kind = storageKind();
  if (kind === "s3") return s3Storage();
  if (kind === "vercel") return vercelStorage;
  throw new ConfigError(
    process.env.CELOMEM_STORAGE?.trim()
      ? "CELOMEM_STORAGE must be s3 or vercel"
      : "no storage is configured: set the CELOMEM_S3_* variables, or connect a Vercel Blob store"
  );
}

export const storageName = () => storageKind() ?? "none";

/**
 * Writes, reads back and deletes a small object, so a misconfigured bucket
 * shows up in `celomem status` instead of in the middle of an upload.
 */
export async function checkStorage(): Promise<{ ok: true; ms: number } | { ok: false; error: string }> {
  const started = Date.now();
  const pathname = `celomem-health/${randomBytes(9).toString("base64url")}`;
  const payload = new Uint8Array(randomBytes(32));
  try {
    const store = storage();
    await store.put(pathname, payload);
    const back = await store.get(pathname);
    await store.remove([pathname]);
    if (!back) return { ok: false, error: "wrote a test object but could not read it back" };
    if (Buffer.compare(Buffer.from(back), Buffer.from(payload)) !== 0) {
      return { ok: false, error: "read back different bytes than were written" };
    }
    return { ok: true, ms: Date.now() - started };
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : String(error) };
  }
}

// ---------------------------------------------------------- chunk helpers

export async function putChunk(prefix: string, fileId: string, index: number, body: Uint8Array) {
  await storage().put(chunkPathname(prefix, fileId, index), body);
}

/** Removes one chunk (e.g. one that landed after its upload was cancelled). */
export async function removeChunk(prefix: string, fileId: string, index: number) {
  await storage().remove([chunkPathname(prefix, fileId, index)]);
}

/**
 * Reads a whole chunk (at most 4 MiB + tag) and checks its length.
 * Returns null if it doesn't exist, "short" if it came back incomplete.
 */
export async function readChunk(
  prefix: string,
  fileId: string,
  index: number,
  expectedLength: number
): Promise<Uint8Array<ArrayBuffer> | null | "short"> {
  const body = await storage().get(chunkPathname(prefix, fileId, index));
  if (!body) return null;
  if (body.byteLength !== expectedLength) {
    console.error(`celomem chunk ${prefix}${fileId}/${index}: got ${body.byteLength} bytes, expected ${expectedLength}`);
    return "short";
  }
  return body;
}

/**
 * Deletes every object under a prefix, or only those of the given files.
 * Lists the prefix instead of computing pathnames, so chunks of interrupted
 * uploads are removed too.
 */
export async function deleteBlobs(prefix: string, fileIds?: Iterable<string>) {
  const only = fileIds ? new Set(fileIds) : null;
  const store = storage();
  const doomed: string[] = [];
  let cursor: string | undefined;
  do {
    const page = await store.list(prefix, cursor);
    for (const item of page.items) {
      const fileId = item.pathname.slice(prefix.length).split("/")[0];
      if (!only || only.has(fileId)) doomed.push(item.pathname);
    }
    cursor = page.cursor;
  } while (cursor);
  await store.remove(doomed);
  return doomed.length;
}

// --------------------------------------------------------------- migration

/**
 * Copies shared-directory objects from Vercel Blob to the S3 bucket, under the
 * same pathnames, for up to `budgetMs`. Objects already there with the same
 * size are skipped, so it can be run again safely. Returns a cursor to pass
 * to the next call (undefined when done). Uploads waiting for `celomem ask`
 * are temporary and not copied.
 */
export async function migrateBatch(cursor: string | undefined, budgetMs = 40_000) {
  const target = s3Storage();
  const started = Date.now();
  let copied = 0;
  let skipped = 0;
  let bytes = 0;
  let next = cursor;
  do {
    const page = await vercelStorage.list("celomem/", next);
    for (const item of page.items) {
      if ((await target.size(item.pathname)) === item.size) {
        skipped++;
        continue;
      }
      const body = await vercelStorage.get(item.pathname);
      if (!body) continue; // deleted meanwhile
      await target.put(item.pathname, body);
      copied++;
      bytes += body.byteLength;
    }
    next = page.cursor;
    if (Date.now() - started > budgetMs) break;
  } while (next);
  return { copied, skipped, bytes, cursor: next };
}

/** Compares both stores under celomem/: what is missing or different in S3. */
export async function verifyMigration() {
  const collect = async (store: Storage) => {
    const all = new Map<string, number>();
    let cursor: string | undefined;
    do {
      const page = await store.list("celomem/", cursor);
      for (const item of page.items) all.set(item.pathname, item.size);
      cursor = page.cursor;
    } while (cursor);
    return all;
  };
  const [source, target] = await Promise.all([collect(vercelStorage), collect(s3Storage())]);
  const missing = [...source.keys()].filter((p) => !target.has(p));
  const different = [...source.entries()].filter(([p, size]) => target.has(p) && target.get(p) !== size).map(([p]) => p);
  // Read a few objects back from both stores and compare the bytes, so the
  // bucket's read path is proven before switching to it.
  const sample = [...source.keys()].filter((p) => target.has(p)).slice(0, 3);
  let readBack = 0;
  for (const pathname of sample) {
    const [a, b] = await Promise.all([vercelStorage.get(pathname), s3Storage().get(pathname)]);
    if (a && b && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0) readBack++;
    else different.push(pathname);
  }
  return {
    read_back: `${readBack}/${sample.length}`,
    source_objects: source.size,
    source_bytes: [...source.values()].reduce((a, b) => a + b, 0),
    target_objects: target.size,
    target_bytes: [...target.values()].reduce((a, b) => a + b, 0),
    missing: missing.slice(0, 20),
    missing_count: missing.length,
    different: different.slice(0, 20),
    different_count: different.length,
  };
}
