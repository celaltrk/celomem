// Browser-only: fetches encrypted chunks, decrypts them in order and writes the
// plaintext to disk (or a Blob), optionally packed into a ZIP.

import { decryptChunk, deriveFileKey } from "./crypto";

type Bytes = Uint8Array<ArrayBuffer>;

export interface ShareFile {
  id: string;
  path: string;
  size: number;
  chunkSize: number;
  chunkCount: number;
  contentSalt: string;
  completedAt: string | null;
}

export interface ShareContext {
  dir: string;
  token: string;
  dirKey: CryptoKey;
}

/** The session's access window ended (or the link was revoked): the server answered 403. */
export class AccessEndedError extends Error {}
/** The visitor closed the save dialog. */
export class CancelledError extends Error {}

const PREFETCH = 6; // chunks in flight per download (each takes ~0.6 s server-side)
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function fetchChunk(ctx: ShareContext, file: ShareFile, index: number): Promise<Bytes> {
  const url =
    `/api/celomem/chunk?dir=${encodeURIComponent(ctx.dir)}` +
    `&file=${encodeURIComponent(file.id)}&i=${index}`;
  for (let attempt = 0; ; attempt++) {
    let response: Response;
    try {
      response = await fetch(url, {
        headers: { "x-celomem-token": ctx.token },
        credentials: "same-origin",
        cache: "no-store",
      });
    } catch (error) {
      if (attempt < 2) {
        await sleep(600 * (attempt + 1));
        continue;
      }
      throw error;
    }
    if (response.status === 403) throw new AccessEndedError();
    if (response.ok) return new Uint8Array(await response.arrayBuffer());
    if (response.status >= 500 && attempt < 2) {
      await sleep(600 * (attempt + 1));
      continue;
    }
    throw new Error(`download failed (HTTP ${response.status})`);
  }
}

/** Decrypts a file chunk by chunk, in order, keeping a few chunks in flight. */
export async function decryptFile(
  ctx: ShareContext,
  file: ShareFile,
  write: (bytes: Bytes) => Promise<void> | void,
  onProgress?: (bytes: number) => void
) {
  const key = await deriveFileKey(ctx.dirKey, file.contentSalt);
  const count = file.chunkCount;
  const pending: Promise<Bytes>[] = [];
  let next = 0;
  const queue = () => {
    const p = fetchChunk(ctx, file, next++);
    p.catch(() => {}); // awaited below; avoid an unhandled-rejection warning meanwhile
    pending.push(p);
  };
  while (next < Math.min(PREFETCH, count)) queue();

  for (let i = 0; i < count; i++) {
    const ciphertext = await pending.shift()!;
    if (next < count) queue();
    let plain: Bytes;
    try {
      plain = await decryptChunk(key, i, i === count - 1, ciphertext);
    } catch {
      throw new Error("This file couldn't be opened.");
    }
    await write(plain);
    onProgress?.(plain.byteLength);
  }
}

// -------------------------------------------------------------------- sinks

export interface Sink {
  write(bytes: Bytes): Promise<void>;
  close(): Promise<void>;
  abort(): Promise<void>;
}

interface SaveFilePickerWindow {
  showSaveFilePicker?: (options: { suggestedName: string }) => Promise<FileSystemFileHandle>;
}

/** Above this size, stream straight to disk where the browser allows it (Chromium). */
const STREAM_TO_DISK_ABOVE = 384 * 1024 * 1024;

export function saveBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

/**
 * Must be the first await in a click handler: the save dialog needs the
 * click's user activation.
 */
export async function openSink(filename: string, size: number, type = "application/octet-stream"): Promise<Sink> {
  const picker = (window as unknown as SaveFilePickerWindow).showSaveFilePicker;
  if (size > STREAM_TO_DISK_ABOVE && typeof picker === "function") {
    let handle: FileSystemFileHandle;
    try {
      handle = await picker.call(window, { suggestedName: filename });
    } catch (error) {
      if (error instanceof DOMException && error.name === "AbortError") throw new CancelledError();
      throw error;
    }
    const writable = await handle.createWritable();
    return {
      write: (bytes) => writable.write(bytes),
      close: () => writable.close(),
      abort: () => writable.abort(),
    };
  }

  let parts: BlobPart[] = [];
  return {
    async write(bytes) {
      parts.push(bytes);
    },
    async close() {
      saveBlob(new Blob(parts, { type }), filename);
      parts = [];
    },
    async abort() {
      parts = [];
    },
  };
}

// ---------------------------------------------------------------------- zip

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(crc: number, bytes: Uint8Array) {
  let c = crc ^ 0xffffffff;
  for (let i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function dosDateTime(date: Date) {
  const year = Math.max(1980, date.getFullYear());
  return {
    time: (date.getHours() << 11) | (date.getMinutes() << 5) | (date.getSeconds() >> 1),
    date: ((year - 1980) << 9) | ((date.getMonth() + 1) << 5) | date.getDate(),
  };
}

/** ZIP archives without ZIP64 stay under 4 GiB and 65535 entries. */
export const ZIP_MAX_BYTES = 4_000_000_000;
export const ZIP_MAX_ENTRIES = 65_000;

/** Streaming, uncompressed ("stored") ZIP writer. Sizes and CRCs go in data descriptors. */
export class ZipWriter {
  private entries: { name: Uint8Array; crc: number; size: number; offset: number; time: number; date: number }[] = [];
  private offset = 0;

  constructor(private sink: Sink) {}

  private async emit(bytes: Bytes) {
    await this.sink.write(bytes);
    this.offset += bytes.byteLength;
  }

  async add(
    path: string,
    modified: Date,
    body: (write: (bytes: Bytes) => Promise<void>) => Promise<void>
  ) {
    const name = new TextEncoder().encode(path);
    const { time, date } = dosDateTime(modified);
    const offset = this.offset;

    const header = new Uint8Array(30 + name.length);
    const h = new DataView(header.buffer);
    h.setUint32(0, 0x04034b50, true);
    h.setUint16(4, 20, true); // version needed
    h.setUint16(6, 0x0808, true); // data descriptor + UTF-8 names
    h.setUint16(8, 0, true); // stored
    h.setUint16(10, time, true);
    h.setUint16(12, date, true);
    h.setUint16(26, name.length, true);
    header.set(name, 30);
    await this.emit(header);

    let crc = 0;
    let size = 0;
    await body(async (bytes) => {
      crc = crc32(crc, bytes);
      size += bytes.byteLength;
      await this.emit(bytes);
    });

    const descriptor = new Uint8Array(16);
    const d = new DataView(descriptor.buffer);
    d.setUint32(0, 0x08074b50, true);
    d.setUint32(4, crc, true);
    d.setUint32(8, size, true);
    d.setUint32(12, size, true);
    await this.emit(descriptor);

    this.entries.push({ name, crc, size, offset, time, date });
  }

  async finish() {
    const start = this.offset;
    for (const e of this.entries) {
      const record = new Uint8Array(46 + e.name.length);
      const v = new DataView(record.buffer);
      v.setUint32(0, 0x02014b50, true);
      v.setUint16(4, 20, true); // version made by
      v.setUint16(6, 20, true); // version needed
      v.setUint16(8, 0x0808, true);
      v.setUint16(10, 0, true);
      v.setUint16(12, e.time, true);
      v.setUint16(14, e.date, true);
      v.setUint32(16, e.crc, true);
      v.setUint32(20, e.size, true);
      v.setUint32(24, e.size, true);
      v.setUint16(28, e.name.length, true);
      v.setUint32(42, e.offset, true);
      record.set(e.name, 46);
      await this.emit(record);
    }
    const end = new Uint8Array(22);
    const v = new DataView(end.buffer);
    v.setUint32(0, 0x06054b50, true);
    v.setUint16(8, this.entries.length, true);
    v.setUint16(10, this.entries.length, true);
    v.setUint32(12, this.offset - start, true);
    v.setUint32(16, start, true);
    await this.emit(end);
    await this.sink.close();
  }
}

// ------------------------------------------------------------------ preview

const PREVIEW_TYPES: Record<string, string> = {
  png: "image/png",
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  gif: "image/gif",
  webp: "image/webp",
  avif: "image/avif",
  bmp: "image/bmp",
  pdf: "application/pdf",
  txt: "text/plain;charset=utf-8",
  md: "text/plain;charset=utf-8",
  csv: "text/plain;charset=utf-8",
  log: "text/plain;charset=utf-8",
  json: "text/plain;charset=utf-8",
  mp4: "video/mp4",
  webm: "video/webm",
  mov: "video/quicktime",
  mp3: "audio/mpeg",
  m4a: "audio/mp4",
  wav: "audio/wav",
  ogg: "audio/ogg",
};
// No SVG or HTML: opened from a blob: URL they would run script on this origin.

export const PREVIEW_MAX_BYTES = 100 * 1024 * 1024;

export function previewType(path: string) {
  const ext = path.split(".").pop()?.toLowerCase() ?? "";
  return PREVIEW_TYPES[ext] ?? null;
}
