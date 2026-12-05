// Shared by the browser, the API routes and (by convention) cli/celomem.py.
// Keep the two sides in sync when changing anything here.

/** Plaintext bytes per encrypted chunk. 4 MiB + 16-byte tag stays under Vercel's 4.5 MB body limit. */
export const MAX_CHUNK_SIZE = 4 * 1024 * 1024;
export const TAG_BYTES = 16;

export const DIR_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
export const TOKEN_RE = /^[A-Za-z0-9_-]{16,64}$/;
/** 32-byte directory key, base64url without padding. Lives in the link's #fragment. */
export const KEY_RE = /^[A-Za-z0-9_-]{43}$/;
export const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export const SOURCE_MAX = 200;

/** Name of the per-link session cookie (derived from the token hash, so links don't collide). */
export function sessionCookieName(tokenHash: string) {
  return `celomem_${tokenHash.slice(0, 16)}`;
}

/** Expected ciphertext length of chunk `index` for a file. */
export function chunkCipherLength(
  size: number,
  chunkSize: number,
  chunkCount: number,
  index: number
) {
  const plain =
    index < chunkCount - 1 ? chunkSize : size - (chunkCount - 1) * chunkSize;
  return plain + TAG_BYTES;
}

export function expectedChunkCount(size: number, chunkSize: number) {
  return Math.max(1, Math.ceil(size / chunkSize));
}
