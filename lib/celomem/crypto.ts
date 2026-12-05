// Browser-side crypto for celomem (WebCrypto only, no dependencies). Share pages
// decrypt; upload pages (celomem ask) encrypt.
// Mirrors the encryption in cli/celomem.py:
//
//   dir key   32 random-looking bytes from the link's #fragment
//   name key  HKDF-SHA256(dir key, salt "celomem/v1", info "celomem/v1/name")
//   file key  HKDF-SHA256(dir key, salt content_salt, info "celomem/v1/file")
//   names     AES-256-GCM, nonce(12) || ciphertext, aad "celomem/v1/name"
//   chunks    AES-256-GCM, STREAM nonce = 7 zero bytes || be32(index) || last flag,
//             aad "celomem/v1/chunk"
//
// The STREAM nonce binds each chunk to its position and marks the final chunk,
// so chunks can't be reordered, dropped or truncated without failing to decrypt.

const enc = new TextEncoder();
const dec = new TextDecoder();

type Bytes = Uint8Array<ArrayBuffer>;

const SUBKEY_SALT = enc.encode("celomem/v1") as Bytes;
const NAME_AAD = enc.encode("celomem/v1/name") as Bytes;
const CHUNK_AAD = enc.encode("celomem/v1/chunk") as Bytes;

export function b64urlDecode(value: string): Bytes {
  const b64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function b64urlEncode(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function deriveAesKey(base: CryptoKey, salt: Bytes, info: string) {
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: enc.encode(info) as Bytes },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

/** Imports the 32-byte directory key from the link fragment. */
export async function importDirKey(fragment: string) {
  const raw = b64urlDecode(fragment);
  if (raw.length !== 32) throw new Error("bad key length");
  return crypto.subtle.importKey("raw", raw, "HKDF", false, ["deriveKey"]);
}

export function deriveNameKey(dirKey: CryptoKey) {
  return deriveAesKey(dirKey, SUBKEY_SALT, "celomem/v1/name");
}

export function deriveFileKey(dirKey: CryptoKey, contentSalt: string) {
  return deriveAesKey(dirKey, b64urlDecode(contentSalt), "celomem/v1/file");
}

export async function decryptName(nameKey: CryptoKey, pathEnc: string) {
  const data = b64urlDecode(pathEnc);
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: data.slice(0, 12), additionalData: NAME_AAD },
    nameKey,
    data.slice(12)
  );
  return dec.decode(plain);
}

export function randomBytes(length: number): Bytes {
  return crypto.getRandomValues(new Uint8Array(length));
}

/** Used by upload pages: the uploader's browser encrypts, the CLI decrypts. */
export async function encryptName(nameKey: CryptoKey, path: string) {
  const nonce = randomBytes(12);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: NAME_AAD },
    nameKey,
    enc.encode(path) as Bytes
  );
  const out = new Uint8Array(12 + ciphertext.byteLength);
  out.set(nonce);
  out.set(new Uint8Array(ciphertext), 12);
  return b64urlEncode(out);
}

export function chunkNonce(index: number, last: boolean): Bytes {
  const nonce = new Uint8Array(12);
  new DataView(nonce.buffer).setUint32(7, index, false);
  nonce[11] = last ? 1 : 0;
  return nonce;
}

export async function decryptChunk(
  fileKey: CryptoKey,
  index: number,
  last: boolean,
  ciphertext: Bytes
): Promise<Bytes> {
  const plain = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: chunkNonce(index, last),
      additionalData: CHUNK_AAD,
    },
    fileKey,
    ciphertext
  );
  return new Uint8Array(plain);
}

export async function encryptChunk(
  fileKey: CryptoKey,
  index: number,
  last: boolean,
  plaintext: Bytes
): Promise<Bytes> {
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: chunkNonce(index, last), additionalData: CHUNK_AAD },
    fileKey,
    plaintext
  );
  return new Uint8Array(ciphertext);
}
