// Authenticates the celomem CLI. The CLI signs every admin request with the
// owner's Ed25519 private key (~/.celomem/id_ed25519); the server only knows the
// public key (CELOMEM_PUBLIC_KEY, base64 of the raw 32 bytes).
//
// Signed message (UTF-8):
//   celomem-v1\n<METHOD>\n<path>\n<unix ms timestamp>\n<sha256 hex of body>
//
// The path has no query string: the admin API takes all input in the body.

import { createHash, createPublicKey, verify, type KeyObject } from "node:crypto";

const MAX_SKEW_MS = 5 * 60 * 1000;

let cached: { raw: string; key: KeyObject } | null = null;

function publicKey(): KeyObject | null {
  const raw = process.env.CELOMEM_PUBLIC_KEY?.trim();
  if (!raw) return null;
  if (cached?.raw === raw) return cached.key;
  const bytes = Buffer.from(raw.replace(/-/g, "+").replace(/_/g, "/"), "base64");
  if (bytes.length !== 32) {
    throw new Error("CELOMEM_PUBLIC_KEY must be 32 bytes (base64)");
  }
  const key = createPublicKey({
    key: { kty: "OKP", crv: "Ed25519", x: bytes.toString("base64url") },
    format: "jwk",
  });
  cached = { raw, key };
  return key;
}

/** For the health check: is CELOMEM_PUBLIC_KEY set, and is it a valid key? */
export function publicKeyStatus(): "ok" | "missing" | "invalid" {
  try {
    return publicKey() ? "ok" : "missing";
  } catch {
    return "invalid";
  }
}

export function signedMessage(
  method: string,
  path: string,
  timestamp: string,
  body: Uint8Array
) {
  const bodyHash = createHash("sha256").update(body).digest("hex");
  return `celomem-v1\n${method.toUpperCase()}\n${path}\n${timestamp}\n${bodyHash}`;
}

export type AuthResult =
  | { ok: true }
  | { ok: false; status: number; error: string };

export function verifyAdminRequest(req: Request, body: Uint8Array): AuthResult {
  const key = publicKey();
  if (!key) {
    return { ok: false, status: 503, error: "CELOMEM_PUBLIC_KEY is not set on the server" };
  }

  const timestamp = req.headers.get("x-celomem-timestamp") ?? "";
  const signature = req.headers.get("x-celomem-signature") ?? "";
  if (!/^\d{12,16}$/.test(timestamp) || !signature) {
    return { ok: false, status: 401, error: "missing signature" };
  }
  if (Math.abs(Date.now() - Number(timestamp)) > MAX_SKEW_MS) {
    return { ok: false, status: 401, error: "signature timestamp too old (check the clock)" };
  }

  const path = new URL(req.url).pathname;
  const message = signedMessage(req.method, path, timestamp, body);
  let valid = false;
  try {
    valid = verify(null, Buffer.from(message), key, Buffer.from(signature, "base64"));
  } catch {
    valid = false;
  }
  return valid
    ? { ok: true }
    : { ok: false, status: 401, error: "bad signature (is CELOMEM_PUBLIC_KEY the key from `celomem pubkey`?)" };
}
