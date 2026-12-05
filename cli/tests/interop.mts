// Run by test_interop.py: decrypts and verifies with the server's own modules.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const [vectorFile, site] = process.argv.slice(2);
const v = JSON.parse(readFileSync(vectorFile, "utf8"));
const crypto = await import(pathToFileURL(`${site}/lib/celomem/crypto.ts`).href);
const auth = await import(pathToFileURL(`${site}/lib/celomem/auth.ts`).href);

let failures = 0;
const check = (ok: boolean, label: string) => {
  console.log(`${ok ? "ok  " : "FAIL"} ${label}`);
  if (!ok) failures++;
};

const dirKey = await crypto.importDirKey(v.fragment);
const nameKey = await crypto.deriveNameKey(dirKey);

for (const f of v.files) {
  const path = await crypto.decryptName(nameKey, f.pathEnc);
  check(path === f.path, `path ${JSON.stringify(f.path)}`);

  const fileKey = await crypto.deriveFileKey(dirKey, f.contentSalt);
  const hash = createHash("sha256");
  for (let i = 0; i < f.chunks.length; i++) {
    const ct = new Uint8Array(Buffer.from(f.chunks[i], "hex"));
    hash.update(await crypto.decryptChunk(fileKey, i, i === f.chunks.length - 1, ct));
  }
  check(hash.digest("hex") === f.sha256, `content of ${f.path} (${f.chunks.length} chunk(s))`);

  // Tampering: a reordered or truncated stream must not decrypt.
  if (f.chunks.length > 1) {
    const first = new Uint8Array(Buffer.from(f.chunks[0], "hex"));
    const asLast = await crypto.decryptChunk(fileKey, 0, true, first).then(() => true, () => false);
    check(!asLast, `truncation of ${f.path} is detected`);
    const second = new Uint8Array(Buffer.from(f.chunks[1], "hex"));
    const swapped = await crypto.decryptChunk(fileKey, 0, false, second).then(() => true, () => false);
    check(!swapped, `reordering of ${f.path} is detected`);
  }
}

const wrong = await crypto.importDirKey(crypto.b64urlEncode(new Uint8Array(32)));
const wrongName = await crypto
  .decryptName(await crypto.deriveNameKey(wrong), v.files[0].pathEnc)
  .then(() => true, () => false);
check(!wrongName, "a wrong link key cannot decrypt names");

process.env.CELOMEM_PUBLIC_KEY = v.publicKey;
const request = (signature: string, timestamp = v.signed.timestamp, path = "/api/celomem/admin/dirs/get") =>
  new Request(`https://files.example.com${path}`, {
    method: "POST",
    headers: { "x-celomem-timestamp": timestamp, "x-celomem-signature": signature },
    body: v.signed.body,
  });
const body = new TextEncoder().encode(v.signed.body);
check(auth.verifyAdminRequest(request(v.signed.signature), body).ok, "signature from the CLI verifies");
check(
  !auth.verifyAdminRequest(request(v.signed.signature, v.signed.timestamp, "/api/celomem/admin/dirs/delete"), body).ok,
  "signature does not transfer to another operation"
);
check(
  !auth.verifyAdminRequest(request(v.signed.signature), new TextEncoder().encode('{"name":"other"}')).ok,
  "signature does not transfer to another body"
);
check(
  !auth.verifyAdminRequest(request(v.signed.signature, String(Date.now() - 10 * 60_000)), body).ok,
  "old timestamps are rejected"
);

// The other direction (celomem ask): the browser encrypts, Python decrypts.
const askFragment = crypto.b64urlEncode(crypto.randomBytes(32));
const askKey = await crypto.importDirKey(askFragment);
const askName = await crypto.encryptName(await crypto.deriveNameKey(askKey), "Fotoğraflar/IMG 0001.jpg");
const askSalt = crypto.b64urlEncode(crypto.randomBytes(16));
const askFileKey = await crypto.deriveFileKey(askKey, askSalt);
const askPlain = [crypto.randomBytes(1000), crypto.randomBytes(333)];
const askChunks = await Promise.all(
  askPlain.map((p: Uint8Array<ArrayBuffer>, i: number) => crypto.encryptChunk(askFileKey, i, i === askPlain.length - 1, p))
);
console.log("ASK_VECTORS " + JSON.stringify({
  fragment: askFragment,
  pathEnc: askName,
  path: "Fotoğraflar/IMG 0001.jpg",
  contentSalt: askSalt,
  chunks: askChunks.map((c: Uint8Array) => Buffer.from(c).toString("hex")),
  sha256: createHash("sha256").update(Buffer.concat(askPlain)).digest("hex"),
}));

console.log(failures ? `${failures} failure(s)` : "all interop checks passed");
process.exit(failures ? 1 : 0);
