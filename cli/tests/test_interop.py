#!/usr/bin/env python3
"""Checks that the CLI and the server agree on the crypto.

Python (cli/celomem.py) encrypts paths and file chunks and signs a request;
Node runs the server's own lib/celomem/crypto.ts and lib/celomem/auth.ts to decrypt
and verify them. Needs Node 22.18+ (runs .ts files directly).

    python3 cli/tests/test_interop.py      (or: npm test)
"""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import celomem  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

SITE = HERE.parents[1]  # the repository root (lib/celomem/)


def main() -> int:
    key = Ed25519PrivateKey.generate()
    keys = celomem.DirKeys.for_dir(celomem.seed_of(key), celomem.b64u(os.urandom(16)))
    chunk = celomem.CHUNK_SIZE
    sizes = [0, 5, chunk, chunk + 1, 2 * chunk + 12345]
    paths = ["empty.txt", "a/b/ünïcode name.txt", "exact.bin", "plus-one.bin", "photos/2026/big.bin"]

    files = []
    for path, size in zip(paths, sizes):
        data = os.urandom(size)
        salt = os.urandom(16)
        cipher = keys.file_cipher(salt)
        count = max(1, -(-size // chunk))
        chunks = []
        for i in range(count):
            last = i == count - 1
            piece = data[i * chunk : (i + 1) * chunk]
            chunks.append(cipher.encrypt(celomem.chunk_nonce(i, last), piece, celomem.CHUNK_AAD).hex())
        files.append({
            "pathEnc": keys.encrypt_path(path),
            "contentSalt": celomem.b64u(salt),
            "chunks": chunks,
            "path": path,
            "sha256": hashlib.sha256(data).hexdigest(),
        })

    body = json.dumps({"name": "dirx"}).encode()
    timestamp = str(int(__import__("time").time() * 1000))
    message = f"celomem-v1\nPOST\n/api/celomem/admin/dirs/get\n{timestamp}\n{hashlib.sha256(body).hexdigest()}"
    vectors = {
        "fragment": keys.fragment,
        "files": files,
        "publicKey": celomem.public_key_b64(key),
        "signed": {
            "body": body.decode(),
            "timestamp": timestamp,
            "signature": __import__("base64").b64encode(key.sign(message.encode())).decode(),
        },
    }

    with tempfile.TemporaryDirectory() as tmp:
        vector_file = Path(tmp) / "vectors.json"
        vector_file.write_text(json.dumps(vectors))
        result = subprocess.run(
            ["node", str(HERE / "interop.mts"), str(vector_file), str(SITE)],
            capture_output=True,
            text=True,
        )
    lines = result.stdout.splitlines()
    print("\n".join(line for line in lines if not line.startswith("ASK_VECTORS ")))
    if result.returncode != 0:
        print(result.stderr, file=sys.stderr)
        return 1

    # celomem ask direction: what the browser encrypted, Python must decrypt.
    ask = json.loads(next(line for line in lines if line.startswith("ASK_VECTORS "))[12:])
    keys = celomem.DirKeys(celomem.unb64u(ask["fragment"]))
    path_ok = keys.decrypt_path(ask["pathEnc"]) == ask["path"]
    cipher = keys.file_cipher(celomem.unb64u(ask["contentSalt"]))
    plain = b"".join(
        cipher.decrypt(celomem.chunk_nonce(i, i == len(ask["chunks"]) - 1), bytes.fromhex(c), celomem.CHUNK_AAD)
        for i, c in enumerate(ask["chunks"])
    )
    content_ok = hashlib.sha256(plain).hexdigest() == ask["sha256"]
    print(f"{'ok  ' if path_ok else 'FAIL'} browser-encrypted name decrypts in Python")
    print(f"{'ok  ' if content_ok else 'FAIL'} browser-encrypted chunks decrypt in Python")
    return 0 if path_ok and content_ok else 1


if __name__ == "__main__":
    sys.exit(main())
