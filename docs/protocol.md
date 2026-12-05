# Protocol

How celomem encrypts, authenticates and controls access. The CLI
(`cli/celomem.py`) and the browser code (`lib/celomem/crypto.ts`) implement the
same scheme; `npm test` checks that they agree.

## Authentication

Every admin request (`/api/celomem/admin/*`) is signed with the owner's Ed25519
key. The signed message is

```
celomem-v1\n<METHOD>\n<path>\n<unix ms>\n<sha256 hex of body>
```

sent in `X-Celomem-Timestamp` and `X-Celomem-Signature`. The server accepts a
timestamp within 5 minutes and verifies the signature with `CELOMEM_PUBLIC_KEY`.
The path has no query string; all input is in the body. Requests without both
headers are refused before the body is read, and bodies are capped at one chunk.

There is no nonce: someone who records a signed request (which needs TLS to be
broken, or access to the server's request logs) can replay that exact request
within the 5 minutes. They can't change it or sign anything else.

## Keys

All derived from the owner's Ed25519 seed with HKDF-SHA256:

```
dir key  = HKDF(seed,    salt = dir.key_salt (random, per share), info "celomem/v1/dir")
name key = HKDF(dir key, salt "celomem/v1",       info "celomem/v1/name")
mac key  = HKDF(dir key, salt "celomem/v1",       info "celomem/v1/path-mac")
file key = HKDF(dir key, salt file.content_salt,  info "celomem/v1/file")
```

The dir key (base64url) is the link's `#fragment`. Every link of a share
carries the same key; tokens are what limit access. For `celomem ask`, the key
is 32 random bytes, used once.

## Encryption

AES-256-GCM throughout.

- **Paths:** `nonce(12) ‖ ciphertext`, AAD `celomem/v1/name`. The server also
  stores HMAC-SHA256(mac key, path), so it can keep paths unique without seeing
  them.
- **Contents:** 4 MiB chunks. Chunk *i* uses the STREAM nonce
  `0^7 ‖ be32(i) ‖ last-flag` with AAD `celomem/v1/chunk`, so chunks can't be
  reordered, dropped or truncated. Every upload gets a fresh `content_salt`, so
  a key/nonce pair is never reused.
- **Link tokens:** the CLI makes each token. The server keeps its SHA-256 (to
  check visits) and, for `link show`, the token encrypted with the name key, AAD
  `celomem/v1/token`. Without the dir key the server can't read it.

## Storage

Ciphertext chunks live at `celomem/<share id>/<file id>/<chunk>`. Shares and
folders are pseudo: a share is a database row and a prefix, and a folder is part
of an encrypted path. Bucket URLs never reach the browser;
`/api/celomem/chunk` checks the visitor's session and streams each chunk.

**What the server can see:** share names (they're in the URL), file sizes,
chunk counts, timestamps, and visitor metadata. **Not:** file names, folder
names, or contents.

## How a link is used up

- Loading the page only *checks* the link. A use is consumed by the page's
  JavaScript (`POST /api/celomem/open`), so link previews (Slack, WhatsApp,
  LinkedIn, iMessage…) and crawlers don't burn one-time links. Known bots and
  headless browsers are refused outright.
- Opening binds a session to that browser (an HttpOnly cookie) and that IP, for
  `--timeout` from the moment it was opened (not sliding).
- Refreshing, or opening the link in a second browser **on the same IP**,
  rejoins that session and consumes nothing (`--no-ip-reuse` turns that off). A
  different IP consumes a new use. When no uses are left, the page is
  **403 Forbidden**.
- The IP comes only from a header that the host sets: `x-real-ip` on Vercel,
  otherwise the one named by `CELOMEM_IP_HEADER` (for `X-Forwarded-For`, its
  last entry). Anything else could come from the visitor. Without one, every IP
  is "unknown", and every new browser consumes a use.
- When the window ends, downloads return 403 and the page says access ended.
  Opening the link again afterwards consumes a new use, if any are left.
- Access ends at the earliest of: the visitor's window, the link's expiry, and
  (for a quickshare) the share's deletion.
- A link without its `#key` shows "incomplete" and consumes nothing.

Every attempt is logged in `celomem_access_log` with IP, location (when the
host provides it), timezone, language, user agent, referrer and `source`:
`open`, `resume`, `download` (per file), `denied` (with the reason: `invalid`,
`exhausted`, `revoked`, `link_expired`, `bot`, `session_expired`,
`no_session`), plus `notify` and `send` for emails. The log survives deleting a
share. Denied attempts on shares that don't exist aren't logged, and the rest
are capped per IP and per minute, so nobody can fill your database from
outside. Text from the request (source, user agent…) is stripped of control
characters before it is stored, and the CLI strips them again before printing.

## Receiving files (`celomem ask`)

- `celomem ask` creates an ask and keeps sending heartbeats. The upload page
  only accepts files while they arrive; if the CLI is killed, the link stops
  working within 20 seconds.
- The first browser to open the link claims it (cookie, plus same-IP reuse);
  others get 403.
- The visitor's browser encrypts every file with the key from the `#fragment`;
  the server only relays ciphertext. The CLI downloads and decrypts each file as
  it arrives, staging them in a hidden folder until the end, and never
  overwrites existing files.
- When it ends (done, Ctrl-C, SIGTERM), the link closes and the uploaded
  ciphertext is deleted.

## Quickshare

A quickshare is deleted `--timeout` after its first download starts (the
visitor's window, so a failed download can be retried), or when its link
expires (7 days by default) if nobody downloads it. The API routes delete due
shares as they serve requests, at most once a minute, so no cron job is needed.

## Threat model

What celomem protects, and what it doesn't.

- **The server and the bucket** never see the dir key, so they can't read file
  names or contents. But the server serves the JavaScript that decrypts in the
  visitor's browser. Whoever runs or takes over the server (or its host) could
  serve a page that sends the key away, the next time someone opens a link.
  End-to-end encryption protects stored data from a breach of the bucket or the
  database, not visitors from the server operator.
- **The database key** (`SUPABASE_SECRET_KEY`): with it, someone can add link
  tokens, extend or delete links, delete files and read the access log. They
  still can't decrypt anything, and any link they create lacks the `#key`.
- **Your private key** (`~/.celomem/id_ed25519`) derives every share's key. If
  it leaks, every share, past and future, can be decrypted by anyone who also
  gets the ciphertext, and they can sign admin requests. Make a new key, set
  the new public key on the server, and re-upload what you still share.
- **Revoking a link** stops the server from serving the ciphertext through it.
  Every link of a share carries the same key, so someone who already had a link
  and copied the ciphertext can still decrypt it, as could anyone holding
  another link. To really cut someone off, put the files in a new share.
- **File names aren't bound to contents.** Names and contents are encrypted
  separately; someone with write access to the database could swap two files'
  names within a share. They can't forge or change either one.
- **Browser history:** the whole link, `#key` included, stays in the visitor's
  history and may sync to their other devices. Use short `--timeout` and
  `--expires` for sensitive files.
- **`celomem mount`** serves WebDAV on the loopback address (127.0.0.1 or ::1) without a password. It only
  answers requests addressed to `localhost`, `celomem.localhost`, `127.0.0.1` or
  `[::1]`, so a web page can't reach it through DNS rebinding; other programs
  running as any user on the same computer can.
