# celomem

Self-hosted, end-to-end encrypted file sharing. You share files from the
terminal and get a link; the recipient opens it in any browser and downloads.
Files and their names are encrypted on your computer before upload, and the key
travels in the link's `#fragment`, which browsers never send to a server. Your
server and your bucket only ever hold ciphertext.

```
$ celomem share contract contract.pdf annex.pdf --ttl 2 --expires 7d
Encrypting and uploading 2 files (1.2 MB) to contract/
  ✓ contract.pdf  1.1 MB
  ✓ annex.pdf  96.0 KB
Link t73fdc: 2 opens, 30 min access after opening
https://files.example.com/celomem/contract?token=t73fdcktuhw_aJavwlrHBA#oT01Bkkl…
```

- **Links you control:** how many people can open a link (`--ttl`), how long a
  visitor has to download (`--timeout`), when it expires, and revoking it.
  Link previews in chat apps don't use up opens.
- **An access log:** who opened what, when, from where (IP, city, device),
  and through which `?source=`.
- **Receiving files:** `celomem ask` prints an upload link (and QR code). Whatever
  someone uploads there is encrypted in their browser and lands in a folder on
  your computer.
- **Quickshare:** upload, send the link, and the files delete themselves after
  the download.
- **Your shares in the file manager** (`celomem mount`) or in an `sftp`-like
  shell (`celomem browse`).
- **Optional email:** a notification when someone opens your link, and
  `link send` to email a link.

## How it fits together

```
your computer                    your server (this repo)             your accounts
┌──────────────┐  signed API    ┌──────────────────────────┐        ┌──────────────────┐
│ celomem CLI  │ ─────────────▶ │ Next.js: share & upload  │ ─────▶ │ Supabase         │
│ (encrypts)   │                │ pages, API routes        │        │ (links, log)     │
└──────────────┘                └──────────────────────────┘ ─────▶ │ S3 bucket or     │
                                   ▲ browser decrypts               │ Vercel Blob      │
                 recipient ────────┘                                │ (ciphertext)     │
                                                                    └──────────────────┘
```

You run one server for yourself. It needs a free [Supabase](https://supabase.com)
project for metadata, and somewhere to keep the ciphertext: any S3-compatible
bucket (Cloudflare R2, Backblaze B2, Amazon S3, Filebase, MinIO…) or, on Vercel,
a Vercel Blob store. Only you, holding the private key, can create shares and
links; everyone else just opens links.

## Set up your server

You need Python 3.9+ on your computer, and about 15 minutes.

**1. Install the CLI**

```
pipx install celomem        # or: pip install --user celomem
```

**2. Create the database.** Make a free project at
[supabase.com/dashboard](https://supabase.com/dashboard). In its **SQL Editor**,
run [`supabase/migrations/20261205000000_celomem.sql`](supabase/migrations/20261205000000_celomem.sql).
(Or `supabase link` + `supabase db push` in a checkout of this repository.)

**3. Create a bucket.** For example a Cloudflare R2 bucket and an API token with
*Object Read & Write* on it. [docs/storage.md](docs/storage.md) has the steps
for each provider. Keep the bucket private; it is never accessed from a browser.

**4. Run the setup wizard**

```
celomem setup
```

It creates your key (`~/.celomem/id_ed25519`), asks for the Supabase URL and
secret key, your storage provider and its credentials, and optionally email.
It checks each one (it really writes, reads and deletes a test object in your
bucket) and writes everything to `celomem.env`.

**5. Deploy the server** with the variables from `celomem.env`:

- **Vercel:** [![Deploy with Vercel](https://vercel.com/button)](https://vercel.com/new/clone?repository-url=https%3A%2F%2Fgithub.com%2Fcelaltrk%2Fcelomem&project-name=celomem&repository-name=celomem)
  While importing, paste the contents of `celomem.env` into *Environment
  Variables* (it takes a whole `.env` file). Then add your domain under
  *Settings → Domains* if you want one, e.g. `files.example.com`.
- **Docker** (any server, behind an HTTPS reverse proxy such as Caddy):
  ```
  git clone https://github.com/celaltrk/celomem && cd celomem
  docker build -t celomem .
  docker run -d --restart unless-stopped --env-file celomem.env -p 127.0.0.1:3000:3000 celomem
  ```
  Have the proxy put the visitor's IP in `X-Real-IP`, and add
  `CELOMEM_IP_HEADER=x-real-ip` to `celomem.env`; otherwise the log shows every
  visitor as unknown (and every browser uses up an open). For Caddy:
  ```
  files.example.com {
      reverse_proxy 127.0.0.1:3000 {
          header_up X-Real-IP {remote_host}
      }
  }
  ```
  For nginx, `proxy_set_header X-Real-IP $remote_addr;`. Set
  `CELOMEM_IP_HEADER` only if the proxy overwrites that header on every request;
  otherwise visitors could pick their own IP.
- **Node** (20.9+): `npm ci && npm run build && npm start`, with the variables
  in the environment.

Opening the server's address in a browser shows a checklist until everything
is configured.

**6. Connect your computer**

```
celomem connect https://files.example.com
```

It checks the key, the database and a storage round trip, and remembers the
server. `celomem status` runs the same checks again at any time.

**On another computer:** install the CLI, copy `~/.celomem/id_ed25519` there
(keep it mode 600), and run `celomem connect` with the same address.

## Using it

```
celomem share cv cv.pdf letter.pdf      # a link for the share cv/ (created with the files if new)
celomem quickshare report.pdf           # upload + link; deletes itself after the download
celomem ask ~/Downloads/from-phone      # an upload link + QR code for someone to send you files
celomem link cv                         # the share's links: opens, window, source, status
celomem link cv add --ttl 5 --expires 30d --source linkedin
celomem link cv revoke t73fdc
celomem log cv                          # who opened and downloaded what
celomem browse                          # cd, ls, put, get, rm, mv, link… (Tab completes)
celomem mount                           # your shares in the file manager (Linux, WebDAV)
```

The full command reference is in [cli/README.md](cli/README.md).
`celomem completion bash --install` sets up Tab completion.

## Configuration

Every setting is an environment variable on the server; `celomem setup` writes
them, and [.env.example](.env.example) explains each one.

| Variable | |
| --- | --- |
| `CELOMEM_PUBLIC_KEY` | Required. `celomem pubkey` |
| `SUPABASE_URL`, `SUPABASE_SECRET_KEY` | Required. The secret (service_role) key, never the publishable one |
| `CELOMEM_STORAGE` | `s3` or `vercel` (optional: picked from what's configured) |
| `CELOMEM_S3_ENDPOINT`, `_REGION`, `_BUCKET`, `_KEY`, `_SECRET` | For an S3-compatible bucket |
| `BLOB_READ_WRITE_TOKEN` | For Vercel Blob; set by Vercel when you connect a store |
| `RESEND_API_KEY`, `CELOMEM_OWNER_EMAIL`, `CELOMEM_OWNER_NAME`, `CELOMEM_EMAIL_FROM` | Optional email via [Resend](https://resend.com) |
| `CELOMEM_TIMEZONE` | Time zone for times in emails, e.g. `Europe/Berlin` (default UTC) |
| `CELOMEM_IP_HEADER` | Behind your own proxy: the header it puts the visitor's IP in, e.g. `x-real-ip`. Not needed on Vercel |

On Vercel, put the functions in the region closest to your Supabase project
(*Settings → Functions*); every request talks to the database.

## Security

- The server stores only ciphertext and encrypted file names. It can see share
  names (they're in the URL), file sizes, timestamps, and visitor metadata.
- The link's `#key` part never reaches the server. Anyone with the full link
  (within its limits) can read the files, so share links like you would share
  the files.
- Admin requests are signed with your Ed25519 key; the server only knows the
  public key. A leaked database or bucket doesn't let anyone read files.
- But whoever controls the server (or its database key) can do a lot short of
  decrypting stored files: delete files, add or extend link tokens, read the
  access log, and, most importantly, serve visitors altered JavaScript that sends
  the key away. Run it on infrastructure you trust.
- `~/.celomem/id_ed25519` derives every share's key: if it leaks, all your
  shares can be decrypted. Revoking a link stops the server from serving it,
  but every link of a share has the same key, so to cut someone off for good,
  put the files in a new share.
- The full link, key included, stays in the visitor's browser history. Use
  `--timeout` and `--expires` for anything sensitive.
- Visitors' IP addresses, approximate location and browser are logged for the
  owner. Location needs Vercel's (or Cloudflare's, country only) headers.

Details and the full threat model: [docs/protocol.md](docs/protocol.md#threat-model).
Please report vulnerabilities privately through GitHub's *Report a
vulnerability* (Security tab) rather than in an issue.

## Limits

- Every 4 MiB chunk is one request through the server, in both directions
  (Vercel caps request bodies at 4.5 MB). Fine for documents and photos; slow
  for many gigabytes.
- "Download all" builds a ZIP in the browser, up to 4 GB.
- `celomem mount` uses GVFS (GNOME Files and friends on Linux).

## Development

```
npm install
cp .env.example .env.local     # fill in, or use the file from `celomem setup`
npm run dev                    # http://localhost:3000
npm run typecheck && npm run lint
npm test                       # Python ↔ TypeScript crypto interop (needs Node 22.18+)
python3 cli/celomem.py --help  # the CLI, straight from the checkout
```

```
app/celomem/[dir]/page.tsx           share page (403 via app/forbidden.tsx)
app/celomem/upload/[token]/page.tsx  upload page for `celomem ask`
app/api/celomem/admin/[...op]        signed admin API (CLI only)
app/api/celomem/open, chunk          open a link, stream encrypted chunks
app/api/celomem/ask/[op]             uploads from the upload page
app/api/celomem/health               what's configured (public, no secrets)
components/celomem/                  share view (tree, downloads, ZIP), upload form
lib/celomem/                         config, crypto, storage, database helpers, admin API
supabase/migrations/                 the database schema
cli/celomem.py                       the CLI (one file; needs `cryptography`)
```

## License

[MIT](LICENSE)
