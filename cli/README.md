# celomem

End-to-end encrypted file sharing through **your own server**. This package is
the command-line client; the server (share pages and API, deployable to Vercel
or with Docker) is in the same repository:
**https://github.com/celaltrk/celomem**.

```
$ celomem share contract contract.pdf annex.pdf --ttl 2
Encrypting and uploading 2 files (1.2 MB) to contract/
  ✓ contract.pdf  1.1 MB
  ✓ annex.pdf  96.0 KB
Link t73fdc: 2 opens, 30 min access after opening
https://files.example.com/celomem/contract?token=t73fdcktuhw_aJavwlrHBA#oT01Bkkl…
```

Files and their names are encrypted on your computer (AES-256-GCM) before they
are uploaded. The key is in the link's `#fragment`, which browsers never send to
the server; recipients decrypt in the browser.

## Install

```
pipx install celomem        # or: pip install --user celomem
```

Python 3.9+ and the `cryptography` package (installed with it).

## Start

**New server:** `celomem setup` walks you through the database, the storage
bucket and email, checks each, and writes the server's environment file. The
[repository's README](https://github.com/celaltrk/celomem#set-up-your-server)
has the whole procedure. Then connect:

```
celomem connect https://files.example.com
```

**Another computer:** install, copy `~/.celomem/id_ed25519` from your first
computer (keep it mode 600), and run `celomem connect` with the same address.
Any computer with that file can manage all your shares.

## Commands

**Sharing and links**

| Command | What it does |
| --- | --- |
| `celomem share SHARE [FILE…]` | A new link for a share. Creates the share first (empty or with the files) if it doesn't exist; files given for an existing share are added (`-f` replaces existing ones) |
| `celomem create SHARE FILE…` | Creates a share with files and prints a link; refuses a share that already exists |
| `celomem quickshare FILE…` | Upload and link in one step, into a new share with a random name. **It deletes itself** `--timeout` after the first download starts, or when the link expires (default 7 days) if nobody downloads it. `--dir SHARE[/SUB]` adds to that share instead (which is never deleted) |
| `celomem ask [FOLDER]` | The reverse: prints an upload link (and QR code). Whatever someone uploads there is encrypted in their browser and saved into `FOLDER`. Works until the command ends |
| `celomem link SHARE` | Every link: uses, window, source, status, expiry, last opened (`link SHARE ls --json`) |
| `celomem link SHARE add` | A new link (+ QR), with the link options below |
| `celomem link SHARE edit LINK… \| --all` | `--ttl N` (total opens, counting used ones), `--expires 30d` or `never`, `--timeout 2h` (for visitors opening it from now on) |
| `celomem link SHARE revoke LINK… \| --all` | Turns links off now (also ends open sessions); they stay listed |
| `celomem link SHARE delete LINK… \| --all` | Removes links completely; their entries in `log` stay |
| `celomem link SHARE show LINK` | Shows a link again, with its QR code |
| `celomem link SHARE send LINK --to EMAIL [-m TEXT]` | Emails the link (needs email on the server). `--to` again for more people |
| `celomem toggle-notify SHARE` | An email to you for every new visitor of the share's links (`--on`/`--off`) |
| `celomem log [SHARE] [-n 50]` | Access log: time, event, IP, location, `source`, device, file |

**Files**

- `celomem browse [SHARE]`: an `sftp`-like shell: `cd`, `ls`, `tree`, `mkdir`,
  `open`, `get`, `put`, `rm`, `mv`, plus `lcd`/`lls` for the local side. Inside
  a share also `link …`, `notify` and `log`. Tab completes everywhere; `help`.
- `celomem mount`: your shares as a folder in the file manager (Linux, GVFS),
  until Ctrl-C. Each share is a folder, and a new folder there is a new share.
  Copy in, open, rename, move and delete as usual.

**Server and key**

| Command | What it does |
| --- | --- |
| `celomem setup` | Configures a new server and writes `celomem.env` |
| `celomem connect URL` | Checks the server and makes it the default |
| `celomem status` | Checks the key, database, a storage round trip and email |
| `celomem keygen` / `pubkey` | Creates the key / prints the public key for `CELOMEM_PUBLIC_KEY` |
| `celomem migrate-storage` | Moves files from Vercel Blob to an S3 bucket, keeping every link |
| `celomem completion bash --install` | Tab completion for bash |

### Link options (`share`, `create`, `quickshare`, `link add`)

| Flag | Default | Meaning |
| --- | --- | --- |
| `--ttl N` | 1 | How many visitors can open the link |
| `--timeout 2h` | 30 min | How long a visitor can download after opening it: minutes, or `90m`, `12h`, `30d`, `2w` (at most 366 days) |
| `--source TEXT` | none | Adds `&source=TEXT` to the link, recorded with each visit |
| `--expires 7d` | never | The link stops working after this long, even if unused |
| `--no-ip-reuse` | off | Every browser uses up an open, even several on the same IP |

Link previews (Slack, WhatsApp, iMessage…) don't use up opens. Refreshing, or
opening the link in a second browser on the same IP, doesn't either.

Every command that prints a link also prints a QR code, to stderr, so
`celomem quickshare a.pdf | pbcopy` copies just the link. `--no-qr` turns it off.

The server comes from `--server URL`, else `$CELOMEM_SERVER`, else
`~/.celomem/config.json` (which `connect` writes). `$CELOMEM_HOME` moves
`~/.celomem`.

## License

MIT
