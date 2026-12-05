#!/usr/bin/env python3
"""celomem: end-to-end encrypted file sharing through your own server.

  celomem setup                                configure a new server (key, database, storage, email)
  celomem connect https://files.example.com    use this computer with your server
  celomem share cv cv.pdf letter.pdf          a link for share cv/ (created with the files if new)
  celomem create cv cv.pdf --ttl 5             new share + files + link (fails if cv/ exists)
  celomem quickshare report.pdf                upload + link in one step; deletes itself after the download
  celomem ask [folder]                         link + QR for someone to upload files to you
  celomem browse [share]                       explore your shares: cd, ls, put, get, rm, mv, link …
  celomem mount                                your shares as a folder in the file manager
  celomem link cv [ls|add|edit|revoke|delete|show|send]  a share's links
  celomem toggle-notify cv · log [cv] · keygen · pubkey · status · migrate-storage

Files and their paths are encrypted here, before upload (AES-256-GCM). The
server stores ciphertext only. The decryption key travels in the link's
#fragment, which browsers never send to the server. Requests to the server are
signed with the Ed25519 key in ~/.celomem/id_ed25519; the server only holds the
public key. Protocol: https://github.com/celaltrk/celomem/blob/main/docs/protocol.md
"""

from __future__ import annotations

import argparse
import base64
import email.utils
import getpass
import hashlib
import hmac as std_hmac
import http.client
import json
import math
import mimetypes
import os
import re
import secrets
import shlex
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
from concurrent.futures import FIRST_EXCEPTION, ThreadPoolExecutor, wait
from dataclasses import dataclass
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, unquote, urlencode, urlsplit
from urllib.request import Request, urlopen
from xml.sax.saxutils import escape as xml_escape

try:
    from cryptography.hazmat.primitives import hashes, hmac, serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
except ImportError:  # pragma: no cover
    sys.exit(
        "celomem needs the Python 'cryptography' package.\n"
        "  Debian/Ubuntu: sudo apt install python3-cryptography\n"
        "  otherwise:     python3 -m pip install cryptography"
    )

VERSION = "1.0.1"
REPO_URL = "https://github.com/celaltrk/celomem"
SCHEMA_FILE = "supabase/migrations/20261205000000_celomem.sql"
HOME = Path(os.environ.get("CELOMEM_HOME") or Path.home() / ".celomem")
KEY_FILE = HOME / "id_ed25519"
CONFIG_FILE = HOME / "config.json"
CACHE_DIR = HOME / "cache"  # decrypted listings for tab completion (60 s)
CACHE_SECONDS = 60
DOWNLOAD_PARALLEL = 6  # chunks in flight when downloading (open, ask)

CHUNK_SIZE = 4 * 1024 * 1024  # plaintext per chunk; +16 bytes tag stays under Vercel's 4.5 MB request limit
TAG_BYTES = 16
DIR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

# Link limits, the same as createToken in the server's lib/celomem/admin.ts. Checked before
# anything is uploaded, so a bad value can't make an upload fail at the end.
MAX_TTL = 1_000_000
MAX_TIMEOUT_MINUTES = 366 * 24 * 60
MIN_EXPIRES_SECONDS = 60
MAX_EXPIRES_SECONDS = 366 * 24 * 3600

SUBKEY_SALT = b"celomem/v1"
NAME_AAD = b"celomem/v1/name"
CHUNK_AAD = b"celomem/v1/chunk"
TOKEN_AAD = b"celomem/v1/token"


class CelomemError(Exception):
    """A user-facing error: printed without a traceback."""


def err(message: str) -> None:
    print(message, file=sys.stderr)


# ------------------------------------------------------------------ crypto


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def hkdf(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


def chunk_nonce(index: int, last: bool) -> bytes:
    """STREAM nonce: binds a chunk to its position and marks the final chunk."""
    return bytes(7) + index.to_bytes(4, "big") + (b"\x01" if last else b"\x00")


class DirKeys:
    """Keys of one shared directory (or one `ask`), from a 32-byte key.

    dir key  = HKDF(owner seed, salt=key_salt, info="celomem/v1/dir")  -> link #fragment
               (for an ask: 32 random bytes, used once)
    name key = HKDF(dir key, salt="celomem/v1", info="celomem/v1/name")
    mac key  = HKDF(dir key, salt="celomem/v1", info="celomem/v1/path-mac")
    file key = HKDF(dir key, salt=content_salt, info="celomem/v1/file")
    """

    @classmethod
    def for_dir(cls, seed: bytes, key_salt: str) -> "DirKeys":
        return cls(hkdf(seed, unb64u(key_salt), b"celomem/v1/dir"))

    def __init__(self, raw: bytes):
        self.raw = raw
        self._names = AESGCM(hkdf(self.raw, SUBKEY_SALT, b"celomem/v1/name"))
        self._mac_key = hkdf(self.raw, SUBKEY_SALT, b"celomem/v1/path-mac")

    @property
    def fragment(self) -> str:
        return b64u(self.raw)

    def encrypt_path(self, path: str) -> str:
        nonce = os.urandom(12)
        return b64u(nonce + self._names.encrypt(nonce, path.encode(), NAME_AAD))

    def decrypt_path(self, encrypted: str) -> str | None:
        try:
            data = unb64u(encrypted)
            return self._names.decrypt(data[:12], data[12:], NAME_AAD).decode()
        except Exception:
            return None

    def encrypt_token(self, token: str) -> str:
        """A link's token, encrypted for the server to keep (only this key reads it back)."""
        nonce = os.urandom(12)
        return b64u(nonce + self._names.encrypt(nonce, token.encode(), TOKEN_AAD))

    def decrypt_token(self, encrypted: str) -> str | None:
        try:
            data = unb64u(encrypted)
            return self._names.decrypt(data[:12], data[12:], TOKEN_AAD).decode()
        except Exception:
            return None

    def path_mac(self, path: str) -> str:
        mac = hmac.HMAC(self._mac_key, hashes.SHA256())
        mac.update(path.encode())
        return b64u(mac.finalize())

    def file_cipher(self, content_salt: bytes) -> AESGCM:
        return AESGCM(hkdf(self.raw, content_salt, b"celomem/v1/file"))


# -------------------------------------------------------------- key, config


def load_key() -> Ed25519PrivateKey:
    if not KEY_FILE.exists():
        raise CelomemError(
            f"No private key at {KEY_FILE}.\n"
            "Setting up a server? Run `celomem setup`. Otherwise copy that file here from the\n"
            "computer you set celomem up on (keep mode 600)."
        )
    if KEY_FILE.stat().st_mode & 0o077:
        err(f"warning: {KEY_FILE} is readable by other users; run: chmod 600 {KEY_FILE}")
    key = serialization.load_pem_private_key(KEY_FILE.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise CelomemError(f"{KEY_FILE} is not an Ed25519 key")
    return key


def seed_of(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )


def public_key_b64(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


def load_config() -> dict:
    try:
        return json.loads(CONFIG_FILE.read_text())
    except (OSError, ValueError):
        return {}


def normalize_server(url: str) -> str:
    url = url.strip()
    if "://" not in url:
        url = ("http://" if url.startswith(("localhost", "127.0.0.1")) else "https://") + url
    return url.rstrip("/")


def server_url(flag: str | None) -> str:
    url = flag or os.environ.get("CELOMEM_SERVER") or load_config().get("server")
    if not url:
        raise CelomemError(
            "No server yet. Connect this computer to yours with: celomem connect https://your-server\n"
            "(Setting one up? Start with: celomem setup)"
        )
    return normalize_server(url)


def save_config(**changes) -> None:
    HOME.mkdir(mode=0o700, parents=True, exist_ok=True)
    config = {**load_config(), **changes}
    tmp = CONFIG_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(config, indent=2) + "\n")
    os.replace(tmp, CONFIG_FILE)


# --------------------------------------------------------------------- HTTP


class ApiError(CelomemError):
    def __init__(self, status: int, message: str):
        super().__init__(message if status == 0 else f"server error {status}: {message}")
        self.status = status


RETRY_STATUS = {429, 500, 502, 504}


class Api:
    """Signed requests to /api/celomem/admin/*. One keep-alive connection per thread."""

    def __init__(self, server: str, key: Ed25519PrivateKey, timeout: float = 120):
        parts = urlsplit(server)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise CelomemError(f"bad server URL: {server}")
        self.server = server
        self.https = parts.scheme == "https"
        self.host = parts.hostname
        self.port = parts.port
        self.base_path = parts.path.rstrip("/")
        self.key = key
        self.ssl = ssl.create_default_context() if self.https else None
        self.local = threading.local()
        self.timeout = timeout

    def _connection(self) -> http.client.HTTPConnection:
        conn = getattr(self.local, "conn", None)
        if conn is None:
            if self.https:
                conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=self.ssl)
            else:
                conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
            self.local.conn = conn
        return conn

    def _drop_connection(self) -> None:
        conn = getattr(self.local, "conn", None)
        if conn is not None:
            conn.close()
        self.local.conn = None

    def request(self, method, op, body=b"", content_type="application/json", progress=None, retries=3, raw=False):
        path = f"{self.base_path}/api/celomem/admin/{op}"
        body_hash = hashlib.sha256(body).hexdigest()
        for attempt in range(retries + 1):
            timestamp = str(int(time.time() * 1000))
            message = f"celomem-v1\n{method}\n{path}\n{timestamp}\n{body_hash}".encode()
            signature = base64.b64encode(self.key.sign(message)).decode()
            sent = 0
            try:
                conn = self._connection()
                conn.putrequest(method, path, skip_accept_encoding=True)
                conn.putheader("Content-Type", content_type)
                conn.putheader("Content-Length", str(len(body)))
                conn.putheader("User-Agent", f"celomem/{VERSION}")
                conn.putheader("X-Celomem-Timestamp", timestamp)
                conn.putheader("X-Celomem-Signature", signature)
                conn.endheaders()
                view = memoryview(body)
                for start in range(0, len(body), 64 * 1024):
                    piece = view[start : start + 64 * 1024]
                    conn.send(piece)
                    sent += len(piece)
                    if progress:
                        progress(len(piece))
                response = conn.getresponse()
                data = response.read()
                status = response.status
                location = response.getheader("Location")
            except (OSError, http.client.HTTPException) as exc:
                self._drop_connection()
                if progress and sent:
                    progress(-sent)
                if attempt < retries:
                    time.sleep(1.5 * (attempt + 1))
                    continue
                raise ApiError(0, f"cannot reach {self.server}: {exc}") from exc

            if status in RETRY_STATUS and attempt < retries:
                if progress and sent:
                    progress(-sent)
                time.sleep(1.5 * (attempt + 1))
                continue
            if raw and status < 300:
                return data
            if 300 <= status < 400:
                raise ApiError(status, f"redirected to {location}; pass that origin with --server")
            try:
                payload = json.loads(data) if data else {}
            except ValueError:
                payload = {"error": data[:300].decode(errors="replace").strip() or "no details"}
            if status >= 400:
                raise ApiError(status, payload.get("error") or "request failed")
            return payload
        raise AssertionError("unreachable")

    def call(self, op: str, **fields):
        return self.request("POST", op, json.dumps(fields).encode())


# --------------------------------------------------------------- formatting


def human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    text = value.replace("Z", "+00:00")
    match = re.match(r"^(.*?T\d\d:\d\d:\d\d)(\.\d+)?(.*)$", text)
    if match:  # Python < 3.11 only parses 3 or 6 fractional digits
        fraction = (match.group(2) or ".0")[1:7].ljust(6, "0")
        text = f"{match.group(1)}.{fraction}{match.group(3)}"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def when(value: str | None) -> str:
    parsed = parse_time(value)
    return parsed.astimezone().strftime("%Y-%m-%d %H:%M") if parsed else "-"


_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def clean(text) -> str:
    """Text from the server or a visitor, without control characters: no terminal escape codes."""
    return _CONTROL_RE.sub("?", str(text))


def table(rows: list[list[str]], headers: list[str]) -> None:
    rows = [[clean(c) for c in row] for row in rows]
    widths = [max(len(str(r[i])) for r in [headers, *rows]) for i in range(len(headers))]
    line = lambda r: "  ".join(str(c).ljust(w) for c, w in zip(r, widths)).rstrip()  # noqa: E731
    print(line(headers))
    for row in rows:
        print(line(row))


def device(user_agent: str | None) -> str:
    ua = user_agent or ""
    browser = next(
        (name for token, name in [("Edg/", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"),
                                  ("Chrome/", "Chrome"), ("Safari/", "Safari")] if token in ua),
        ua.split("/")[0][:20] or "?",
    )
    system = next(
        (name for token, name in [("iPhone", "iOS"), ("iPad", "iPadOS"), ("Android", "Android"),
                                  ("Windows", "Windows"), ("Mac OS X", "macOS"), ("Linux", "Linux")] if token in ua),
        "",
    )
    return f"{browser} on {system}" if system else browser


def parse_duration(text: str) -> int:
    match = re.fullmatch(r"(\d+)\s*([smhdw]?)", text.strip().lower())
    if not match:
        raise argparse.ArgumentTypeError("use e.g. 90m, 12h, 7d or 2w")
    value, unit = int(match.group(1)), match.group(2) or "m"
    return value * {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[unit]


def parse_minutes(text: str) -> int:
    """A link's --timeout: plain minutes (40000) or a duration (90m, 12h, 30d, 2w),
    in whole minutes, rounded up."""
    return math.ceil(parse_duration(text) / 60)


def span(minutes: int, short: bool = False) -> str:
    """30 min, 2 h, 27.8 days (or 30m, 2h, 27.8d)."""
    if minutes < 60:
        value, long_unit, short_unit = minutes, " min", "m"
    elif minutes < 2 * 1440:
        value, long_unit, short_unit = minutes / 60, " h", "h"
    else:
        value, long_unit, short_unit = minutes / 1440, " days", "d"
    text = f"{value:.1f}".rstrip("0").rstrip(".")
    return text + (short_unit if short else long_unit)


def days(seconds: float) -> str:
    """400 days, 416.7 days: for messages about long durations."""
    return f"{seconds / 86400:,.1f}".rstrip("0").rstrip(".") + " days"


class Progress:
    """Live upload progress on stderr: bar, percentage, speed and ETA."""

    def __init__(self, total: int, quiet: bool = False):
        self.quiet = quiet
        self.total = max(total, 1)
        self.done = 0
        self.start = time.monotonic()
        self.lock = threading.Lock()
        self.tty = sys.stderr.isatty()
        self.last_draw = 0.0
        self.last_decile = -1

    def add(self, n: int) -> None:
        with self.lock:
            self.done += n
            self._draw()

    def note(self, text: str) -> None:
        if self.quiet:
            return
        with self.lock:
            if self.tty:
                sys.stderr.write("\r\x1b[K")
            sys.stderr.write(text + "\n")
            self._draw(force=True)

    def _draw(self, force: bool = False) -> None:
        if self.quiet:
            return
        now = time.monotonic()
        percent = min(100.0, 100.0 * self.done / self.total)
        if not self.tty:
            decile = int(percent // 10)
            if decile != self.last_decile:
                self.last_decile = decile
                sys.stderr.write(f"  {percent:5.1f}%\n")
            return
        if not force and now - self.last_draw < 0.08:
            return
        self.last_draw = now
        elapsed = max(now - self.start, 1e-6)
        speed = self.done / elapsed
        eta = (self.total - self.done) / speed if speed > 0 else 0
        if self.done >= self.total:
            eta_text = "0:00"
        elif speed <= 0 or self.done == 0:
            eta_text = "--:--"
        else:
            eta_text = f"{int(eta // 60)}:{int(eta % 60):02d}"
        width = 26
        filled = int(width * percent / 100)
        bar = "█" * filled + "░" * (width - filled)
        sys.stderr.write(
            f"\r\x1b[K  {bar} {percent:5.1f}%  {human(self.done)} / {human(self.total)}"
            f"  {human(speed)}/s  ETA {eta_text}"
        )
        sys.stderr.flush()

    def finish(self) -> None:
        with self.lock:
            self._draw(force=True)
            if self.tty:
                sys.stderr.write("\n")
            sys.stderr.flush()


# ----------------------------------------------------------------- QR code
# A small QR encoder (byte mode, versions 1-40, automatic error-correction level
# and mask), following ISO/IEC 18004 as laid out in Nayuki's reference
# implementation. Built in so celomem needs nothing beyond `cryptography`.

_QR_ECC_PER_BLOCK = {
    "L": (0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),
    "M": (0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28),
    "Q": (0, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),
    "H": (0, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),
}
_QR_BLOCKS = {
    "L": (0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25),
    "M": (0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49),
    "Q": (0, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68),
    "H": (0, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81),
}
_QR_FORMAT_ECL = {"L": 1, "M": 0, "Q": 3, "H": 2}
_QR_MASKS = (
    lambda x, y: (x + y) % 2 == 0,
    lambda x, y: y % 2 == 0,
    lambda x, y: x % 3 == 0,
    lambda x, y: (x + y) % 3 == 0,
    lambda x, y: (x // 3 + y // 2) % 2 == 0,
    lambda x, y: x * y % 2 + x * y % 3 == 0,
    lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0,
    lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0,
)


def _qr_raw_modules(ver: int) -> int:
    result = (16 * ver + 128) * ver + 64
    if ver >= 2:
        align = ver // 7 + 2
        result -= (25 * align - 10) * align - 55
        if ver >= 7:
            result -= 36
    return result


def _qr_data_bits(ver: int, ecl: str) -> int:
    return (_qr_raw_modules(ver) // 8 - _QR_ECC_PER_BLOCK[ecl][ver] * _QR_BLOCKS[ecl][ver]) * 8


def _gf_mul(x: int, y: int) -> int:
    z = 0
    for i in reversed(range(8)):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z


def _rs_divisor(degree: int) -> list[int]:
    result = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            result[j] = _gf_mul(result[j], root)
            if j + 1 < degree:
                result[j] ^= result[j + 1]
        root = _gf_mul(root, 0x02)
    return result


def _rs_remainder(data: list[int], divisor: list[int]) -> list[int]:
    result = [0] * len(divisor)
    for byte in data:
        factor = byte ^ result.pop(0)
        result.append(0)
        for i, coef in enumerate(divisor):
            result[i] ^= _gf_mul(coef, factor)
    return result


def _qr_penalty(m: list[list[bool]]) -> int:
    size = len(m)
    score = 0
    for line in m + [list(col) for col in zip(*m)]:
        run = 1
        for i in range(1, size + 1):
            if i < size and line[i] == line[i - 1]:
                run += 1
                continue
            if run >= 5:
                score += run - 2
            run = 1
        text = "".join("1" if v else "0" for v in line)
        score += 40 * (text.count("10111010000") + text.count("00001011101"))
    for y in range(size - 1):
        for x in range(size - 1):
            if m[y][x] == m[y][x + 1] == m[y + 1][x] == m[y + 1][x + 1]:
                score += 3
    dark = sum(map(sum, m))
    total = size * size
    return score + 10 * (abs(dark * 20 - total * 10) // total)


def qr_matrix(text: str) -> list[list[bool]]:
    """QR code for `text` as rows of modules (True = dark)."""
    data = text.encode()
    for ver in range(1, 41):
        needed = 4 + (8 if ver < 10 else 16) + 8 * len(data)
        if needed <= _qr_data_bits(ver, "L"):
            break
    else:
        raise ValueError("text too long for a QR code")
    # Smallest version first, then the strongest error correction that still fits.
    ecl = next(level for level in "HQML" if needed <= _qr_data_bits(ver, level))

    bits: list[int] = []

    def put(value: int, length: int) -> None:
        bits.extend((value >> i) & 1 for i in reversed(range(length)))

    capacity = _qr_data_bits(ver, ecl)
    put(0b0100, 4)
    put(len(data), 8 if ver < 10 else 16)
    for byte in data:
        put(byte, 8)
    put(0, min(4, capacity - len(bits)))
    put(0, -len(bits) % 8)
    pad = 0xEC
    while len(bits) < capacity:
        put(pad, 8)
        pad ^= 0xEC ^ 0x11
    codewords = [int("".join(map(str, bits[i : i + 8])), 2) for i in range(0, len(bits), 8)]

    # Split into blocks, add Reed-Solomon codewords, interleave.
    blocks_n = _QR_BLOCKS[ecl][ver]
    ecc_len = _QR_ECC_PER_BLOCK[ecl][ver]
    raw = _qr_raw_modules(ver) // 8
    short_blocks = blocks_n - raw % blocks_n
    short_len = raw // blocks_n
    divisor = _rs_divisor(ecc_len)
    blocks = []
    k = 0
    for i in range(blocks_n):
        n = short_len - ecc_len + (0 if i < short_blocks else 1)
        block = codewords[k : k + n]
        k += n
        ecc = _rs_remainder(block, divisor)
        if i < short_blocks:
            block = block + [0]
        blocks.append(block + ecc)
    final = [
        block[i]
        for i in range(len(blocks[0]))
        for j, block in enumerate(blocks)
        if i != short_len - ecc_len or j >= short_blocks
    ]

    size = ver * 4 + 17
    m = [[False] * size for _ in range(size)]
    fixed = [[False] * size for _ in range(size)]

    def setf(x: int, y: int, dark: bool) -> None:
        m[y][x] = dark
        fixed[y][x] = True

    for i in range(size):  # timing patterns
        setf(6, i, i % 2 == 0)
        setf(i, 6, i % 2 == 0)
    for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):  # finder patterns + separators
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                x, y = cx + dx, cy + dy
                if 0 <= x < size and 0 <= y < size:
                    setf(x, y, max(abs(dx), abs(dy)) not in (2, 4))
    if ver > 1:  # alignment patterns
        count = ver // 7 + 2
        step = (ver * 8 + count * 3 + 5) // (count * 4 - 4) * 2
        pos = [6] + [size - 7 - i * step for i in reversed(range(count - 1))]
        for i, ax in enumerate(pos):
            for j, ay in enumerate(pos):
                if (i, j) in ((0, 0), (0, count - 1), (count - 1, 0)):
                    continue
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        setf(ax + dx, ay + dy, max(abs(dx), abs(dy)) != 1)

    def draw_format(mask: int) -> None:
        value = _QR_FORMAT_ECL[ecl] << 3 | mask
        rem = value
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        word = (value << 10 | rem) ^ 0x5412
        bit = lambda i: (word >> i) & 1 == 1  # noqa: E731
        for i in range(6):
            setf(8, i, bit(i))
        setf(8, 7, bit(6))
        setf(8, 8, bit(7))
        setf(7, 8, bit(8))
        for i in range(9, 15):
            setf(14 - i, 8, bit(i))
        for i in range(8):
            setf(size - 1 - i, 8, bit(i))
        for i in range(8, 15):
            setf(8, size - 15 + i, bit(i))
        setf(8, size - 8, True)

    draw_format(0)
    if ver >= 7:  # version information
        rem = ver
        for _ in range(12):
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
        word = ver << 12 | rem
        for i in range(18):
            dark = (word >> i) & 1 == 1
            a, b = size - 11 + i % 3, i // 3
            setf(a, b, dark)
            setf(b, a, dark)

    i = 0  # data, in the zigzag order
    right = size - 1
    while right >= 1:
        if right == 6:
            right = 5
        for vert in range(size):
            for j in range(2):
                x = right - j
                y = size - 1 - vert if ((right + 1) & 2) == 0 else vert
                if not fixed[y][x] and i < len(final) * 8:
                    m[y][x] = (final[i >> 3] >> (7 - (i & 7))) & 1 == 1
                    i += 1
        right -= 2

    def apply(mask: int) -> None:
        test = _QR_MASKS[mask]
        for y in range(size):
            for x in range(size):
                if not fixed[y][x] and test(x, y):
                    m[y][x] = not m[y][x]

    best, best_score = 0, None
    for mask in range(8):
        apply(mask)
        draw_format(mask)
        score = _qr_penalty(m)
        if best_score is None or score < best_score:
            best, best_score = mask, score
        apply(mask)  # XOR again to undo
    apply(best)
    draw_format(best)
    return m


def qr_terminal(text: str) -> str:
    """The QR code as text: two modules per character cell (▀ ▄ █), black on white
    whatever the terminal's theme, with the standard 4-module quiet zone."""
    m = qr_matrix(text)
    quiet = 4
    size = len(m) + 2 * quiet

    def dark(x: int, y: int) -> bool:
        return quiet <= x < size - quiet and quiet <= y < size - quiet and m[y - quiet][x - quiet]

    lines = []
    for y in range(0, size, 2):
        cells = []
        for x in range(size):
            top, bottom = dark(x, y), dark(x, y + 1)
            cells.append("█" if top and bottom else "▀" if top else "▄" if bottom else " ")
        lines.append("\x1b[38;5;16;48;5;231m" + "".join(cells) + "\x1b[0m")
    return "\n".join(lines)


def show_link(url: str, args) -> None:
    """Prints the link (stdout, so it can be piped) with a QR code above it (stderr)."""
    if not getattr(args, "no_qr", False) and sys.stderr.isatty():
        sys.stderr.write("\n" + qr_terminal(url) + "\n\n")
        sys.stderr.flush()
    print(url, flush=True)


# ------------------------------------------------------------------- paths


def split_target(target: str) -> tuple[str, str]:
    """'dirx/sub/a.txt' -> ('dirx', 'sub/a.txt')."""
    name, _, sub = target.strip("/").partition("/")
    if not DIR_RE.match(name):
        raise CelomemError(
            f"'{name}' is not a valid directory name (letters, digits, '.', '_', '-'; max 64)"
        )
    return name, normalize_remote(sub) if sub else ""


def normalize_remote(path: str) -> str:
    path = unicodedata.normalize("NFC", path.replace("\\", "/"))
    parts = [p for p in path.split("/") if p]
    if any(p in (".", "..") for p in parts):
        raise CelomemError(f"'{path}': '.' and '..' are not allowed in shared paths")
    joined = "/".join(parts)
    if len(joined.encode()) > 1024:
        raise CelomemError(f"path too long: {joined[:80]}…")
    return joined


def collect(paths: list[str], prefix: str) -> list[tuple[Path, str]]:
    """Local files to upload, with their path inside the shared directory.

    A directory argument is uploaded recursively under its own name (like cp -r).
    """
    items: list[tuple[Path, str]] = []
    join = lambda *parts: normalize_remote("/".join(p for p in parts if p))  # noqa: E731
    for raw in paths:
        local = Path(raw).expanduser()
        if local.is_dir():
            top = local.resolve().name
            for root, dirs, files in os.walk(local):
                dirs.sort()
                for name in sorted(files):
                    file = Path(root) / name
                    if file.is_file():
                        items.append((file, join(prefix, top, file.relative_to(local).as_posix())))
        elif local.is_file():
            items.append((local, join(prefix, local.name)))
        else:
            raise CelomemError(f"{raw}: no such file or directory")

    seen: dict[str, Path] = {}
    for local, remote in items:
        if remote in seen:
            raise CelomemError(f"both {seen[remote]} and {local} would be stored as '{remote}'")
        seen[remote] = local
    return items


# ------------------------------------------------------------------ upload


@dataclass
class Plan:
    local: Path
    remote: str
    size: int
    chunks: int
    salt: bytes
    cipher: AESGCM
    file_id: str = ""
    remaining: int = 0
    done: bool = False


def upload(api: Api, name: str, keys: DirKeys, items: list[tuple[Path, str]], jobs: int,
           quiet: bool = False) -> list[Plan]:
    plans = []
    for local, remote in items:
        size = local.stat().st_size
        chunks = max(1, math.ceil(size / CHUNK_SIZE))
        salt = os.urandom(16)
        plans.append(Plan(local, remote, size, chunks, salt, keys.file_cipher(salt), remaining=chunks))

    total_plain = sum(p.size for p in plans)
    if not quiet:
        err(f"Encrypting and uploading {len(plans)} file{'s' * (len(plans) != 1)} ({human(total_plain)}) to {name}/")
    progress = Progress(sum(p.size + p.chunks * TAG_BYTES for p in plans), quiet=quiet)
    lock = threading.Lock()

    def register(plan: Plan) -> None:
        result = api.call(
            "files/create",
            dir=name,
            path_enc=keys.encrypt_path(plan.remote),
            path_mac=keys.path_mac(plan.remote),
            content_salt=b64u(plan.salt),
            size=plan.size,
            chunk_size=CHUNK_SIZE,
            chunk_count=plan.chunks,
        )
        plan.file_id = result["file_id"]

    def send_chunk(plan: Plan, index: int) -> None:
        last = index == plan.chunks - 1
        length = plan.size - index * CHUNK_SIZE if last else CHUNK_SIZE
        with open(plan.local, "rb") as handle:
            handle.seek(index * CHUNK_SIZE)
            data = handle.read(length)
        if len(data) != length:
            raise CelomemError(f"{plan.local} changed while uploading")
        ciphertext = plan.cipher.encrypt(chunk_nonce(index, last), data, CHUNK_AAD)
        api.request("PUT", f"chunk/{plan.file_id}/{index}", ciphertext, "application/octet-stream", progress.add)
        with lock:
            plan.remaining -= 1
            finished = plan.remaining == 0
        if finished:
            api.call("files/complete", file_id=plan.file_id)
            plan.done = True
            progress.note(f"  ✓ {plan.remote}  {human(plan.size)}")

    pool = ThreadPoolExecutor(max_workers=max(1, jobs))
    try:
        for future in [pool.submit(register, p) for p in plans]:
            future.result()
        progress.add(0)
        futures = [pool.submit(send_chunk, p, i) for p in plans for i in range(p.chunks)]
        finished, _ = wait(futures, return_when=FIRST_EXCEPTION)
        for future in finished:
            if future.exception():
                raise future.exception()  # type: ignore[misc]
        progress.finish()
    except BaseException:
        pool.shutdown(wait=False, cancel_futures=True)
        if sys.stderr.isatty():
            sys.stderr.write("\n")
        incomplete = [p.file_id for p in plans if p.file_id and not p.done]
        if incomplete:
            try:
                api.call("files/delete", dir=name, file_ids=incomplete)
            except Exception:
                pass
        raise
    pool.shutdown()
    return plans


# ----------------------------------------------------------------- links


def link_option_problem(args) -> str | None:
    """What is wrong with --ttl, --timeout or --expires, if anything."""
    if args.ttl < 1:
        return "--ttl must be at least 1"
    if args.ttl > MAX_TTL:
        return f"--ttl can be at most {MAX_TTL:,}, not {args.ttl:,}"
    if args.timeout < 1:
        return "--timeout must be at least 1 minute"
    if args.timeout > MAX_TIMEOUT_MINUTES:
        return (
            f"--timeout can be at most 366 days ({MAX_TIMEOUT_MINUTES} minutes), "
            f"not {args.timeout} minutes ({days(args.timeout * 60)})"
        )
    if args.expires is not None and args.expires < MIN_EXPIRES_SECONDS:
        return "--expires must be at least 1 minute"
    if args.expires is not None and args.expires > MAX_EXPIRES_SECONDS:
        return f"--expires can be at most 366 days, not {days(args.expires)}"
    return None


def link_options(args) -> dict:
    return {
        "max_uses": args.ttl,
        "session_minutes": args.timeout,
        "ip_reuse": not args.no_ip_reuse,
        "source": args.source,
        "expires_in_seconds": args.expires,
    }


def link_url(api: Api, name: str, token: str, source: str | None, keys: DirKeys) -> str:
    query = {"token": token}
    if source:
        query["source"] = source
    return f"{api.server}/celomem/{name}?{urlencode(query, quote_via=quote)}#{keys.fragment}"


def make_link(api: Api, name: str, keys: DirKeys, args) -> str:
    # The token is made here and also stored encrypted with the share's key,
    # so `link show` can show the link again; the server only keeps its hash.
    token = b64u(os.urandom(16))
    while token.startswith("-"):  # an id like -K7dh2 would look like an option on the command line
        token = b64u(os.urandom(16))
    result = api.call("tokens/create", dir=name, token=token, token_enc=keys.encrypt_token(token),
                      **link_options(args))
    url = link_url(api, name, result["token"], args.source, keys)

    link = result["link"]
    opens = f"{link['max_uses']} open{'s' * (link['max_uses'] != 1)}"
    details = [opens, f"{span(link['session_minutes'])} access after opening"]
    if not link["ip_reuse"]:
        details.append("no same-IP reuse")
    if link.get("expires_at"):
        details.append(f"expires {when(link['expires_at'])}")
    if link.get("source"):
        details.append(f"source={link['source']}")
    err(f"Link {link['token_hint']}: " + ", ".join(details))
    return url


def dir_keys(api: Api, name: str, key: Ed25519PrivateKey) -> tuple[DirKeys, dict]:
    info = api.call("dirs/get", name=name)
    return DirKeys.for_dir(seed_of(key), info["dir"]["key_salt"]), info


def decrypted_files(keys: DirKeys, info: dict) -> list[dict]:
    files = []
    for f in info["files"]:
        path = keys.decrypt_path(f["path_enc"])
        files.append({**f, "path": path if path is not None else f"<undecryptable {f['id'][:8]}>"})
    return sorted(files, key=lambda f: f["path"])


# ---------------------------------------------------------------- commands


def create_key(force: bool = False) -> Ed25519PrivateKey:
    if KEY_FILE.exists() and not force:
        raise CelomemError(
            f"{KEY_FILE} already exists. `celomem pubkey` prints its public key.\n"
            "A new key (--force) can no longer add files to existing shares."
        )
    HOME.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(HOME, 0o700)
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    tmp = KEY_FILE.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(pem)
    os.replace(tmp, KEY_FILE)
    return key


def cmd_keygen(args) -> None:
    key = create_key(args.force)
    print(f"Private key: {KEY_FILE}  (keep it secret; copy it to use celomem on another computer)")
    print(f"Public key:  {public_key_b64(key)}")
    print("\nSet the public key as CELOMEM_PUBLIC_KEY on your server, then redeploy.")


def cmd_pubkey(args) -> None:
    print(public_key_b64(load_key()))


# ------------------------------------------------- server checks (status, connect)


def fetch_health(server: str) -> dict | None:
    """The server's public health report, or None if it has none (not celomem, or an older version)."""
    request = Request(f"{server}/api/celomem/health", headers={"User-Agent": f"celomem/{VERSION}"})
    try:
        with urlopen(request, timeout=20) as response:
            data = json.loads(response.read() or b"{}")
    except HTTPError as exc:
        if exc.code == 404:
            return None
        raise CelomemError(f"{server} answered HTTP {exc.code} for its health check") from exc
    except (URLError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise CelomemError(f"cannot reach {server}: {reason}") from exc
    except ValueError:
        return None
    return data if isinstance(data, dict) and data.get("celomem") is True else None


CHECK_LABELS = {"public_key": "owner key", "database": "database", "storage": "storage", "email": "email",
                "visitor_ip": "visitor IP"}


def print_checks(checks: list[dict]) -> None:
    for check in checks:
        mark = "✓" if check["ok"] else ("✗" if check["required"] else "○")
        print(clean(f"  {mark} {CHECK_LABELS.get(check['id'], check['id']):<10} {check['summary']}"))
        if check.get("fix") and (not check["ok"] or check["id"] == "email"):
            print(f"{'':15}→ {check['fix']}")


def ping_with_hints(api: Api, key: Ed25519PrivateKey) -> dict:
    """A signed ping with the detailed health report; explains the usual key problems."""
    try:
        return api.call("ping", detailed=True)
    except ApiError as exc:
        public = public_key_b64(key)
        if exc.status == 401 and "bad signature" in str(exc):
            raise CelomemError(
                f"{api.server} has a different public key than this computer.\n"
                f"  Set CELOMEM_PUBLIC_KEY={public} on the server and redeploy,\n"
                f"  or copy the matching {KEY_FILE} here from the computer you set it up on."
            ) from exc
        if exc.status == 503 and "CELOMEM_PUBLIC_KEY" in str(exc):
            raise CelomemError(
                f"{api.server} has no owner key yet.\n"
                f"  Set CELOMEM_PUBLIC_KEY={public} on the server and redeploy."
            ) from exc
        if exc.status == 404:
            raise CelomemError(f"{api.server} doesn't look like a celomem server (no /api/celomem/admin)") from exc
        raise


def report_status(api: Api, key: Ed25519PrivateKey, result: dict) -> None:
    health = result.get("health")
    print(f"server   {api.server}")
    print(f"key      {KEY_FILE}")
    print(f"public   {public_key_b64(key)}")
    if not health:  # a server from before the health report
        print(f"storage  {result.get('storage', 'vercel')}")
        print(f"status   ok (server time {when(result.get('server_time'))})")
        return
    print(f"version  {health.get('version', '?')}\n")
    print_checks([{"id": "public_key", "ok": True, "required": True, "summary": "accepted"}]
                 + [c for c in health["checks"] if c["id"] != "public_key"])
    if not health.get("ready"):
        raise CelomemError("the server isn't ready yet: fix the items marked ✗, redeploy, and run `celomem status` again")
    print("\nReady.")


def cmd_status(args) -> None:
    key = load_key()
    api = Api(server_url(args.server), key)
    report_status(api, key, ping_with_hints(api, key))


def cmd_connect(args) -> None:
    server = normalize_server(args.url)
    health = fetch_health(server)
    if health is None:
        err(f"note: {server} has no /api/celomem/health (an older celomem server?); trying the signed API")
    elif not health.get("ready"):
        missing = [c for c in health.get("checks", []) if c["required"] and not c["ok"] and c["id"] != "public_key"]
        if missing:
            print(f"{server} isn't fully set up yet:")
            print_checks(missing)
            print()
    if not KEY_FILE.exists():
        raise CelomemError(
            f"No key on this computer ({KEY_FILE}).\n"
            "  Your first computer: run `celomem setup` (or `celomem keygen`).\n"
            "  Another computer: copy ~/.celomem/id_ed25519 from your first one (keep mode 600)."
        )
    key = load_key()
    api = Api(server, key)
    result = ping_with_hints(api, key)
    save_config(server=server)
    print(f"Connected: celomem now uses {server} (saved in {CONFIG_FILE}).\n")
    report_status(api, key, result)


def cmd_migrate_storage(args) -> None:
    """Copies everything from Vercel Blob to the S3 bucket on the server, then compares both stores."""
    api = Api(server_url(args.server), load_key())
    if not args.verify:
        cursor, copied, skipped, size = None, 0, 0, 0
        while True:
            result = api.call("storage/migrate", **({"cursor": cursor} if cursor else {}))
            copied += result["copied"]
            skipped += result["skipped"]
            size += result["bytes"]
            err(f"  copied {copied} objects ({human(size)}), {skipped} already there")
            cursor = result.get("cursor")
            if not cursor:
                break
    report = api.call("storage/verify")
    print(f"Vercel Blob: {report['source_objects']} objects, {human(report['source_bytes'])}")
    print(f"S3 bucket:   {report['target_objects']} objects, {human(report['target_bytes'])}")
    print(f"Read back and compared: {report['read_back']} objects")
    print(f"Serving from: {report['storage']}")
    if report["missing_count"] or report["different_count"]:
        lines = [f"not yet in the bucket: {report['missing_count']}, different size: {report['different_count']}"]
        lines += [f"  {pathname}" for pathname in report["missing"] + report["different"]]
        raise CelomemError("\n".join(lines))
    print("Everything is in the bucket. Set CELOMEM_STORAGE=s3 on the server and redeploy.")


# ------------------------------------------------------------- celomem setup


def s3_request(cfg: dict, method: str, key: str, body: bytes = b"") -> tuple[int, bytes]:
    """One path-style S3 request signed with AWS Signature V4 (stdlib only)."""
    parts = urlsplit(cfg["endpoint"])
    path = f"{parts.path.rstrip('/')}/{quote(cfg['bucket'], safe='-_.~')}/{quote(key, safe='/-_.~')}"
    now = datetime.now(timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    day = amz_date[:8]
    payload_hash = hashlib.sha256(body).hexdigest()
    headers = {"host": parts.netloc, "x-amz-content-sha256": payload_hash, "x-amz-date": amz_date}
    signed = ";".join(sorted(headers))
    canonical = "\n".join([
        method, path, "",
        "".join(f"{name}:{headers[name]}\n" for name in sorted(headers)),
        signed, payload_hash,
    ])
    scope = f"{day}/{cfg['region']}/s3/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    signing_key = ("AWS4" + cfg["secret"]).encode()
    for part in (day, cfg["region"], "s3", "aws4_request"):
        signing_key = std_hmac.new(signing_key, part.encode(), hashlib.sha256).digest()
    signature = std_hmac.new(signing_key, to_sign.encode(), hashlib.sha256).hexdigest()
    headers["authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={cfg['key']}/{scope}, SignedHeaders={signed}, Signature={signature}"
    )
    request = Request(f"{parts.scheme}://{parts.netloc}{path}", data=body if method == "PUT" else None,
                      method=method, headers={k: v for k, v in headers.items() if k != "host"})
    try:
        with urlopen(request, timeout=30) as response:
            return response.status, response.read()
    except HTTPError as exc:
        return exc.code, exc.read()


def s3_error(status: int, body: bytes) -> str:
    text = body.decode(errors="replace")
    code = re.search(r"<Code>(.*?)</Code>", text)
    message = re.search(r"<Message>(.*?)</Message>", text, re.S)
    detail = " ".join(x.group(1).strip() for x in (code, message) if x) or text.strip()[:200] or "no details"
    hint = {
        "NoSuchBucket": "check the bucket name",
        "InvalidAccessKeyId": "check the access key ID",
        "SignatureDoesNotMatch": "check the secret key (and the region)",
        "AuthorizationHeaderMalformed": "check the region",
        "AccessDenied": "the key needs read, write and delete permission on this bucket",
    }.get(code.group(1) if code else "")
    return f"HTTP {status}: {detail}" + (f" ({hint})" if hint else "")


def check_s3(cfg: dict) -> str | None:
    """Writes, reads and deletes a test object, as the server will. None when all three work."""
    key = f"celomem-health/setup-{secrets.token_hex(6)}"
    payload = secrets.token_bytes(32)
    try:
        status, body = s3_request(cfg, "PUT", key, payload)
        if status >= 300:
            return f"writing failed, {s3_error(status, body)}"
        status, body = s3_request(cfg, "GET", key)
        if status >= 300:
            return f"reading failed, {s3_error(status, body)}"
        if body != payload:
            return "read back different bytes than were written"
        status, body = s3_request(cfg, "DELETE", key)
        if status >= 300:
            return f"deleting failed, {s3_error(status, body)}"
    except (URLError, OSError) as exc:
        return f"cannot reach {cfg['endpoint']}: {getattr(exc, 'reason', exc)}"
    return None


def check_supabase(url: str, secret: str) -> tuple[bool, str]:
    """(ok, message): can this key call celomem_schema_version()?"""
    if secret.startswith("sb_publishable_"):
        return False, "that's the publishable key; use the secret key (sb_secret_…)"
    if secret.startswith("eyJ"):
        try:
            claims = json.loads(unb64u(secret.split(".")[1]))
        except (ValueError, IndexError):
            claims = {}
        if claims.get("role") == "anon":
            return False, "that's the anon key; use the service_role key"
    headers = {"apikey": secret, "Content-Type": "application/json", "User-Agent": f"celomem/{VERSION}"}
    if secret.startswith("eyJ"):
        headers["Authorization"] = f"Bearer {secret}"
    request = Request(f"{url}/rest/v1/rpc/celomem_schema_version", data=b"{}", method="POST", headers=headers)
    try:
        with urlopen(request, timeout=20) as response:
            version = json.loads(response.read())
        return True, f"connected (schema version {version})"
    except HTTPError as exc:
        try:
            payload = json.loads(exc.read() or b"{}")
        except ValueError:
            payload = {}
        if exc.code == 404 or payload.get("code") in ("PGRST202", "42883"):
            return False, "connected, but celomem's tables aren't installed yet"
        if exc.code in (401, 403):
            return False, "the key was refused; use the project's secret (service_role) key"
        return False, f"HTTP {exc.code}: {payload.get('message') or 'no details'}"
    except (URLError, OSError) as exc:
        return False, f"cannot reach {url}: {getattr(exc, 'reason', exc)}"


def prompt(label: str, default: str | None = None, secret: bool = False, optional: bool = False) -> str:
    suffix = f" [{default}]" if default else (" (Enter to skip)" if optional else "")
    while True:
        try:
            value = (getpass.getpass if secret else input)(f"  {label}{suffix}: ").strip()
        except EOFError:
            raise CelomemError("setup cancelled") from None
        if value:
            return value
        if default is not None:
            return default
        if optional:
            return ""


def confirm(question: str, default: bool = True) -> bool:
    try:
        answer = input(f"  {question} {'[Y/n]' if default else '[y/N]'} ").strip().lower()
    except EOFError:
        raise CelomemError("setup cancelled") from None
    return answer.startswith("y") if answer else default


def choose(question: str, options: list[str]) -> int:
    print(f"  {question}")
    for number, option in enumerate(options, 1):
        print(f"    {number}) {option}")
    while True:
        answer = prompt("Choice", default="1")
        if answer.isdigit() and 1 <= int(answer) <= len(options):
            return int(answer) - 1


def heading(number: int, title: str) -> None:
    print(f"\n{number}. {title}")


# (label, how to get credentials, endpoint hint, default endpoint, default region)
S3_PROVIDERS = [
    ("Cloudflare R2",
     "R2 → Create bucket. Then R2 → Manage API tokens → Create API token with\n"
     "    'Object Read & Write' on that bucket; it shows an access key ID and secret.",
     "S3 API URL (bucket → Settings, e.g. https://<account id>.r2.cloudflarestorage.com/<bucket>)",
     None, "auto"),
    ("Backblaze B2",
     "Buckets → Create a Bucket (private). Then Application Keys → Add a New Application Key\n"
     "    with read and write access to that bucket; it shows a keyID and an applicationKey.",
     "Endpoint (shown on the bucket, e.g. s3.us-west-004.backblazeb2.com)",
     None, None),
    ("Amazon S3",
     "Create a bucket (block all public access). Then IAM → a user with s3:PutObject,\n"
     "    s3:GetObject, s3:DeleteObject and s3:ListBucket on it → Create access key.",
     None, None, "us-east-1"),
    ("Filebase",
     "Create an S3-compatible (not IPFS) bucket. Access keys are under Access Keys.",
     None, "https://s3.filebase.io", "us-east-1"),
    ("Another S3-compatible service (MinIO, Hetzner, Wasabi, Scaleway…)",
     "You need the service's S3 endpoint URL, a bucket, and an access key with read,\n"
     "    write, delete and list permissions on it.",
     "S3 endpoint URL", None, "us-east-1"),
]


def ask_s3(provider: int) -> dict:
    label, how, endpoint_hint, endpoint_default, region_default = S3_PROVIDERS[provider]
    print(f"    {how}")
    bucket = ""
    if label == "Amazon S3":
        region = prompt("Region", default=region_default)
        endpoint = f"https://s3.{region}.amazonaws.com"
    elif endpoint_default:
        endpoint = endpoint_default
        region = region_default
    else:
        endpoint = normalize_server(prompt(endpoint_hint))
        # The R2 dashboard shows the endpoint with the bucket name appended.
        parts = urlsplit(endpoint)
        if parts.path.strip("/"):
            bucket = parts.path.strip("/").split("/")[0]
            endpoint = f"{parts.scheme}://{parts.netloc}"
        if label == "Backblaze B2":
            match = re.match(r"s3\.([a-z0-9-]+)\.backblazeb2\.com$", parts.hostname or "")
            region_default = match.group(1) if match else "us-west-004"
        region = region_default if label == "Cloudflare R2" else prompt("Region", default=region_default)
    bucket = prompt("Bucket name", default=bucket or None)
    key = prompt("Access key ID")
    secret = prompt("Secret access key", secret=True)
    return {"endpoint": endpoint, "region": region, "bucket": bucket, "key": key, "secret": secret}


def local_time_zone() -> str:
    """This computer's IANA time zone (e.g. Europe/Berlin), or UTC if it can't tell."""
    zone = os.environ.get("TZ", "").lstrip(":")
    if not zone:
        try:
            zone = os.path.realpath("/etc/localtime").split("/zoneinfo/", 1)[1]
        except (OSError, IndexError):
            zone = ""
    return zone if re.fullmatch(r"[A-Za-z_]+(/[A-Za-z0-9_+-]+)*", zone) else "UTC"


def env_line(name: str, value: str) -> str:
    if re.fullmatch(r"[A-Za-z0-9_./:@+=,-]*", value):
        return f"{name}={value}"
    return f'{name}="' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def cmd_setup(args) -> None:
    if not sys.stdin.isatty():
        raise CelomemError("setup asks questions; run it in a terminal")
    target = Path(args.env_file).expanduser()
    if target.exists() and not args.force:
        raise CelomemError(f"{target} already exists (pass --force to overwrite it, or --env-file PATH)")
    print("celomem setup: everything your server needs, written to one environment file.")
    print("Nothing is sent anywhere except the checks against your own database and bucket.")
    values: dict[str, str] = {}
    notes: list[str] = []

    heading(1, "Owner key")
    if KEY_FILE.exists():
        key = load_key()
        print(f"  Using {KEY_FILE}.")
    else:
        key = create_key()
        print(f"  Created {KEY_FILE}. Keep it secret: it signs every change to your shares.")
        print("  To use celomem on another computer later, copy this file there (mode 600).")
    values["CELOMEM_PUBLIC_KEY"] = public_key_b64(key)

    heading(2, "Database (Supabase)")
    print("  Create a free project at https://supabase.com/dashboard. In its SQL Editor, run")
    print(f"  {REPO_URL}/blob/main/{SCHEMA_FILE}")
    print("  (or `supabase db push` in a checkout of the repository).")
    while True:
        url = normalize_server(prompt("Project URL (Project Settings → Data API, https://<id>.supabase.co)"))
        secret = prompt("Secret key (Project Settings → API Keys: a secret key, or the legacy service_role key)",
                        secret=True)
        ok, message = check_supabase(url, secret)
        print(f"  {'✓' if ok else '✗'} {message}")
        if ok:
            break
        if "aren't installed" in message:
            print(f"    Run {SCHEMA_FILE} in the SQL Editor, then try again.")
        if not confirm("Try again?"):
            notes.append(f"Database: {message}")
            break
    values["SUPABASE_URL"] = url
    values["SUPABASE_SECRET_KEY"] = secret

    heading(3, "Storage for the encrypted files")
    labels = [p[0] for p in S3_PROVIDERS] + ["Vercel Blob (only when deploying on Vercel)"]
    provider = choose("Where should they live?", labels)
    if provider == len(S3_PROVIDERS):
        print("  In your Vercel project: Storage → Create → Blob, choose Private access, and connect it")
        print("  to the project. Vercel adds the credentials itself, so there is nothing to write here.")
        values["CELOMEM_STORAGE"] = "vercel"
    else:
        while True:
            cfg = ask_s3(provider)
            print("  Checking: write, read and delete a test object…")
            problem = check_s3(cfg)
            print(f"  {'✗ ' + problem if problem else '✓ the bucket works'}")
            if not problem or not confirm("Try again?"):
                if problem:
                    notes.append(f"Storage: {problem}")
                break
        values.update({
            "CELOMEM_STORAGE": "s3",
            "CELOMEM_S3_ENDPOINT": cfg["endpoint"],
            "CELOMEM_S3_REGION": cfg["region"],
            "CELOMEM_S3_BUCKET": cfg["bucket"],
            "CELOMEM_S3_KEY": cfg["key"],
            "CELOMEM_S3_SECRET": cfg["secret"],
        })

    heading(4, "Email (optional)")
    print("  For `toggle-notify` (an email when someone opens your link) and `link send`.")
    print("  Needs a free Resend account: https://resend.com/api-keys")
    resend_key = prompt("Resend API key", secret=True, optional=True)
    if resend_key:
        values["RESEND_API_KEY"] = resend_key
        values["CELOMEM_OWNER_EMAIL"] = prompt("Your email address (notifications go here; replies to sent links too)")
        name = prompt("Your name, as recipients of `link send` see it", optional=True)
        if name:
            values["CELOMEM_OWNER_NAME"] = name
        print("  Until you verify a domain in Resend, emails only reach your own Resend address.")
        sender = prompt("Sending address on a verified domain, e.g. files@example.com", optional=True)
        if sender:
            values["CELOMEM_EMAIL_FROM"] = sender
        zone = prompt("Time zone for times in emails", default=local_time_zone())
        if zone != "UTC":
            values["CELOMEM_TIMEZONE"] = zone

    target.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write("# celomem server configuration, written by `celomem setup`. Contains secrets.\n")
        handle.writelines(env_line(name, value) + "\n" for name, value in values.items())

    print(f"\nWrote {target} (mode 600; it holds secrets, so don't commit it).")
    for note in notes:
        print(f"  Still to fix: {note}")
    print("\nNext:")
    print("  1. Deploy the server with these variables:")
    print("       Vercel: Project → Settings → Environment Variables → Import .env, then redeploy.")
    print(f"       Docker: docker run -d --env-file {target} -p 3000:3000 celomem   (see the README)")
    print("  2. Connect this computer: celomem connect https://your-server")


def items_for(paths: list[str], prefix: str) -> list[tuple[Path, str]]:
    items = collect(paths, prefix)
    if not items:
        raise CelomemError("nothing to upload (empty directories?)")
    return items


def new_share(api: Api, key: Ed25519PrivateKey, name: str, items, args, ephemeral: dict | None = None) -> str:
    """Creates the directory, uploads, returns a link. Removes the directory if anything fails.
    `ephemeral` (quickshare) makes the directory delete itself, see cmd_quickshare."""
    created = api.call("dirs/create", name=name, **(ephemeral or {}))["dir"]
    keys = DirKeys.for_dir(seed_of(key), created["key_salt"])
    try:
        upload(api, name, keys, items, args.jobs)
        return make_link(api, name, keys, args)
    except BaseException:
        err(f"Upload did not finish; removing {name}/ again.")
        try:
            api.call("dirs/delete", name=name)
        except Exception as exc:
            err(f"  could not remove it ({exc}); run: celomem delete {name}")
        raise


def add_files(api: Api, name: str, keys: DirKeys, info: dict, items, args) -> None:
    """Uploads into an existing directory; refuses to replace files unless --force."""
    existing = {f["path"] for f in decrypted_files(keys, info) if f["status"] == "ready"}
    conflicts = [remote for _, remote in items if remote in existing]
    if conflicts and not args.force:
        shown = "\n  ".join(conflicts[:10]) + ("\n  …" if len(conflicts) > 10 else "")
        raise CelomemError(f"already in {name}/ (use --force to replace):\n  {shown}")
    upload(api, name, keys, items, args.jobs)
    replaced = f", {len(conflicts)} replaced" if conflicts else ""
    err(f"Added {len(items)} file{'s' * (len(items) != 1)} to {name}/{replaced}.")


def refuse_file_target(args) -> None:
    """`create report.pdf other.pdf` without a directory name would silently take
    report.pdf as the directory name and never upload it. Catch that early."""
    if Path(args.target).expanduser().is_file():
        raise CelomemError(
            f"{args.target} looks like a file, not a directory name.\n"
            f"The first argument of `{args.command}` names the shared directory, so this file would not be uploaded.\n"
            "Name the directory first, or let quickshare pick a random name:\n"
            f"  celomem {args.command} NAME FILE…\n"
            "  celomem quickshare FILE…"
        )


def cmd_create(args) -> None:
    refuse_file_target(args)
    name, prefix = split_target(args.target)
    items = items_for(args.paths, prefix)
    key = load_key()
    api = Api(server_url(args.server), key)
    show_link(new_share(api, key, name, items, args), args)


def cmd_add(args) -> None:
    refuse_file_target(args)
    name, prefix = split_target(args.target)
    items = items_for(args.paths, prefix)
    key = load_key()
    api = Api(server_url(args.server), key)
    keys, info = dir_keys(api, name, key)
    add_files(api, name, keys, info, items, args)
    if args.link:
        show_link(make_link(api, name, keys, args), args)


QUICK_ALPHABET = "abcdefghijkmnpqrstuvwxyz23456789"  # no 0/o or 1/l


def cmd_quickshare(args) -> None:
    """Upload and share in one step; the share deletes itself.

    Without --dir the files go into a new directory with a random name. It is
    not derived from the file names, because directory names appear unencrypted
    in the link. With --dir the files are added to that directory (created if
    it doesn't exist yet; an existing directory is never deleted).

    A new quickshare directory deletes itself --timeout after the first
    download starts (the visitor's access window, so a failed download can be
    retried), or when the link expires (default 7 days) if nobody downloads it.
    """
    key = load_key()
    api = Api(server_url(args.server), key)
    if args.expires is None:
        args.expires = 7 * 86400
    ephemeral = {"ephemeral_minutes": args.timeout, "delete_in_seconds": args.expires}
    note = (f"Deletes itself {span(args.timeout)} after the first download, "
            f"or in {span(args.expires // 60)} if nobody downloads it.")

    if args.dir:
        name, prefix = split_target(args.dir)
        items = items_for(args.paths, prefix)
        try:
            keys, info = dir_keys(api, name, key)
        except ApiError as exc:
            if exc.status != 404:
                raise
            url = new_share(api, key, name, items, args, ephemeral)
            err(note)
            show_link(url, args)
            return
        add_files(api, name, keys, info, items, args)
        show_link(make_link(api, name, keys, args), args)
        return

    items = items_for(args.paths, "")
    for attempt in range(5):
        name = "q-" + "".join(secrets.choice(QUICK_ALPHABET) for _ in range(6))
        try:
            url = new_share(api, key, name, items, args, ephemeral)
        except ApiError as exc:
            if exc.status != 409 or attempt == 4:  # 409: name taken, try another
                raise
            continue
        err(note)
        show_link(url, args)
        return


def cmd_share(args) -> None:
    """A new link for a share. A share that doesn't exist yet is created first
    (empty, or with the given files); files given for an existing share are added."""
    refuse_file_target(args)
    name, prefix = split_target(args.target)
    items = items_for(args.paths, prefix) if args.paths else []
    key = load_key()
    api = Api(server_url(args.server), key)
    try:
        keys, info = dir_keys(api, name, key)
    except ApiError as exc:
        if exc.status != 404:
            raise
        if items:
            show_link(new_share(api, key, name, items, args), args)
            return
        created = api.call("dirs/create", name=name)["dir"]
        keys = DirKeys.for_dir(seed_of(key), created["key_salt"])
        err(f"Created the share {name}/")
        show_link(make_link(api, name, keys, args), args)
        return
    if items:
        add_files(api, name, keys, info, items, args)
    show_link(make_link(api, name, keys, args), args)


# --------------------------------------------------------------------- ask

ASK_POLL_SECONDS = 2.0


def _interrupt(signum, frame):
    raise KeyboardInterrupt


def parse_size(text: str) -> int:
    match = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([kmgt]?)i?b?", text.strip().lower())
    if not match:
        raise argparse.ArgumentTypeError("use e.g. 500M or 5G")
    return int(float(match.group(1)) * 1024 ** "_kmgt".index(match.group(2) or "_"))


_WINDOWS_DEVICE_RE = re.compile(r"(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³]|conin\$|conout\$)(\..*)?", re.I)


def safe_relpath(path: str) -> Path:
    """A path chosen by the uploader, made safe to create inside a folder."""
    parts = []
    for part in unicodedata.normalize("NFC", path.replace("\\", "/")).split("/"):
        part = "".join(ch for ch in part if ch.isprintable()).strip()
        if os.name == "nt":
            # "C:x" is a drive-relative path on Windows, and names like NUL are devices.
            part = re.sub(r'[:<>"|?*]', "_", part).rstrip(". ")
            if _WINDOWS_DEVICE_RE.fullmatch(part):
                part = "_" + part
        if part not in ("", ".", ".."):
            parts.append(part[:200])
    return Path(*parts) if parts else Path("file")


def inside(folder: Path, rel: Path) -> Path:
    """folder / rel, refusing anything that would land outside folder."""
    target = folder / rel
    if rel.is_absolute() or rel.drive or not target.resolve().is_relative_to(folder.resolve()):
        raise CelomemError(f"refusing an uploaded file name that points outside the folder: {clean(rel)}")
    return target


def unique_path(path: Path, taken: set) -> Path:
    candidate, n = path, 1
    while candidate.exists() or candidate in taken:
        candidate = path.with_name(f"{path.stem} ({n}){path.suffix}")
        n += 1
    taken.add(candidate)
    return candidate


class StatusLine:
    """One live line on stderr (TTY only) that notes can scroll past."""

    def __init__(self):
        self.tty = sys.stderr.isatty()
        self.text = ""

    def _fit(self, text: str) -> str:
        return text[: max(10, shutil.get_terminal_size().columns - 1)]

    def show(self, text: str) -> None:
        self.text = text
        if self.tty:
            sys.stderr.write("\r\x1b[K" + self._fit(text))
            sys.stderr.flush()

    def note(self, text: str) -> None:
        if self.tty:
            sys.stderr.write("\r\x1b[K")
        sys.stderr.write(text + "\n")
        if self.tty and self.text:
            sys.stderr.write(self._fit(self.text))
        sys.stderr.flush()

    def clear(self) -> None:
        self.text = ""
        if self.tty:
            sys.stderr.write("\r\x1b[K")
            sys.stderr.flush()


def plain_chunks(fetch, cipher: AESGCM, count: int, first: int = 0, last: int | None = None, label: str = "file"):
    """Yields (index, plaintext) for chunks first..last in order, with
    DOWNLOAD_PARALLEL chunks fetched ahead. `fetch(i)` returns chunk i's ciphertext."""
    last = count - 1 if last is None else last
    pool = ThreadPoolExecutor(max_workers=max(1, min(DOWNLOAD_PARALLEL, last - first + 1)))
    try:
        futures: dict = {}
        queued = first
        for i in range(first, last + 1):
            while queued <= last and queued < i + DOWNLOAD_PARALLEL:
                futures[queued] = pool.submit(fetch, queued)
                queued += 1
            ciphertext = futures.pop(i).result()
            try:
                plain = cipher.decrypt(chunk_nonce(i, i == count - 1), ciphertext, CHUNK_AAD)
            except Exception:
                raise CelomemError(f"{label}: chunk {i} failed to decrypt (corrupted or tampered with)")
            yield i, plain
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def download_chunks(fetch, cipher: AESGCM, count: int, size: int, target: Path, label: str, status: StatusLine,
                    note: bool = True) -> None:
    """Downloads, decrypts and writes a whole file (see plain_chunks)."""
    part = target.with_name(target.name + ".part")
    written = 0
    try:
        with open(part, "wb") as out:
            for _, plain in plain_chunks(fetch, cipher, count, label=label):
                out.write(plain)
                written += len(plain)
                status.show(f"  saving {label}  {100 * written // max(1, size)}%")
        if written != size:
            raise CelomemError(f"{label}: got {written} bytes, expected {size}")
        os.replace(part, target)
    except BaseException:
        part.unlink(missing_ok=True)
        raise
    if note:
        status.note(f"  ✓ {label}  {human(size)}")


def receive_file(api: Api, ask_id: str, keys: DirKeys, f: dict, staging: Path, taken: set, status: StatusLine) -> Path:
    """Downloads and decrypts one uploaded file into the staging folder."""
    name = keys.decrypt_path(f["path_enc"])
    if name is None:
        raise CelomemError("an uploaded file name could not be decrypted (wrong key?)")
    rel = safe_relpath(name)
    target = unique_path(inside(staging, rel), taken)
    target.parent.mkdir(parents=True, exist_ok=True)

    def fetch(index: int) -> bytes:
        body = json.dumps({"ask_id": ask_id, "file_id": f["id"], "index": index}).encode()
        return api.request("POST", "asks/chunk", body, raw=True)

    download_chunks(fetch, keys.file_cipher(unb64u(f["content_salt"])), f["chunk_count"], f["size"],
                    target, str(rel), status)
    return target


def open_path(path: Path) -> bool:
    """Opens a file or folder with the desktop's default app. Best effort:
    returns False where there is no desktop (SSH, no display)."""
    try:
        if sys.platform == "darwin":
            command = ["open", str(path)]
        elif sys.platform.startswith("win"):
            os.startfile(path)  # type: ignore[attr-defined]
            return True
        else:
            if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
                return False
            command = ["xdg-open", str(path)]
        subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
        return True
    except OSError:
        return False


def cmd_ask(args) -> None:
    """Prints an upload link and waits until the files are uploaded and saved.

    Files are staged in a hidden folder inside FOLDER and only moved into place
    once everything arrived, so a cancelled ask leaves nothing behind. The CLI
    heartbeats while it waits; Ctrl-C (or SIGTERM/SIGHUP) cancels the ask at
    once, and if the CLI is killed the link stops working within ~20 seconds.
    """
    dest = Path(args.folder or ".").expanduser().resolve()
    if dest.exists() and not dest.is_dir():
        raise CelomemError(f"{dest} is not a folder")
    dest.mkdir(parents=True, exist_ok=True)
    if not os.access(dest, os.W_OK):
        raise CelomemError(f"can't write to {dest}")

    key = load_key()
    api = Api(server_url(args.server), key)
    keys = DirKeys(os.urandom(32))  # one-off key; only the link carries it
    label = "~" if dest == Path.home() else dest.name or str(dest)
    created = api.call(
        "asks/create",
        label_enc=keys.encrypt_path(label),
        max_bytes=args.max_size,
        max_files=args.max_files,
        timeout_minutes=args.timeout,
    )
    ask_id = created["ask_id"]
    url = f"{api.server}/celomem/upload/{created['token']}#{keys.fragment}"
    staging = dest / f".celomem-ask-{created['token_hint']}"
    deadline = time.monotonic() + args.timeout * 60 if args.timeout else None

    received: dict[str, Path] = {}
    taken: set = set()
    status = StatusLine()
    handlers = {sig: signal.signal(sig, _interrupt) for sig in (signal.SIGTERM, signal.SIGHUP)}
    try:
        err(f"Upload link for {dest}{os.sep} (works until this command ends):")
        show_link(url, args)
        status.show("  waiting for someone to open the link… (Ctrl-C cancels)")
        opened = False
        while True:
            if deadline and time.monotonic() > deadline:
                raise CelomemError(f"nothing complete after {args.timeout} min; cancelled")
            state = api.call("asks/poll", ask_id=ask_id)
            if state["status"] not in ("open", "complete"):
                raise CelomemError(f"the upload link is {state['status']} (lost contact with the server?)")
            if state["claimed_at"] and not opened:
                opened = True
                v = state.get("visitor") or {}
                where = ", ".join(p for p in (v.get("city"), v.get("country")) if p) or "an unknown place"
                status.note(clean(f"  opened from {where} ({device(v.get('user_agent'))})"))
            files = state["files"]
            ready = [f for f in files if f["status"] == "ready" and f["id"] not in received]
            if ready:
                staging.mkdir(exist_ok=True)
            for f in ready:
                received[f["id"]] = receive_file(api, ask_id, keys, f, staging, taken, status)
            if state["status"] == "complete" and all(f["id"] in received for f in files):
                break
            if files:
                up = sum(f["uploaded_bytes"] for f in files)
                total = sum(f["size"] for f in files)
                status.show(f"  receiving: {human(up)} of {human(total)} uploaded, {len(received)}/{len(files)} saved")
            elif opened:
                status.show("  waiting for files…")
            if not ready:
                time.sleep(ASK_POLL_SECONDS)

        saved = []
        placed: set = set()
        for staged in received.values():
            target = unique_path(dest / staged.relative_to(staging), placed)
            target.parent.mkdir(parents=True, exist_ok=True)
            os.replace(staged, target)
            saved.append(target)
        shutil.rmtree(staging, ignore_errors=True)
        api.call("asks/close", ask_id=ask_id)
        status.clear()
        total = sum(p.stat().st_size for p in saved)
        err(f"Received {len(saved)} file{'s' * (len(saved) != 1)} ({human(total)}) in {dest}{os.sep}")
        err("The link is closed and the uploaded copies are deleted from the server.")
        if saved and not args.no_open:
            open_path(saved[0] if len(saved) == 1 else dest)
    except BaseException as exc:
        status.clear()
        try:
            api.request("POST", "asks/cancel", json.dumps({"ask_id": ask_id}).encode(), retries=1)
            cancelled = True
        except Exception:
            cancelled = False
        shutil.rmtree(staging, ignore_errors=True)
        if isinstance(exc, KeyboardInterrupt):
            err("Cancelled: the upload link no longer works, nothing was saved, and anything"
                " uploaded was deleted from the server." if cancelled else
                "Cancelled. The server could not be told; the link stops working within 20 seconds.")
        raise
    finally:
        for sig, handler in handlers.items():
            signal.signal(sig, handler)


def cmd_delete(args) -> None:
    name, sub = split_target(args.target)
    key = load_key()
    api = Api(server_url(args.server), key)

    if not sub:
        info = api.call("dirs/get", name=name)
        size = sum(f["size"] for f in info["files"])
        if not args.yes:
            if not sys.stdin.isatty():
                raise CelomemError("refusing to delete a whole directory without -y")
            answer = input(
                f"Delete {name}/ ({len(info['files'])} files, {human(size)}) and its "
                f"{len(info['links'])} link(s)? [y/N] "
            )
            if answer.strip().lower() not in ("y", "yes"):
                raise CelomemError("cancelled")
        api.call("dirs/delete", name=name)
        err(f"Deleted {name}/ and all its links.")
        return

    keys, info = dir_keys(api, name, key)
    files = decrypted_files(keys, info)
    matches = [f for f in files if f["path"] == sub or f["path"].startswith(sub + "/")]
    if not matches:
        raise CelomemError(f"nothing at {name}/{sub}")
    api.call("files/delete", dir=name, file_ids=[f["id"] for f in matches])
    if len(matches) == 1 and matches[0]["path"] == sub:
        err(f"Deleted {name}/{sub}.")
    else:
        err(f"Deleted {len(matches)} file{'s' * (len(matches) != 1)} under {name}/{sub}/.")


def print_tree(name: str, files: list[dict]) -> None:
    tree: dict = {}
    for f in files:
        node = tree
        parts = f["path"].split("/")
        for part in parts[:-1]:
            node = node.setdefault(part + "/", {})
        node[parts[-1]] = f

    total = sum(f["size"] for f in files)
    print(f"{name}/  ({len(files)} file{'s' * (len(files) != 1)}, {human(total)})")

    def walk(node: dict, indent: str) -> None:
        entries = sorted(node.items(), key=lambda kv: (not kv[0].endswith("/"), kv[0].lower()))
        for i, (label, value) in enumerate(entries):
            last = i == len(entries) - 1
            branch = "└── " if last else "├── "
            if label.endswith("/"):
                print(f"{indent}{branch}{label}")
                walk(value, indent + ("    " if last else "│   "))
            else:
                note = "" if value["status"] == "ready" else "  (incomplete upload)"
                print(f"{indent}{branch}{label}  {human(value['size'])}{note}")

    walk(tree, "")


def folder_view(files: list[dict], folder: str) -> tuple[dict, list[dict]]:
    """The immediate children of a pseudo folder ('' is the top): ({subfolder: its files}, files)."""
    prefix = folder + "/" if folder else ""
    folders: dict[str, list[dict]] = {}
    direct = []
    for f in files:
        if not f["path"].startswith(prefix):
            continue
        rest = f["path"][len(prefix):]
        if "/" in rest:
            folders.setdefault(rest.split("/", 1)[0], []).append(f)
        else:
            direct.append(f)
    return folders, direct


def select(files: list[dict], name: str, sub: str) -> tuple[list[dict], bool]:
    """Files at DIR/sub: ([that file], True) or (everything under that folder, False)."""
    if not sub:
        return files, False
    exact = [f for f in files if f["path"] == sub]
    if exact:
        return exact, True
    inside = [f for f in files if f["path"].startswith(sub + "/")]
    if not inside:
        raise CelomemError(f"nothing at {name}/{sub}")
    return inside, False


def cmd_ls(args) -> None:
    key = load_key()
    api = Api(server_url(args.server), key)
    if not args.target:
        dirs = api.call("dirs/list")["dirs"]
        cache_write("dirs", [d["name"] for d in dirs])
        if args.json:
            print(json.dumps(dirs, indent=2))
            return
        if not dirs:
            err("No shared directories yet. Try: celomem create <name> <files…>")
            return
        table(
            [[d["name"] + "/", str(d["files"]), human(d["bytes"]), f"{d['open_links']}/{d['links']}",
              {True: "on", False: "off"}.get(d.get("notify"), "-"),
              when(d["delete_at"]) if d.get("delete_at") else "after download" if d.get("ephemeral_minutes") else "-",
              when(d["updated_at"])] for d in dirs],
            ["SHARE", "FILES", "SIZE", "OPEN LINKS", "NOTIFY", "DELETES", "UPDATED"],
        )
        return

    name, sub = split_target(args.target)
    keys, info = dir_keys(api, name, key)
    files = decrypted_files(keys, info)
    remember_dir(name, files, info)
    chosen, is_file = select(files, name, sub)
    if args.json:
        print(json.dumps([{k: f[k] for k in ("id", "path", "size", "status", "completed_at")} for f in chosen], indent=2))
        return
    if args.tree:
        print_tree(name + (f"/{sub}" if sub else ""), chosen)
        return

    def row(label: str, f: dict) -> list[str]:
        note = "" if f["status"] == "ready" else "incomplete upload"
        return [label, human(f["size"]), note, when(f["completed_at"] or f["created_at"])]

    if is_file:
        table([row(f"{name}/{sub}", chosen[0])], ["FILE", "SIZE", "", "UPLOADED"])
        return
    folders, direct = folder_view(chosen, sub)
    total = sum(f["size"] for f in chosen)
    print(f"{name}/{sub + '/' if sub else ''}  ({len(chosen)} file{'s' * (len(chosen) != 1)}, {human(total)})")
    rows = []
    for folder in sorted(folders, key=str.lower):
        inner = folders[folder]
        latest = max((f["completed_at"] or f["created_at"] for f in inner), default=None)
        rows.append([folder + "/", human(sum(f["size"] for f in inner)),
                     f"{len(inner)} file{'s' * (len(inner) != 1)}", when(latest)])
    for f in sorted(direct, key=lambda f: f["path"].lower()):
        rows.append(row(f["path"].rsplit("/", 1)[-1], f))
    if not rows:
        err("  (empty)")
        return
    widths = [max(len(r[i]) for r in rows) for i in range(4)]
    for r in rows:
        print("  " + "  ".join(c.ljust(w) if i != 1 else c.rjust(w) for i, (c, w) in enumerate(zip(r, widths))).rstrip())


def cmd_open(args) -> None:
    """Downloads and decrypts a file (or a folder, or a whole directory) and opens it."""
    name, sub = split_target(args.target)
    key = load_key()
    api = Api(server_url(args.server), key)
    keys, info = dir_keys(api, name, key)
    files = [f for f in decrypted_files(keys, info) if f["status"] == "ready"]
    remember_dir(name, files, info)
    chosen, is_file = select(files, name, sub)

    # The local layout keeps the opened item's own name: file.pdf, folder/…, dir/…
    parent = sub.rsplit("/", 1)[0] if "/" in sub else ""
    top = sub.rsplit("/", 1)[-1] if sub else name
    dest = Path(args.output).expanduser().resolve() if args.output else Path(tempfile.mkdtemp(prefix="celomem-"))
    dest.mkdir(parents=True, exist_ok=True)

    status = StatusLine()
    taken: set = set()
    saved = []
    for f in chosen:
        rel = f["path"][len(parent) + 1:] if parent else f["path"]
        if not sub:
            rel = f"{name}/{rel}"
        target = unique_path(dest / safe_relpath(rel), taken)
        target.parent.mkdir(parents=True, exist_ok=True)

        def fetch(index: int, file_id: str = f["id"]) -> bytes:
            body = json.dumps({"dir": name, "file_id": file_id, "index": index}).encode()
            return api.request("POST", "files/chunk", body, raw=True)

        download_chunks(fetch, keys.file_cipher(unb64u(f["content_salt"])), f["chunk_count"], f["size"],
                        target, rel, status)
        saved.append(target)
    status.clear()

    opened = saved[0] if is_file else dest / safe_relpath(top)
    if args.no_open or not open_path(opened):
        err(f"Saved to {opened}")
    print(opened)


def rename_paths(api: Api, name: str, keys: DirKeys, ready: list[dict], chosen: list[dict],
                 src: str, new_root: str, is_file: bool) -> list:
    """Gives `chosen` (the file src, or everything under folder src) new paths
    under new_root, re-encrypting just the names. Refuses existing targets."""
    moving = {f["id"] for f in chosen}
    renames = [(f, new_root if is_file else new_root + f["path"][len(src):]) for f in chosen]
    staying = {f["path"] for f in ready if f["id"] not in moving}
    clashes = [new for _, new in renames if new in staying]
    if clashes:
        raise CelomemError(f"{name}/{clashes[0]} already exists" + (f" (and {len(clashes) - 1} more)" if len(clashes) > 1 else ""))
    api.call("files/rename", dir=name, renames=[
        {"file_id": f["id"], "path_enc": keys.encrypt_path(new), "path_mac": keys.path_mac(new)} for f, new in renames
    ])
    return renames


def cmd_mv(args) -> None:
    """Renames or moves a file or folder inside one share (like mv)."""
    name, src = split_target(args.source)
    dest_name, dst = split_target(args.dest)
    if dest_name != name:
        raise CelomemError("files can only move within a share (each share is encrypted with its own key)")
    if not src:
        raise CelomemError("name a file or folder inside the share to move")
    key = load_key()
    api = Api(server_url(args.server), key)
    keys, info = dir_keys(api, name, key)
    ready = [f for f in decrypted_files(keys, info) if f["status"] == "ready"]
    chosen, is_file = select(ready, name, src)

    # Into an existing folder (or one named with a trailing /) keeps the name, like mv.
    into = args.dest.endswith("/") or not dst or any(f["path"].startswith(dst + "/") for f in ready)
    base = src.rsplit("/", 1)[-1]
    new_root = normalize_remote(f"{dst}/{base}" if into else dst)
    if new_root == src:
        raise CelomemError("source and destination are the same")
    if not is_file and new_root.startswith(src + "/"):
        raise CelomemError("can't move a folder into itself")

    renames = rename_paths(api, name, keys, ready, chosen, src, new_root, is_file)
    if is_file:
        err(f"Moved {name}/{src} -> {name}/{new_root}")
    else:
        err(f"Moved {name}/{src}/ -> {name}/{new_root}/ ({len(renames)} file{'s' * (len(renames) != 1)})")


# --------------------------------------------------------------- notify


def cmd_toggle_notify(args) -> None:
    name, _ = split_target(args.target)
    api = Api(server_url(args.server), load_key())
    fields = {"on": True} if args.on else {"on": False} if args.off else {}
    result = api.call("dirs/notify", name=name, **fields)
    if result["notify"]:
        err(f"Email notifications for {name}/ are on: every new visitor of its links emails {result['to']}.")
        if not result.get("email_configured", True):
            err("  but email isn't set up on the server yet (RESEND_API_KEY and CELOMEM_OWNER_EMAIL; "
                "see `celomem status`).")
    else:
        err(f"Email notifications for {name}/ are off.")


LINK_ACTIONS = ["ls", "add", "edit", "revoke", "delete", "show", "send"]
ID_ACTIONS = ("edit", "revoke", "delete", "show", "send")
ONE_ID_ACTIONS = ("show", "send")
EMAIL_RE = re.compile(r"[^\s@<>(),;:\"]+@[^\s@<>(),;:\"]+\.[^\s@<>(),;:\"]+")

# A link id is the start of a base64url token, so older ones can begin with "-"
# (-K7dh2), which argparse would take for an option. run() marks such words
# after `link SHARE edit|revoke|delete|show|send` before parsing (not option
# values like a --message); cmd_link unmarks them.
_ID_MARK = "\x00"
_DASH_ID = re.compile(r"-[A-Za-z0-9_][A-Za-z0-9_-]{4}")
_VALUE_OPTIONS = {"--to", "-m", "--message", "--ttl", "--expires", "--timeout", "--source"}


def _mark_dash_ids(argv: list[str]) -> list[str]:
    if "link" not in argv:
        return argv
    i = argv.index("link")
    if len(argv) < i + 3 or argv[i + 2] not in ID_ACTIONS:
        return argv
    out = argv[: i + 3]
    for word in argv[i + 3:]:
        if out[-1] in _VALUE_OPTIONS and word.startswith("-"):
            # A value like `-m -thanks`: argparse would take it for an option, `-m=-thanks` it accepts.
            option = out.pop()
            out.append(f"{option}={word}" if option.startswith("--") else option + word)
        elif _DASH_ID.fullmatch(word) and out[-1] not in _VALUE_OPTIONS:
            out.append(_ID_MARK + word)
        else:
            out.append(word)
    return out


def _link_changes(args) -> dict:
    changes: dict = {}
    if args.ttl is not None:
        changes["max_uses"] = args.ttl
    if args.timeout is not None:
        changes["session_minutes"] = args.timeout
    if args.expires == "never":
        changes["never_expires"] = True
    elif args.expires is not None:
        try:
            changes["expires_in_seconds"] = parse_duration(args.expires)
        except argparse.ArgumentTypeError as exc:
            raise CelomemError(f"--expires: {exc} (or never)")
    if not changes:
        raise CelomemError("say what to change: --ttl N, --expires 30d (or never), --timeout 2h")
    problem = link_option_problem(argparse.Namespace(
        ttl=changes.get("max_uses", 1),
        timeout=changes.get("session_minutes", 30),
        expires=changes.get("expires_in_seconds"),
    ))
    if problem:
        raise CelomemError(problem)
    return changes


def cmd_link(args) -> None:
    """A share's links: ls, add, edit, revoke, delete, show, send."""
    name, _ = split_target(args.target)
    action = args.action or "ls"
    key = load_key()
    api = Api(server_url(args.server), key)
    if action == "ls":
        print_links(api, name, getattr(args, "json", False))
        return
    if action == "add":
        keys, _info = dir_keys(api, name, key)
        show_link(make_link(api, name, keys, args), args)
        return
    if action in ONE_ID_ACTIONS:
        keys, info = dir_keys(api, name, key)
        args.id = args.id.removeprefix(_ID_MARK)
        found = [l for l in info["links"] if l["token_hint"] == args.id[:6]]
        if not found:
            raise CelomemError(f"no link {args.id} in {name}/ (list them with: link)")
        link = found[0]
        hint = link["token_hint"]
        token = keys.decrypt_token(link["token_enc"]) if link.get("token_enc") else None
        if not token:
            what = "shown again" if action == "show" else "sent"
            raise CelomemError(f"{hint} was made before links were kept, so it can't be {what}. "
                               "Make a new one with: link add")
        url = link_url(api, name, token, link.get("source"), keys)
        if action == "show":
            if link.get("revoked_at"):
                err(f"Note: {hint} is revoked, so it no longer opens.")
            show_link(url, args)
        else:
            send_link(api, name, link, url, args)
        return

    ids, everything = [i.removeprefix(_ID_MARK) for i in args.ids], args.all
    if not ids and not everything:
        raise CelomemError(f"name the links to {action} (list them with: link), or pass --all")
    if action == "edit":
        result = api.call("tokens/update", dir=name, hints=ids, all=everything, **_link_changes(args))
        if result["skipped_revoked"]:
            err(f"Skipped revoked link(s): {', '.join(result['skipped_revoked'])}")
        err(f"Changed {len(result['updated'])} link(s).")
        print_links(api, name, False)
    elif action == "revoke":
        revoked = api.call("tokens/revoke", dir=name, hints=ids, all=everything)["revoked"]
        err(f"Revoked {len(revoked)} link(s){': ' + ', '.join(revoked) if revoked else ''}.")
    elif action == "delete":
        if everything and sys.stdin.isatty():
            if input(f"Delete every link of {name}/? [y/N] ").strip().lower() not in ("y", "yes"):
                raise CelomemError("cancelled")
        deleted = api.call("tokens/delete", dir=name, hints=ids, all=everything)["deleted"]
        err(f"Deleted {len(deleted)} link(s){': ' + ', '.join(deleted) if deleted else ''}.")


# -------------------------------------------------------------- explorer


class Explorer:
    """`celomem browse`: an interactive remote file explorer, like sftp."""

    COMMANDS = ["cd", "ls", "tree", "pwd", "mkdir", "open", "get", "put", "rm", "mv",
                "link", "notify", "log", "lcd", "lls", "lpwd", "clear", "help", "exit"]
    HELP = """\
  ls [PATH]           list a folder (tree PATH: everything below)
  cd PATH             go into a share or folder (.., /, relative or /share/folder)
  mkdir NAME          at / a new share; inside a share a folder (kept once it has files)
  open PATH           download, decrypt and open a file or folder
  get PATH [LOCAL]    download into LOCAL (default: the local folder, see lcd)
  put LOCAL...        upload files or folders here (put -f replaces existing ones)
  rm PATH             delete a file or folder (asks first for folders and shares)
  mv PATH NEW         rename or move a file or folder within the share
  link [ls]           this share's links: uses, window, source, status, expiry
  link add [OPTIONS]  a new link (+ QR): --ttl N, --timeout 2h, --expires 30d, --source TEXT, --no-ip-reuse
  link edit LINK …    change links: --ttl N (total opens), --expires 30d|never, --timeout 2h (or --all)
  link revoke LINK    turn a link off; it stays listed (or --all)
  link delete LINK    remove a link completely (or --all)
  link show LINK      show a link again, with its QR code
  link send LINK --to EMAIL [-m TEXT]
                      email a link (--to again for more people; -m adds a note)
  notify [--on|--off] email me when someone opens this share's links (toggles)
  log                 who opened and downloaded what
  lcd DIR, lls, lpwd  local folder for put and get
  clear               clear the screen (or Ctrl-L)
  exit                (or Ctrl-D)
Tab completes commands, remote paths and local paths."""

    def __init__(self, server_flag: str | None, start: str | None):
        self.server_flag = server_flag
        self.key = load_key()
        self.api = Api(server_url(server_flag), self.key)
        self.share: str | None = None
        self.folder = ""
        self.listing: dict[str, tuple[float, list[str], list[str]]] = {}
        self.virtual: set[tuple[str, str]] = set()  # folders made with mkdir, not yet holding files
        self.matches: list[str] = []
        if start:
            self.cd(start)

    # -- remote state
    def shares(self) -> list[str]:
        if "/" not in self.listing or time.time() - self.listing["/"][0] > CACHE_SECONDS:
            names = [d["name"] for d in self.api.call("dirs/list")["dirs"]]
            self.listing["/"] = (time.time(), names, [])
        return self.listing["/"][1]

    def paths(self, share: str) -> list[str]:
        cached = self.listing.get(share)
        if not cached or time.time() - cached[0] > CACHE_SECONDS:
            keys, info = dir_keys(self.api, share, self.key)
            files = decrypted_files(keys, info)
            ready = [f["path"] for f in files if f["status"] == "ready"]
            hints = [l["token_hint"] for l in info["links"]]
            self.listing[share] = (time.time(), ready, hints)
        return self.listing[share][1]

    def forget(self) -> None:
        self.listing.clear()
        clear_cache()

    # -- paths
    def resolve(self, arg: str) -> tuple[str | None, str]:
        """'/share/a', 'a/b', '..' -> (share or None, folder-or-file path inside it)."""
        parts = [] if arg.startswith("/") else ([self.share] + self.folder.split("/") if self.share else [])
        for part in arg.split("/"):
            if part in ("", "."):
                continue
            if part == "..":
                if parts:
                    parts.pop()
            else:
                parts.append(part)
        parts = [p for p in parts if p]
        return (parts[0], "/".join(parts[1:])) if parts else (None, "")

    def kind(self, share: str | None, path: str) -> str:
        """'root', 'share', 'folder', 'file' or 'missing'."""
        if share is None:
            return "root"
        if share not in self.shares():
            return "missing"
        if not path:
            return "share"
        paths = self.paths(share)
        if path in paths:
            return "file"
        if any(p.startswith(path + "/") for p in paths):
            return "folder"
        if any(s == share and (v == path or v.startswith(path + "/")) for s, v in self.virtual):
            return "folder"
        return "missing"

    def target(self, arg: str | None) -> str:
        share, path = self.resolve(arg or ".")
        if share is None:
            raise CelomemError("that is the list of shares; name a share")
        return f"{share}/{path}" if path else share

    def location(self) -> str:
        return "/" + "/".join(p for p in (self.share, self.folder) if p)

    # -- commands
    def cd(self, arg: str) -> None:
        share, path = self.resolve(arg)
        what = self.kind(share, path)
        if what == "missing":
            raise CelomemError(f"no such share or folder: {arg}")
        if what == "file":
            raise CelomemError(f"{arg} is a file (try open {arg})")
        self.share, self.folder = share, path

    def call(self, func, mutating: bool = False, **fields) -> None:
        """Runs a command function as if it came from the command line."""
        try:
            func(argparse.Namespace(server=self.server_flag, command=func.__name__[4:], **fields))
        finally:
            if mutating:
                self.forget()

    def run(self, argv: list[str], mutating: bool = False) -> None:
        argv = (["--server", self.server_flag] if self.server_flag else []) + argv
        try:
            run(argv)
        except SystemExit:
            pass
        if mutating:
            self.forget()

    def need_share(self) -> str:
        if not self.share:
            raise CelomemError("cd into a share first")
        return self.share

    def do(self, words: list[str]) -> bool:
        command, rest = words[0], words[1:]
        if command in ("exit", "quit", "q"):
            return False
        if command in ("help", "?"):
            print(self.HELP)
        elif command == "pwd":
            print(self.location())
        elif command == "cd":
            self.cd(rest[0] if rest else "/")
        elif command in ("ls", "tree"):
            share, path = self.resolve(rest[0] if rest else ".")
            what = self.kind(share, path)
            if what == "missing":
                raise CelomemError(f"nothing at {rest[0] if rest else '.'}")
            if share is None:
                self.call(cmd_ls, target=None, tree=False, json=False)
            elif what == "folder" and not any(p.startswith(path + "/") for p in self.paths(share)):
                print(f"{share}/{path}/  (empty; kept once it has files)")
            else:
                self.call(cmd_ls, target=f"{share}/{path}" if path else share, tree=command == "tree", json=False)
        elif command == "mkdir":
            if not rest:
                raise CelomemError("mkdir NAME")
            share, path = self.resolve(rest[0])
            if share is None:
                raise CelomemError("mkdir NAME")
            if not path:
                if share in self.shares():
                    raise CelomemError(f"{share}/ already exists")
                if not DIR_RE.match(share):
                    raise CelomemError("share names use letters, digits, '.', '_' and '-' (max 64)")
                self.api.call("dirs/create", name=share)
                self.forget()
                err(f"Created the share {share}/")
            else:
                if self.kind(share, path) != "missing":
                    raise CelomemError(f"{share}/{path} already exists")
                self.virtual.add((share, normalize_remote(path)))
                err(f"Created {share}/{path}/ (it is kept once it has files)")
        elif command == "open":
            self.call(cmd_open, target=self.target(rest[0] if rest else None), output=None, no_open=False)
        elif command == "get":
            if not rest:
                raise CelomemError("get PATH [LOCAL]")
            self.call(cmd_open, target=self.target(rest[0]), output=rest[1] if len(rest) > 1 else ".", no_open=True)
        elif command == "put":
            force = "-f" in rest
            local = [w for w in rest if w != "-f"]
            if not local:
                raise CelomemError("put LOCAL... (files or folders)")
            here = self.need_share() + (f"/{self.folder}" if self.folder else "")
            self.call(cmd_add, mutating=True, target=here, paths=local, force=force, link=False, jobs=12)
            self.virtual = {(s, v) for s, v in self.virtual if s != self.share}
        elif command == "rm":
            if not rest:
                raise CelomemError("rm PATH")
            share, path = self.resolve(rest[0])
            what = self.kind(share, path)
            if what in ("missing", "root"):
                raise CelomemError(f"nothing at {rest[0]}")
            if what == "folder" and not any(p.startswith(path + "/") for p in self.paths(share)):
                self.virtual = {(s, v) for s, v in self.virtual if not (s == share and (v == path or v.startswith(path + "/")))}
                return True
            if what != "file":
                count = len(self.paths(share)) if what == "share" else sum(
                    p.startswith(path + "/") for p in self.paths(share))
                label = f"the share {share}/ and its links" if what == "share" else f"{share}/{path}/"
                if input(f"Delete {label} ({count} file{'s' * (count != 1)})? [y/N] ").strip().lower() not in ("y", "yes"):
                    return True
            self.call(cmd_delete, mutating=True, target=f"{share}/{path}" if path else share, yes=True)
            if self.kind(self.share, self.folder) == "missing":  # we were inside what got deleted
                self.share, self.folder = share if path else None, ""
        elif command == "mv":
            if len(rest) != 2:
                raise CelomemError("mv PATH NEW")
            source, dest = self.target(rest[0]), self.target(rest[1])
            self.call(cmd_mv, mutating=True, source=source,
                      dest=dest + ("/" if rest[1].endswith("/") and "/" in dest else ""))
        elif command == "link":
            action = rest[0] if rest else "ls"
            if action not in LINK_ACTIONS:
                raise CelomemError("link [ls] | link add | link edit LINK | link revoke LINK | "
                                   "link delete LINK | link show LINK | link send LINK --to EMAIL (see help)")
            self.run(["link", self.need_share(), action, *rest[1:]], mutating=action not in ("ls", "show", "send"))
        elif command == "log":
            self.call(cmd_log, target=self.need_share(), limit=50, json=False)
        elif command == "notify":
            self.run(["toggle-notify", self.need_share(), *rest])
        elif command == "lcd":
            os.chdir(os.path.expanduser(rest[0] if rest else "~"))
            print(os.getcwd())
        elif command == "lpwd":
            print(os.getcwd())
        elif command == "lls":
            subprocess.call(["ls", *rest])
        elif command in ("clear", "cls"):
            if sys.stdout.isatty():
                sys.stdout.write("\033[H\033[2J\033[3J")  # home, clear screen and scrollback
                sys.stdout.flush()
        else:
            raise CelomemError(f"unknown command {command} (try help)")
        return True

    # -- Tab completion (readline)
    def _remote_words(self, cur: str, folders_only: bool) -> list[str]:
        base, _, partial = cur.rpartition("/")
        share, path = self.resolve(base if base or not cur.startswith("/") else "/")
        prefix = (base + "/") if base or cur.startswith("/") else ""
        if share is None:
            return [f"{prefix}{n}/" for n in self.shares() if n.startswith(partial)]
        out = set()
        inner = path + "/" if path else ""
        for p in self.paths(share) + [f"{v}/\0" for s, v in self.virtual if s == share]:
            if not p.startswith(inner):
                continue
            child, slash, _ = p[len(inner):].partition("/")
            if child.startswith(partial) and child != "\0":
                if slash:
                    out.add(f"{prefix}{child}/")
                elif not folders_only:
                    out.add(f"{prefix}{child} ")
        return sorted(out)

    @staticmethod
    def _local_words(cur: str, folders_only: bool) -> list[str]:
        import glob
        out = []
        for match in sorted(glob.glob(os.path.expanduser(cur) + "*")):
            shown = cur + match[len(os.path.expanduser(cur)):]
            if os.path.isdir(match):
                out.append(shown + "/")
            elif not folders_only:
                out.append(shown + " ")
        return out

    def _candidates(self, line: str) -> tuple[list[str], int]:
        start, escaped = 0, False
        for i, ch in enumerate(line):  # start of the word being typed (after the last unescaped space)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch.isspace():
                start = i + 1
        words = _split_line(line) or [""]
        cur = words[-1]
        if len(words) == 1:
            return [c + " " for c in self.COMMANDS if c.startswith(cur)], start
        command, position = words[0], len(words) - 2
        if command in ("ls", "tree", "open", "rm") or (command in ("get", "mv") and position == 0) \
                or (command == "mv" and position == 1):
            found = self._remote_words(cur, folders_only=False)
        elif command == "cd":
            found = self._remote_words(cur, folders_only=True)
        elif command == "put" or (command == "get" and position == 1):
            found = self._local_words(cur, folders_only=command == "get")
        elif command == "lcd":
            found = self._local_words(cur, folders_only=True)
        elif command == "link" and position == 0:
            found = [a + " " for a in LINK_ACTIONS if a.startswith(cur)]
        elif command == "link" and position >= 1 and words[1] in ID_ACTIONS and self.share \
                and not (words[1] in ONE_ID_ACTIONS and position > 1):
            self.paths(self.share)
            found = [h + " " for h in self.listing[self.share][2] if h.startswith(cur) and h not in words[2:-1]]
        else:
            found = []
        return found, start

    def complete(self, text: str, state: int):
        if state == 0:
            try:
                import readline
                line = readline.get_line_buffer()[: readline.get_endidx()]
                found, start = self._candidates(line)
                begin = readline.get_begidx()
                # Escape spaces (the trailing one ends the word) and return what replaces `text`.
                escaped = [w[:-1].replace("\\", "\\\\").replace(" ", "\\ ") + w[-1]
                           if w.endswith((" ", "/")) else w.replace(" ", "\\ ") for w in found]
                self.matches = [w[begin - start:] for w in escaped]
            except Exception:
                self.matches = []
        return self.matches[state] if state < len(self.matches) else None

    def loop(self) -> None:
        try:
            import readline
            readline.set_completer_delims(" \t\n")
            readline.set_completer(self.complete)
            readline.parse_and_bind("tab: complete")
            readline.parse_and_bind("set show-all-if-ambiguous on")
            history = HOME / "history"
            try:
                readline.read_history_file(history)
            except OSError:
                pass
        except ImportError:
            readline, history = None, None
        print(f"celomem browser on {self.api.server}. Type help for commands, Tab to complete.")
        try:
            while True:
                try:
                    line = input(f"celomem:{self.location()}> ")
                except EOFError:
                    print()
                    break
                except KeyboardInterrupt:
                    print()
                    continue
                words = _split_line(line.strip()) if line.strip() else []
                words = [w for w in words if w != ""]
                if not words:
                    continue
                try:
                    if not self.do(words):
                        break
                except CelomemError as exc:
                    err(f"celomem: {exc}")
                except KeyboardInterrupt:
                    print()
        finally:
            if readline and history:
                try:
                    HOME.mkdir(mode=0o700, parents=True, exist_ok=True)
                    readline.set_history_length(1000)
                    readline.write_history_file(history)
                except OSError:
                    pass


def cmd_browse(args) -> None:
    Explorer(args.server, args.target).loop()


# ------------------------------------------------------------------- mount
# `celomem mount`: your shares as a folder in the desktop's file manager. A
# small WebDAV server on the loopback interface; Files (Nautilus) and every
# GVfs app open dav://celomem.localhost:PORT/. The top level is a fake root:
# each share is a folder there, and a new folder there is a new share. Files
# are encrypted and decrypted here, as everywhere else in celomem, and only
# processes of this user may connect (checked in the kernel's socket table).

MOUNT_PORT = 47800
MOUNT_TTL = 5  # seconds a listing is reused (file managers list folders a lot)


class DavError(Exception):
    def __init__(self, status: int, message: str = ""):
        super().__init__(message)
        self.status = status


def _peer_uid(client_port: int, server_port: int) -> int | None:
    """uid owning the client end of a loopback TCP connection (Linux), or None."""
    for table in ("/proc/net/tcp6", "/proc/net/tcp"):
        try:
            rows = Path(table).read_text().splitlines()[1:]
        except OSError:
            continue
        for row in rows:
            fields = row.split()
            if len(fields) > 7 and int(fields[1].rsplit(":", 1)[1], 16) == client_port \
                    and int(fields[2].rsplit(":", 1)[1], 16) == server_port:
                return int(fields[7])
    return None


class MountState:
    def __init__(self, server_flag: str | None):
        self.key = load_key()
        self.api = Api(server_url(server_flag), self.key)
        self.lock = threading.RLock()
        self.root: tuple[float, dict] | None = None
        self.listings: dict[str, tuple[float, DirKeys, list[dict]]] = {}
        self.empty: set[tuple[str, str]] = set()  # folders made in the file manager, still without files
        self.pending: dict[tuple[str, str], Path] = {}  # files being uploaded: readable meanwhile
        self.tmp = Path(tempfile.mkdtemp(prefix="celomem-mount-"))

    def shares(self) -> dict:
        with self.lock:
            if not self.root or time.time() - self.root[0] > MOUNT_TTL:
                self.root = (time.time(), {d["name"]: d for d in self.api.call("dirs/list")["dirs"]})
            return self.root[1]

    def share(self, name: str) -> tuple[DirKeys, list[dict]]:
        with self.lock:
            cached = self.listings.get(name)
            if cached and time.time() - cached[0] <= MOUNT_TTL:
                return cached[1], cached[2]
        keys, info = dir_keys(self.api, name, self.key)
        files = [f for f in decrypted_files(keys, info) if f["status"] == "ready"]
        with self.lock:
            self.listings[name] = (time.time(), keys, files)
        return keys, files

    def changed(self, *names: str) -> None:
        with self.lock:
            self.root = None
            for name in names:
                self.listings.pop(name, None)
        clear_cache()

    @staticmethod
    def split(url_path: str) -> list[str]:
        return [p for p in unquote(urlsplit(url_path).path).split("/") if p]

    def node(self, url_path: str) -> dict | None:
        parts = self.split(url_path)
        if not parts:
            return {"kind": "root", "name": "celomem", "dir": True, "mtime": None, "size": 0}
        share, path = parts[0], "/".join(parts[1:])
        overview = self.shares().get(share)
        if overview is None:
            return None
        if not path:
            return {"kind": "share", "share": share, "path": "", "name": share, "dir": True,
                    "mtime": overview["updated_at"], "size": 0}
        local = self.pending.get((share, path))
        if local is not None and local.exists():
            stat = local.stat()
            return {"kind": "file", "share": share, "path": path, "name": parts[-1], "dir": False,
                    "mtime": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat(), "size": stat.st_size,
                    "file": {"id": f"pending-{stat.st_ino}"}, "local": local}
        keys, files = self.share(share)
        for f in files:
            if f["path"] == path:
                return {"kind": "file", "share": share, "path": path, "name": parts[-1], "dir": False,
                        "mtime": f["completed_at"], "size": f["size"], "file": f, "keys": keys}
        inside = [f for f in files if f["path"].startswith(path + "/")]
        if inside or any(s == share and (v == path or v.startswith(path + "/")) for s, v in self.empty):
            mtime = max((f["completed_at"] for f in inside), default=None)
            return {"kind": "folder", "share": share, "path": path, "name": parts[-1], "dir": True,
                    "mtime": mtime, "size": 0, "files": inside}
        return None

    def children(self, node: dict) -> list[dict]:
        if node["kind"] == "root":
            return [{"name": name, "dir": True, "mtime": d["updated_at"], "size": 0}
                    for name, d in sorted(self.shares().items())]
        share, path = node["share"], node["path"]
        _, files = self.share(share)
        prefix = path + "/" if path else ""
        entries: dict[str, dict] = {}
        for f in files:
            if not f["path"].startswith(prefix):
                continue
            child, slash, _ = f["path"][len(prefix):].partition("/")
            if slash:
                entry = entries.setdefault(child, {"name": child, "dir": True, "mtime": None, "size": 0})
                entry["mtime"] = max(filter(None, [entry["mtime"], f["completed_at"]]), default=None)
            else:
                entries[child] = {"name": child, "dir": False, "mtime": f["completed_at"], "size": f["size"], "file": f}
        for s, v in self.empty:
            if s == share and v.startswith(prefix):
                child = v[len(prefix):].split("/")[0]
                if child:
                    entries.setdefault(child, {"name": child, "dir": True, "mtime": None, "size": 0})
        for (s, v), local in list(self.pending.items()):
            if s == share and v.startswith(prefix) and local.exists():
                child, slash, _ = v[len(prefix):].partition("/")
                if slash:
                    entries.setdefault(child, {"name": child, "dir": True, "mtime": None, "size": 0})
                else:
                    stat = local.stat()
                    entries[child] = {"name": child, "dir": False, "size": stat.st_size,
                                      "mtime": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat(),
                                      "file": {"id": f"pending-{stat.st_ino}"}}
        return sorted(entries.values(), key=lambda e: e["name"].lower())

    def fetcher(self, share: str, f: dict):
        def fetch(index: int) -> bytes:
            body = json.dumps({"dir": share, "file_id": f["id"], "index": index}).encode()
            return self.api.request("POST", "files/chunk", body, raw=True)
        return fetch

    def files_under(self, node: dict) -> list[dict]:
        return [node["file"]] if node["kind"] == "file" else node.get("files") or []


class DavHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "celomem"

    def log_message(self, format, *args):  # quiet; changes are reported by note()
        pass

    @property
    def state(self) -> MountState:
        return self.server.state  # type: ignore[attr-defined]

    def note(self, text: str) -> None:
        err(f"  {datetime.now().strftime('%H:%M:%S')}  {text}")

    # -- plumbing
    def body(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            while True:
                size = int(self.rfile.readline().split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                        pass
                    return
                remaining = size
                while remaining:
                    block = self.rfile.read(min(remaining, 1 << 20))
                    if not block:
                        raise ConnectionError("body ended early")
                    remaining -= len(block)
                    yield block
                self.rfile.readline()
        else:
            remaining = int(self.headers.get("Content-Length") or 0)
            while remaining > 0:
                block = self.rfile.read(min(remaining, 1 << 20))
                if not block:
                    raise ConnectionError("body ended early")
                remaining -= len(block)
                yield block

    def drain(self) -> None:
        for _ in self.body():
            pass

    def send(self, status: int, body: bytes = b"", headers: dict | None = None) -> None:
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def handle_request(self, method) -> None:
        # A web page can point its own domain at 127.0.0.1 (DNS rebinding) and then
        # read from this server as same-origin. Its requests carry its own Host.
        port_ = self.server.server_address[1]
        host = (self.headers.get("Host") or "").strip().lower()
        if host not in {f"{name}:{port_}" for name in ("celomem.localhost", "localhost", "127.0.0.1", "[::1]")}:
            self.close_connection = True
            return self.send(403, b"wrong Host for celomem mount")
        port = self.client_address[1]
        uid = _peer_uid(port, self.server.server_address[1])
        if uid is not None and uid != os.getuid():
            self.close_connection = True
            return self.send(403, b"only the user running celomem mount may connect")
        try:
            method()
        except DavError as exc:
            if exc.args and exc.args[0]:
                self.note(f"refused {self.command} {unquote(urlsplit(self.path).path)}: {exc.args[0]}")
            self.close_connection = True
            self.send(exc.status, (exc.args[0] if exc.args else "").encode())
        except (BrokenPipeError, ConnectionResetError, ConnectionError):
            self.close_connection = True
        except CelomemError as exc:
            self.note(f"failed {self.command} {unquote(urlsplit(self.path).path)}: {exc}")
            self.close_connection = True
            try:
                self.send(502, str(exc).encode())
            except OSError:
                pass

    # -- WebDAV
    def do_OPTIONS(self):
        self.handle_request(lambda: (self.drain(), self.send(200, headers={
            "DAV": "1", "MS-Author-Via": "DAV",
            "Allow": "OPTIONS, PROPFIND, PROPPATCH, GET, HEAD, PUT, DELETE, MKCOL, MOVE, COPY"})))

    def do_PROPFIND(self):
        self.handle_request(self._propfind)

    def do_PROPPATCH(self):
        def proppatch():
            self.drain()
            if not self.state.node(self.path):
                raise DavError(404)
            body = ('<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:"><D:response>'
                    f"<D:href>{xml_escape(urlsplit(self.path).path)}</D:href><D:propstat><D:prop/>"
                    "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>")
            self.send(207, body.encode(), {"Content-Type": 'application/xml; charset="utf-8"'})
        self.handle_request(proppatch)

    def do_GET(self):
        self.handle_request(self._get)

    def do_HEAD(self):
        self.handle_request(self._get)

    def do_PUT(self):
        self.handle_request(self._put)

    def do_DELETE(self):
        self.handle_request(self._delete)

    def do_MKCOL(self):
        self.handle_request(self._mkcol)

    def do_MOVE(self):
        self.handle_request(lambda: self._move(copy=False))

    def do_COPY(self):
        self.handle_request(lambda: self._move(copy=True))

    def _entry_xml(self, href: str, e: dict) -> str:
        mtime = parse_time(e.get("mtime")) or datetime(2026, 1, 1, tzinfo=timezone.utc)
        props = [
            f"<D:displayname>{xml_escape(e['name'])}</D:displayname>",
            f"<D:getlastmodified>{email.utils.format_datetime(mtime.astimezone(timezone.utc), usegmt=True)}</D:getlastmodified>",
            f"<D:creationdate>{mtime.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}</D:creationdate>",
        ]
        if e["dir"]:
            props.append("<D:resourcetype><D:collection/></D:resourcetype>")
        else:
            kind = mimetypes.guess_type(e["name"])[0] or "application/octet-stream"
            props += ["<D:resourcetype/>", f"<D:getcontentlength>{e['size']}</D:getcontentlength>",
                      f"<D:getcontenttype>{kind}</D:getcontenttype>", f'<D:getetag>"{e["file"]["id"]}"</D:getetag>']
        return (f"<D:response><D:href>{xml_escape(href)}</D:href><D:propstat><D:prop>{''.join(props)}</D:prop>"
                "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>")

    def _propfind(self):
        self.drain()
        node = self.state.node(self.path)
        if node is None:
            raise DavError(404)
        base = urlsplit(self.path).path
        if node["dir"] and not base.endswith("/"):
            base += "/"
        parts = [self._entry_xml(base, node)]
        if node["dir"] and self.headers.get("Depth", "1") != "0":
            for child in self.state.children(node):
                parts.append(self._entry_xml(base + quote(child["name"], safe="") + ("/" if child["dir"] else ""), child))
        body = ('<?xml version="1.0" encoding="utf-8"?>\n<D:multistatus xmlns:D="DAV:">'
                + "".join(parts) + "</D:multistatus>")
        self.send(207, body.encode(), {"Content-Type": 'application/xml; charset="utf-8"'})

    def _get(self):
        node = self.state.node(self.path)
        if node is None:
            raise DavError(404)
        if node["dir"]:
            names = [c["name"] + ("/" if c["dir"] else "") for c in self.state.children(node)]
            return self.send(200, ("\n".join(names) + "\n").encode(), {"Content-Type": "text/plain; charset=utf-8"})
        if "local" in node:  # still uploading: answer from the local copy
            data = node["local"].read_bytes()
            return self.send(200, data, {"Content-Type": mimetypes.guess_type(node["name"])[0] or "application/octet-stream"})
        f = node["file"]
        size, chunk = f["size"], f["chunk_size"]
        start, end, status = 0, size - 1, 200
        wanted = self.headers.get("Range")
        if wanted and size:
            m = re.fullmatch(r"bytes=(\d*)-(\d*)", wanted.strip())
            if m and (m.group(1) or m.group(2)):
                if m.group(1):
                    start = int(m.group(1))
                    end = min(int(m.group(2)), size - 1) if m.group(2) else size - 1
                else:
                    start = max(0, size - int(m.group(2)))
                if start > end or start >= size:
                    return self.send(416, headers={"Content-Range": f"bytes */{size}"})
                status = 206
        headers = {
            "Content-Type": mimetypes.guess_type(node["name"])[0] or "application/octet-stream",
            "Last-Modified": email.utils.format_datetime(
                (parse_time(f["completed_at"]) or datetime.now(timezone.utc)).astimezone(timezone.utc), usegmt=True),
            "ETag": f'"{f["id"]}"',
            "Accept-Ranges": "bytes",
            "Content-Length": str(end - start + 1 if size else 0),
        }
        if status == 206:
            headers["Content-Range"] = f"bytes {start}-{end}/{size}"
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        if self.command == "HEAD" or not size:
            return
        cipher = node["keys"].file_cipher(unb64u(f["content_salt"]))
        self.close_connection = True  # if anything fails mid-stream, the client must notice
        for i, plain in plain_chunks(self.state.fetcher(node["share"], f), cipher, f["chunk_count"],
                                     start // chunk, end // chunk, label=node["path"]):
            offset = i * chunk
            self.wfile.write(plain[max(start - offset, 0):min(end - offset + 1, len(plain))])
        self.close_connection = False

    def _target(self, url_path: str) -> tuple[str, str]:
        parts = self.state.split(url_path)
        if len(parts) < 2:
            raise DavError(403, "files go inside a share folder")
        share = parts[0]
        if share not in self.state.shares():
            raise DavError(409, f"no share named {share}")
        return share, normalize_remote("/".join(parts[1:]))

    def _put(self):
        share, path = self._target(self.path)
        existing = self.state.node(self.path)
        if existing and existing["dir"]:
            self.drain()
            raise DavError(405, "that is a folder")
        tmp = self.state.tmp / f"put-{threading.get_ident()}-{time.monotonic_ns()}"
        try:
            with open(tmp, "wb") as out:
                for block in self.body():
                    out.write(block)
            with self.state.lock:
                self.state.pending[(share, path)] = tmp
            keys, _ = self.state.share(share)
            upload(self.state.api, share, keys, [(tmp, path)], 12, quiet=True)
            size = tmp.stat().st_size
            self.state.changed(share)
        finally:
            with self.state.lock:
                if self.state.pending.get((share, path)) == tmp:
                    del self.state.pending[(share, path)]
            tmp.unlink(missing_ok=True)
        with self.state.lock:
            self.state.empty = {(s, v) for s, v in self.state.empty if not (s == share and path.startswith(v + "/"))}
        self.state.changed(share)
        self.note(f"saved {share}/{path} ({human(size)})")
        self.send(204 if existing else 201)

    def _delete(self):
        self.drain()
        node = self.state.node(self.path)
        if node is None:
            raise DavError(404)
        if node["kind"] == "root":
            raise DavError(403, "can't delete the root")
        share = node["share"]
        if node["kind"] == "share":
            self.state.api.call("dirs/delete", name=share)
            self.note(f"deleted the share {share}/ and its links")
        else:
            ids = [f["id"] for f in self.state.files_under(node)]
            if ids:
                self.state.api.call("files/delete", dir=share, file_ids=ids)
            path = node["path"]
            with self.state.lock:
                self.state.empty = {(s, v) for s, v in self.state.empty
                                    if not (s == share and (v == path or v.startswith(path + "/")))}
            self.note(f"deleted {share}/{path}" + ("/" if node["dir"] else ""))
        self.state.changed(share)
        self.send(204)

    def _mkcol(self):
        self.drain()
        parts = self.state.split(self.path)
        if not parts:
            raise DavError(405)
        if self.state.node(self.path):
            raise DavError(405, "already exists")
        if len(parts) == 1:
            if not DIR_RE.match(parts[0]):
                raise DavError(403, "share names use letters, digits, '.', '_' and '-' (max 64)")
            self.state.api.call("dirs/create", name=parts[0])
            self.state.changed()
            self.note(f"created the share {parts[0]}/")
        else:
            share, path = self._target(self.path)
            with self.state.lock:
                self.state.empty.add((share, path))
            self.note(f"created {share}/{path}/ (kept once it has files)")
        self.send(201)

    def _move(self, copy: bool):
        self.drain()
        destination = self.headers.get("Destination")
        if not destination:
            raise DavError(400, "no Destination")
        src = self.state.node(self.path)
        if src is None:
            raise DavError(404)
        if src["kind"] in ("root", "share"):
            raise DavError(403, "shares can't be renamed, moved or copied (their names are in the links)")
        dst_share, dst_path = self._target(destination)
        existing = self.state.node(destination)
        if existing and self.headers.get("Overwrite", "T").upper() == "F":
            raise DavError(412)
        if existing and existing.get("path") == src["path"] and existing.get("share") == src["share"]:
            raise DavError(403, "source and destination are the same")
        if existing:
            ids = [f["id"] for f in self.state.files_under(existing)]
            if ids:
                self.state.api.call("files/delete", dir=dst_share, file_ids=ids)
            self.state.changed(dst_share)
        share, path = src["share"], src["path"]
        moved = self.state.files_under(src)
        if not copy and share == dst_share:
            if not src["dir"] or moved:
                keys, ready = self.state.share(share)
                rename_paths(self.state.api, share, keys, ready, moved, path, dst_path, not src["dir"])
        else:
            # Another share has another key: download, re-encrypt, upload.
            src_keys, _ = self.state.share(share)
            dst_keys, _ = self.state.share(dst_share)
            for f in moved:
                tmp = self.state.tmp / f"copy-{f['id']}"
                try:
                    download_chunks(self.state.fetcher(share, f), src_keys.file_cipher(unb64u(f["content_salt"])),
                                    f["chunk_count"], f["size"], tmp, f["path"], StatusLine(), note=False)
                    new = dst_path if not src["dir"] else dst_path + f["path"][len(path):]
                    upload(self.state.api, dst_share, dst_keys, [(tmp, new)], 12, quiet=True)
                finally:
                    tmp.unlink(missing_ok=True)
            if not copy and moved:
                self.state.api.call("files/delete", dir=share, file_ids=[f["id"] for f in moved])
        with self.state.lock:
            for s, v in list(self.state.empty):
                if s == share and (v == path or v.startswith(path + "/")):
                    self.state.empty.add((dst_share, dst_path + v[len(path):]))
                    if not copy:
                        self.state.empty.discard((s, v))
        self.state.changed(share, dst_share)
        what = "copied" if copy else "moved"
        self.note(f"{what} {share}/{path} -> {dst_share}/{dst_path}")
        self.send(204 if existing else 201)


def _dav_server(family: int, host: str, port: int, state: MountState) -> ThreadingHTTPServer:
    class Server(ThreadingHTTPServer):
        address_family = family
        daemon_threads = True
        allow_reuse_address = True
    server = Server((host, port), DavHandler)
    server.state = state  # type: ignore[attr-defined]
    return server


def cmd_mount(args) -> None:
    state = MountState(args.server)
    state.shares()  # fail early on key or server problems
    server, family, problem = None, socket.AF_INET6, None
    for family, host in ((socket.AF_INET6, "::1"), (socket.AF_INET, "127.0.0.1")):
        try:
            server = _dav_server(family, host, args.port, state)
            break
        except OSError as exc:
            problem = exc
    if server is None:
        raise CelomemError(f"can't listen on port {args.port} ({problem}); is celomem mount already running?")
    try:
        resolved = {a[4][0] for a in socket.getaddrinfo("celomem.localhost", None)}
    except OSError:
        resolved = set()
    loopback = "::1" if family == socket.AF_INET6 else "127.0.0.1"
    host = "celomem.localhost" if loopback in resolved else ("[::1]" if family == socket.AF_INET6 else "127.0.0.1")
    uri = f"dav://{host}:{args.port}/"
    threading.Thread(target=server.serve_forever, daemon=True).start()

    handlers = {sig: signal.signal(sig, _interrupt) for sig in (signal.SIGTERM, signal.SIGHUP)}
    err(f"Your shares are at {uri}")
    err("Each share is a folder; a new folder at the top is a new share. Ctrl-C unmounts.")
    mounted = False
    if not args.no_open and shutil.which("gio"):
        mounted = subprocess.run(["gio", "mount", uri], capture_output=True, timeout=30).returncode == 0
        if mounted:
            fuse = Path(f"/run/user/{os.getuid()}/gvfs/dav:host={host.strip('[]')},port={args.port},ssl=false")
            if fuse.exists():
                err(f"Other apps and the terminal can use it as {fuse}")
            subprocess.Popen(["gio", "open", uri], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
    elif not args.no_open:
        err("Open that address in your file manager (Connect to Server).")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        err("")
    finally:
        if mounted:
            subprocess.run(["gio", "mount", "-u", uri], capture_output=True, timeout=30)
        server.shutdown()
        shutil.rmtree(state.tmp, ignore_errors=True)
        for sig, handler in handlers.items():
            signal.signal(sig, handler)
        err("Unmounted.")


# ------------------------------------------------------------ completion
# `celomem __complete "<command line up to the cursor>"` prints candidates for
# the word being completed, one per line, or FILES for local file names. The
# bash script from `celomem completion bash` calls it on every Tab. Remote
# listings are cached for CACHE_SECONDS in ~/.celomem/cache (mode 700).

FILES = "__files__"
MUTATING = {"create", "quickshare", "share", "link"}

BASH_COMPLETION = r"""# bash completion for celomem (written by `celomem completion bash`)
_celomem() {
    local out
    out=$(celomem __complete "${COMP_LINE:0:COMP_POINT}" 2>/dev/null)
    if [[ "$out" == "__files__" ]]; then
        COMPREPLY=()
        compopt -o default 2>/dev/null
        return 0
    fi
    COMPREPLY=()
    [[ -n "$out" ]] && mapfile -t COMPREPLY <<< "$out"
    if [[ ${#COMPREPLY[@]} -eq 1 && "${COMPREPLY[0]}" == */ ]]; then
        compopt -o nospace 2>/dev/null
    fi
    return 0
}
complete -o filenames -F _celomem celomem
"""


def cache_read(name: str):
    try:
        data = json.loads((CACHE_DIR / f"{name}.json").read_text())
        if time.time() - data["at"] < CACHE_SECONDS:
            return data["value"]
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None


def cache_write(name: str, value) -> None:
    try:
        CACHE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = CACHE_DIR / f"{name}.json"
        tmp = path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as handle:
            json.dump({"at": time.time(), "value": value}, handle)
        os.replace(tmp, path)
    except OSError:
        pass


def clear_cache() -> None:
    shutil.rmtree(CACHE_DIR, ignore_errors=True)


def remember_dir(name: str, files: list[dict], info: dict) -> None:
    cache_write(f"dir-{name}", {
        "paths": [f["path"] for f in files if f["status"] == "ready"],
        "links": [l["token_hint"] for l in info.get("links", [])],
    })


def _completion_api() -> tuple[Api, Ed25519PrivateKey]:
    key = load_key()
    return Api(server_url(None), key, timeout=5), key


def remote_dirs() -> list[str]:
    names = cache_read("dirs")
    if names is None:
        api, _ = _completion_api()
        names = [d["name"] for d in api.request("POST", "dirs/list", b"{}", retries=0)["dirs"]]
        cache_write("dirs", names)
    return names


def remote_dir(name: str) -> dict:
    data = cache_read(f"dir-{name}")
    if data is None:
        api, key = _completion_api()
        info = api.request("POST", "dirs/get", json.dumps({"name": name}).encode(), retries=0)
        keys = DirKeys.for_dir(seed_of(key), info["dir"]["key_salt"])
        remember_dir(name, decrypted_files(keys, info), info)
        data = cache_read(f"dir-{name}") or {"paths": [], "links": []}
    return data


def remote_candidates(cur: str, files: bool = True, dirs_only: bool = False) -> list[str]:
    if "/" not in cur:
        names = sorted(n for n in remote_dirs() if n.startswith(cur))
        return names if dirs_only else [n + "/" for n in names]
    if dirs_only:
        return []
    name, rest = cur.split("/", 1)
    folder, _, partial = rest.rpartition("/")
    prefix = folder + "/" if folder else ""
    out = set()
    for path in remote_dir(name)["paths"]:
        if not path.startswith(prefix):
            continue
        child, slash, _ = path[len(prefix):].partition("/")
        if not child.startswith(partial):
            continue
        if slash:
            out.add(f"{name}/{prefix}{child}/")
        elif files:
            out.add(f"{name}/{prefix}{child}")
    return sorted(out)


def _split_line(line: str) -> list[str]:
    for suffix in ("", '"', "'"):  # close a quote the user is still typing
        try:
            words = shlex.split(line + suffix)
            break
        except ValueError:
            continue
    else:
        return []
    if not line or (not suffix and line[-1].isspace() and not line.endswith("\\ ")):
        words.append("")  # the cursor is at the start of a new word
    return words


def complete(line: str):
    words = _split_line(line)
    if len(words) < 2:
        return []
    cur, before = words[-1], words[1:-1]
    commands = {name: p for name, p in _subparsers(build_parser()).items()}

    command, rest, i = None, [], 0
    while i < len(before):
        word = before[i]
        if word == "--server":
            i += 2
            continue
        if word.startswith("-"):
            i += 1
            continue
        command, rest = word, before[i + 1:]
        break
    if command is None:
        if before and before[-1] == "--server":
            return []
        if cur.startswith("-"):
            return [o for o in ("--server", "--version", "--help") if o.startswith(cur)]
        return sorted(c for c in commands if c.startswith(cur))

    parser = commands.get(command)
    if parser is None:
        return []
    if command == "link":
        return _complete_link(parser, rest, cur)
    takes_value = {o for a in parser._actions if a.nargs != 0 for o in a.option_strings}
    if cur.startswith("--") and "=" in cur:
        option, value = cur.split("=", 1)
        return _option_value(command, option, value)
    if cur.startswith("-"):
        return sorted(o for a in parser._actions for o in a.option_strings if o.startswith(cur))
    if rest and rest[-1] in takes_value:
        return _option_value(command, rest[-1], cur)

    positionals, skip = [], False
    for word in rest:
        if skip:
            skip = False
        elif word in takes_value:
            skip = True
        elif not word.startswith("-"):
            positionals.append(word)
    n = len(positionals)

    if command in ("log", "toggle-notify"):
        return remote_candidates(cur, dirs_only=True) if n == 0 else []
    if command == "share":
        return remote_candidates(cur, dirs_only=True) if n == 0 else FILES
    if command == "browse":
        return remote_candidates(cur, files=False) if n == 0 else []
    if command == "create":
        return [] if n == 0 else FILES
    if command in ("quickshare", "ask"):
        return FILES
    if command == "completion":
        return ["bash"] if n == 0 and "bash".startswith(cur) else []
    return []


def _complete_link(parser: argparse.ArgumentParser, rest: list[str], cur: str) -> list[str]:
    """`celomem link SHARE ACTION …`. Link ids can start with "-", so they're
    offered next to the action's options."""
    names = [w for w in rest if not w.startswith("-")]
    if not names:
        if cur.startswith("-"):
            return [o for o in ("--help", "-h") if o.startswith(cur)]
        return remote_candidates(cur, dirs_only=True)
    if len(names) == 1 and rest[-1] == names[0]:
        return [a for a in LINK_ACTIONS if a.startswith(cur)]
    action = names[1] if len(names) > 1 else ""
    action_parser = _subparsers(parser).get(action)
    if action_parser is None:
        return []
    after = rest[rest.index(action) + 1:]
    options = {o for a in action_parser._actions for o in a.option_strings}
    takes_value = {o for a in action_parser._actions if a.nargs != 0 for o in a.option_strings}
    if after and after[-1] in takes_value:
        return []
    typed, skip = [], False
    for word in after:
        if skip:
            skip = False
        elif word in takes_value:
            skip = True
        elif word not in options:
            typed.append(word)
    out = []
    if action in ID_ACTIONS and not (action in ONE_ID_ACTIONS and typed):
        out = sorted(h for h in remote_dir(names[0])["links"] if h.startswith(cur) and h not in typed)
    if cur.startswith("-"):
        out += sorted(o for o in options if o.startswith(cur) and o not in ("-h", "--help"))
    return out


def _option_value(command: str, option: str, value: str):
    if command == "quickshare" and option == "--dir":
        return remote_candidates(value, files=False)
    return []


def _subparsers(parser: argparse.ArgumentParser) -> dict:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return dict(action.choices)
    return {}


def cmd_completion(args) -> None:
    if not args.install:
        print(BASH_COMPLETION, end="")
        return
    data_home = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share")
    target = data_home / "bash-completion/completions/celomem"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(BASH_COMPLETION)
    print(f"Wrote {target}. Open a new terminal for Tab completion (needs the bash-completion package).")


def send_link(api: Api, name: str, link: dict, url: str, args) -> None:
    """`link SHARE send LINK --to EMAIL`: the server emails it, one email per address."""
    hint = link["token_hint"]
    to = list(dict.fromkeys(t.strip() for t in args.to))
    bad = [t for t in to if not EMAIL_RE.fullmatch(t)]
    if bad:
        raise CelomemError(f"'{bad[0]}' is not an email address")
    if len(to) > 10:
        raise CelomemError("send to at most 10 addresses at once")
    status = link_status(link)
    if status in ("revoked", "expired", "used up"):
        fix = {"revoked": "make a new one with: link add",
               "expired": f"extend it with: link edit {hint} --expires 30d",
               "used up": f"allow more opens with: link edit {hint} --ttl {link['max_uses'] + len(to)}"}[status]
        raise CelomemError(f"{hint} is {status}, so it wouldn't open; {fix}")
    left = link["max_uses"] - link["uses"]
    if left < len(to):
        err(f"Note: {hint} has {left} open{'s' * (left != 1)} left for {len(to)} people. "
            f"More with: link edit {hint} --ttl {link['uses'] + len(to)}")
    result = api.call("tokens/send", dir=name, url=url, to=to, message=args.message or None)
    failed = []
    for item in result["sent"]:
        if item["error"]:
            failed.append(item)
        else:
            err(f"Sent {hint} to {item['to']}.")
    if failed:
        lines = [f"couldn't send to {item['to']}: {item['error']}" for item in failed]
        if any("verify a domain" in item["error"] or "testing emails" in item["error"] for item in failed):
            lines.append("Resend only delivers to other people from a domain verified at resend.com/domains. "
                         "Verify one, then set CELOMEM_EMAIL_FROM on the server to an address on it.")
        raise CelomemError("\n".join(lines))


def link_status(link: dict) -> str:
    if link["revoked_at"]:
        return "revoked"
    expires = parse_time(link.get("expires_at"))
    if expires and expires <= datetime.now(timezone.utc):
        return "expired"
    if link["active_sessions"]:
        return f"in use ({link['active_sessions']} open)"
    if link["uses"] >= link["max_uses"]:
        return "used up"
    return "unused" if link["uses"] == 0 else "open"


def print_links(api: Api, name: str, as_json: bool) -> None:
    links = api.call("dirs/get", name=name)["links"]
    if as_json:
        print(json.dumps(links, indent=2))
        return
    if not links:
        err(f"No links for {name}/ yet. Make one with: link add")
        return
    table(
        [[l["token_hint"], f"{l['uses']}/{l['max_uses']}", span(l["session_minutes"], short=True),
          l["source"] or "-", link_status(l), when(l["expires_at"]) if l["expires_at"] else "never",
          when(l["created_at"]), when(l["last_opened_at"])]
         for l in links],
        ["LINK", "USED", "WINDOW", "SOURCE", "STATUS", "EXPIRES", "CREATED", "LAST OPENED"],
    )


def cmd_log(args) -> None:
    key = load_key()
    api = Api(server_url(args.server), key)
    name = split_target(args.target)[0] if args.target else None
    entries = api.call("log", dir=name, limit=args.limit)["entries"]
    if args.json:
        print(json.dumps(entries, indent=2))
        return
    if not entries:
        err("No access recorded yet.")
        return

    # Name downloaded files: decrypt the paths of the directories involved.
    names: dict[str, str] = {}
    for dir_name in {e["dir_name"] for e in entries if e["event"] == "download" and e["dir_name"]}:
        try:
            keys, info = dir_keys(api, dir_name, key)
            names.update({f["id"]: f["path"] for f in decrypted_files(keys, info)})
        except CelomemError:
            pass

    rows = []
    for e in reversed(entries):
        place = ", ".join(p for p in (e.get("city"), e.get("country")) if p) or "-"
        detail = e.get("reason") or ""
        if e["event"] == "notify":
            detail = "email sent" if detail.startswith("sent") else detail
        if e["event"] == "download":
            detail = names.get(e.get("file_id") or "", "(deleted file)")
        rows.append([when(e["created_at"]), e["event"], e.get("dir_name") or "-", e.get("token_hint") or "-",
                     e.get("ip") or "-", place, e.get("source") or "-",
                     device(e.get("user_agent")) if e.get("ip") else "-", detail])
    table(rows, ["TIME", "EVENT", "DIR", "LINK", "IP", "LOCATION", "SOURCE", "DEVICE", "DETAIL"])


# --------------------------------------------------------------------- CLI


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="celomem",
        description="End-to-end encrypted file sharing through your own server.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  celomem setup\n"
            "  celomem connect https://files.example.com\n"
            "  celomem share cv cv.pdf letter.pdf --ttl 5 --source linkedin\n"
            "  celomem quickshare report.pdf\n"
            "  celomem ask ~/Downloads/from-phone\n"
            "  celomem browse cv\n"
            "  celomem mount\n"
            "  celomem link cv\n"
            "  celomem link cv edit Ai9I7L --ttl 10 --expires 30d\n"
            "  celomem link cv show Ai9I7L\n"
            "  celomem link cv send Ai9I7L --to anna@example.com -m 'The files we talked about'\n"
            "  celomem log cv"
        ),
    )
    parser.add_argument("--version", action="version", version=f"celomem {VERSION}")
    parser.add_argument(
        "--server",
        help=(
            "server to use, e.g. https://files.example.com (default: $CELOMEM_SERVER, "
            f'then "server" in {CONFIG_FILE}, which `celomem connect` sets)'
        ),
    )
    sub = parser.add_subparsers(dest="command", metavar="<command>", required=True)

    p = sub.add_parser("setup", help="configure a new server: key, database, storage and email, "
                                     "checked and written to an environment file")
    p.add_argument("--env-file", default="celomem.env", metavar="PATH",
                   help="where to write the variables (default ./celomem.env)")
    p.add_argument("--force", action="store_true", help="overwrite an existing file")
    p.set_defaults(func=cmd_setup)

    p = sub.add_parser("connect", help="use this computer with your server (checks it and saves it as the default)")
    p.add_argument("url", metavar="URL", help="your server, e.g. https://files.example.com")
    p.set_defaults(func=cmd_connect)


    link = argparse.ArgumentParser(add_help=False)
    group = link.add_argument_group("link options")
    group.add_argument("--ttl", type=int, default=1, metavar="N",
                       help="how many visitors can open the link (default 1)")
    group.add_argument("--timeout", type=parse_minutes, default=30, metavar="DURATION",
                       help="how long a visitor can download after opening it, in minutes or as e.g. "
                            "90m, 12h, 30d, 2w (default 30 minutes, at most 366 days)")
    group.add_argument("--source", metavar="TEXT",
                       help="adds ?source=TEXT to the link (recorded with every visit; editable in the URL later)")
    group.add_argument("--expires", type=parse_duration, metavar="DURATION",
                       help="link stops working after this long even if unused, e.g. 12h, 7d "
                            "(default never, at most 366 days)")
    group.add_argument("--no-ip-reuse", action="store_true",
                       help="every browser uses up an open, even on the same IP")

    upload_opts = argparse.ArgumentParser(add_help=False)
    upload_opts.add_argument("-j", "--jobs", type=int, default=12, help="parallel chunk uploads (default 12)")

    qr_opts = argparse.ArgumentParser(add_help=False)
    qr_opts.add_argument("--no-qr", action="store_true", help="don't print a QR code with the link")

    p = sub.add_parser("create", parents=[link, upload_opts, qr_opts],
                       help="create a share, upload files and print a link (fails if it exists)")
    p.add_argument("target", metavar="DIR[/SUBDIR]")
    p.add_argument("paths", nargs="+", metavar="PATH", help="files or directories (uploaded recursively)")
    p.set_defaults(func=cmd_create)


    p = sub.add_parser("quickshare", parents=[link, upload_opts, qr_opts],
                       help="upload files and print a link in one step; deletes itself after the download")
    p.add_argument("paths", nargs="+", metavar="PATH", help="files or directories (uploaded recursively)")
    p.add_argument("--dir", metavar="SHARE[/SUB]",
                   help="put the files in this share instead (added if it exists, created if not)")
    p.add_argument("-f", "--force", action="store_true", help="with --dir: replace files that already exist")
    p.set_defaults(func=cmd_quickshare)

    p = sub.add_parser("share", parents=[link, upload_opts, qr_opts],
                       help="a new link for a share; creates the share first (with FILES) if it doesn't exist")
    p.add_argument("target", metavar="SHARE[/SUB]")
    p.add_argument("paths", nargs="*", metavar="FILE", help="files or folders to add (uploaded recursively)")
    p.add_argument("-f", "--force", action="store_true", help="replace files that already exist")
    p.set_defaults(func=cmd_share)

    p = sub.add_parser("ask", parents=[qr_opts],
                       help="print an upload link + QR and save what gets uploaded into FOLDER")
    p.add_argument("folder", nargs="?", metavar="FOLDER", help="where to save the files (default: current folder)")
    p.add_argument("--max-size", type=parse_size, default=2 * 1024**3, metavar="SIZE",
                   help="largest total upload, e.g. 500M or 10G (default 2G)")
    p.add_argument("--max-files", type=int, default=1000, metavar="N", help="most files accepted (default 1000)")
    p.add_argument("--timeout", type=int, metavar="MIN", help="give up after this many minutes (default: wait until stopped)")
    p.add_argument("--no-open", action="store_true",
                   help="don't open the file (or the folder, for several files) when done")
    p.set_defaults(func=cmd_ask)




    p = sub.add_parser("mount", help="your shares as a folder in the file manager (WebDAV, until Ctrl-C)")
    p.add_argument("--port", type=int, default=MOUNT_PORT, help=f"local port (default {MOUNT_PORT})")
    p.add_argument("--no-open", action="store_true", help="only serve; don't mount or open the file manager")
    p.set_defaults(func=cmd_mount)

    p = sub.add_parser("browse", help="interactive remote file explorer (cd, ls, put, get, rm, mv, link…)")
    p.add_argument("target", nargs="?", metavar="DIR[/FOLDER]", help="where to start")
    p.set_defaults(func=cmd_browse)


    p = sub.add_parser("link", help="a share's links: ls, add, edit, revoke, delete, show, send")
    p.add_argument("target", metavar="SHARE")
    actions = p.add_subparsers(dest="action", metavar="<action>")
    a = actions.add_parser("ls", help="every link: uses, window, source, status, expiry (the default)")
    a.add_argument("--json", action="store_true")
    actions.add_parser("add", parents=[link, qr_opts], help="a new link (+ QR)")
    a = actions.add_parser("edit", help="change links: --ttl, --expires, --timeout")
    a.add_argument("ids", nargs="*", metavar="LINK", help="link ids, as `link` lists them")
    a.add_argument("--all", action="store_true", help="every link of the share (revoked ones stay revoked)")
    a.add_argument("--ttl", type=int, metavar="N", help="total opens allowed (counting those already used)")
    a.add_argument("--expires", metavar="DURATION", help="works for this long from now, e.g. 30d, or `never`")
    a.add_argument("--timeout", type=parse_minutes, metavar="DURATION",
                   help="access window for visitors who open it from now on, e.g. 2h, 30d")
    for verb, text in (("revoke", "turn links off now (they stay listed)"),
                       ("delete", "remove links completely (their log entries stay)")):
        a = actions.add_parser(verb, help=text)
        a.add_argument("ids", nargs="*", metavar="LINK")
        a.add_argument("--all", action="store_true", help="every link of the share")
    a = actions.add_parser("show", parents=[qr_opts], help="show a link again, with its QR code")
    a.add_argument("id", metavar="LINK")
    a = actions.add_parser("send", help="email a link to someone")
    a.add_argument("id", metavar="LINK")
    a.add_argument("--to", action="append", required=True, metavar="EMAIL",
                   help="who gets it (repeat for more people; each gets their own email)")
    a.add_argument("-m", "--message", metavar="TEXT", help="a short note shown in the email")
    p.set_defaults(func=cmd_link)

    p = sub.add_parser("toggle-notify", help="email me when someone opens a share's links (off by default)")
    p.add_argument("target", metavar="DIR")
    switch = p.add_mutually_exclusive_group()
    switch.add_argument("--on", action="store_true", help="turn on (instead of toggling)")
    switch.add_argument("--off", action="store_true", help="turn off (instead of toggling)")
    p.set_defaults(func=cmd_toggle_notify)

    p = sub.add_parser("log", help="who opened and downloaded what (IP, location, source)")
    p.add_argument("target", nargs="?", metavar="DIR")
    p.add_argument("-n", "--limit", type=int, default=50)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_log)

    p = sub.add_parser("migrate-storage", help="move the files from Vercel Blob to an S3 bucket, keeping every link")
    p.add_argument("--verify", action="store_true", help="only compare the two stores")
    p.set_defaults(func=cmd_migrate_storage)

    p = sub.add_parser("keygen", help=f"create the signing key ({KEY_FILE})")
    p.add_argument("--force", action="store_true", help="replace an existing key")
    p.set_defaults(func=cmd_keygen)

    p = sub.add_parser("pubkey", help="print the public key for CELOMEM_PUBLIC_KEY")
    p.set_defaults(func=cmd_pubkey)

    p = sub.add_parser("status", help="check the server: this computer's key, database, storage and email")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("completion", help="print the bash Tab-completion script (--install to set it up)")
    p.add_argument("shell", nargs="?", default="bash", choices=["bash"])
    p.add_argument("--install", action="store_true",
                   help="write it to ~/.local/share/bash-completion/completions/celomem")
    p.set_defaults(func=cmd_completion)
    return parser


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["__complete"]:  # called by the bash completion script on Tab
        try:
            result = complete(argv[1] if len(argv) > 1 else "")
        except Exception:
            result = []
        print(result if isinstance(result, str) else "\n".join(result))
        return 0
    return run(argv)


def run(argv: list[str]) -> int:
    """Parses and runs one command (also used by the `browse` explorer)."""
    parser = build_parser()
    # Subcommands can't use parse_intermixed_args, so files given after an
    # option (`create dir a --ttl 3 b`) come back as extras: fold them in.
    args, extra = parser.parse_known_args(_mark_dash_ids(argv))
    if extra:
        rest = "paths" if hasattr(args, "paths") else "ids" if hasattr(args, "ids") else None
        if rest is None or any(e.startswith("-") for e in extra):
            parser.error(f"unrecognized arguments: {' '.join(extra)}")
        getattr(args, rest).extend(extra)
    if args.command in ("create", "quickshare", "share") or (args.command == "link" and args.action == "add"):
        problem = link_option_problem(args)
        if problem:
            parser.error(problem)
    elif args.command == "ask" and args.timeout is not None and args.timeout < 1:
        parser.error("--timeout must be at least 1 minute")
    try:
        args.func(args)
    except CelomemError as exc:
        err(f"celomem: {exc}")
        return 1
    except KeyboardInterrupt:
        err("\ncelomem: interrupted")
        return 130
    finally:
        if args.command in MUTATING:
            clear_cache()
    return 0


if __name__ == "__main__":
    sys.exit(main())
