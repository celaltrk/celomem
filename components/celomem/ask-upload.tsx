"use client";

import { useEffect, useRef, useState, type ReactNode } from "react";
import {
  CircleCheck,
  FileUp,
  FolderUp,
  KeyRound,
  LoaderCircle,
  Lock,
  ShieldX,
  TimerOff,
  Upload,
  X,
} from "lucide-react";
import {
  b64urlEncode,
  decryptName,
  deriveFileKey,
  deriveNameKey,
  encryptChunk,
  encryptName,
  importDirKey,
  randomBytes,
} from "@/lib/celomem/crypto";

type Phase =
  | { kind: "loading" }
  | { kind: "missing-key" }
  | { kind: "bad-key" }
  | { kind: "denied"; reason: string }
  | { kind: "error"; message: string }
  | { kind: "ready"; label: string | null; maxBytes: number; maxFiles: number; chunkSize: number };

type Item = {
  key: string;
  file: File;
  path: string;
  done: number;
  state: "queued" | "uploading" | "done" | "error";
  fileId?: string;
  contentSalt?: string;
  error?: string;
};

type Sending = "idle" | "sending" | "sent" | "received" | "failed";

/** The receiver is gone (CLI stopped, cancelled or killed): the server answers 403. */
class EndedError extends Error {
  constructor(public reason: string) {
    super(reason);
  }
}

const ENDED_TEXT: Record<string, string> = {
  cancelled: "This upload was cancelled.",
  expired: "This upload link has expired.",
  in_use: "This link is open in another browser.",
  received: "Already received.",
  complete: "Already sent.",
};

function formatBytes(bytes: number) {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return `${value >= 100 ? value.toFixed(0) : value.toFixed(1)} ${units[unit]}`;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function filesFromEntry(entry: FileSystemEntry, out: { file: File; path: string }[]) {
  if (entry.isFile) {
    const file = await new Promise<File>((resolve, reject) => (entry as FileSystemFileEntry).file(resolve, reject));
    out.push({ file, path: entry.fullPath.replace(/^\/+/, "") });
  } else if (entry.isDirectory) {
    const reader = (entry as FileSystemDirectoryEntry).createReader();
    for (;;) {
      const batch = await new Promise<FileSystemEntry[]>((resolve, reject) => reader.readEntries(resolve, reject));
      if (!batch.length) break;
      for (const child of batch) await filesFromEntry(child, out);
    }
  }
}

export default function AskUpload({ token }: { token: string }) {
  const [phase, setPhase] = useState<Phase>({ kind: "loading" });
  const [items, setItems] = useState<Item[]>([]);
  const [sending, setSending] = useState<Sending>("idle");
  const [ended, setEnded] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);
  const keys = useRef<{ dir: CryptoKey; name: CryptoKey } | null>(null);
  const started = useRef(false);
  const counter = useRef(0);

  const api = (op: string, init: RequestInit = {}) =>
    fetch(`/api/celomem/ask/${op}`, {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      ...init,
      headers: { "x-celomem-token": token, "content-type": "application/json", ...init.headers },
    });

  // Open (claim) the link.
  useEffect(() => {
    if (started.current) return;
    started.current = true;
    async function open(): Promise<Phase> {
      const fragment = window.location.hash.match(/^#([A-Za-z0-9_-]{43})/)?.[1];
      if (!fragment) return { kind: "missing-key" };
      let dir: CryptoKey;
      try {
        dir = await importDirKey(fragment);
      } catch {
        return { kind: "bad-key" };
      }
      const response = await fetch("/api/celomem/ask/open", {
        method: "POST",
        headers: { "x-celomem-token": token },
        credentials: "same-origin",
        cache: "no-store",
      });
      if (response.status === 403) {
        const body = await response.json().catch(() => ({}));
        return { kind: "denied", reason: body.reason ?? "invalid" };
      }
      if (!response.ok) return { kind: "error", message: `The server answered ${response.status}.` };
      const data = await response.json();
      const name = await deriveNameKey(dir);
      let label: string | null = null;
      if (data.labelEnc) {
        try {
          label = await decryptName(name, data.labelEnc);
        } catch {
          return { kind: "bad-key" };
        }
      }
      keys.current = { dir, name };
      return { kind: "ready", label, maxBytes: data.maxBytes, maxFiles: data.maxFiles, chunkSize: data.chunkSize };
    }
    open()
      .then(setPhase)
      .catch((error: unknown) => setPhase({ kind: "error", message: error instanceof Error ? error.message : String(error) }));
  }, [token]);

  // Watch the receiver: the link dies when the CLI stops; after sending, wait for "received".
  useEffect(() => {
    if (phase.kind !== "ready" || ended || sending === "received") return;
    const id = setInterval(
      async () => {
        const response = await fetch("/api/celomem/ask/status", {
          method: "POST",
          headers: { "x-celomem-token": token },
          credentials: "same-origin",
          cache: "no-store",
        }).catch(() => null);
        if (response?.status !== 403) return;
        const { reason } = await response.json().catch(() => ({ reason: "expired" }));
        if (reason === "received") setSending("received");
        else if (reason !== "complete") setEnded(reason);
      },
      sending === "sent" ? 1500 : 4000
    );
    return () => clearInterval(id);
  }, [phase.kind, ended, sending, token]);

  if (phase.kind !== "ready") return <StatusView phase={phase} />;

  const totalBytes = items.reduce((sum, i) => sum + i.file.size, 0);
  const doneBytes = items.reduce((sum, i) => sum + i.done, 0);
  const tooMany = items.length > phase.maxFiles;
  const tooBig = totalBytes > phase.maxBytes;
  const locked = sending !== "idle" && sending !== "failed";

  function add(entries: { file: File; path: string }[]) {
    if (locked || ended) return;
    setItems((current) => [
      ...current,
      ...entries.map(({ file, path }) => ({
        key: `f${counter.current++}`,
        file,
        path: path || file.name,
        done: 0,
        state: "queued" as const,
      })),
    ]);
  }

  const update = (key: string, patch: Partial<Item>) =>
    setItems((current) => current.map((i) => (i.key === key ? { ...i, ...patch } : i)));

  async function call(op: string, body: unknown) {
    const response = await api(op, { body: JSON.stringify(body) });
    if (response.status === 403) {
      const { reason } = await response.json().catch(() => ({ reason: "expired" }));
      throw new EndedError(reason);
    }
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error ?? `HTTP ${response.status}`);
    return data;
  }

  async function putChunk(fileId: string, index: number, body: Uint8Array<ArrayBuffer>) {
    for (let attempt = 0; ; attempt++) {
      let response: Response | null = null;
      try {
        response = await api(`chunk?file=${fileId}&i=${index}`, {
          method: "PUT",
          body,
          headers: { "content-type": "application/octet-stream" },
        });
      } catch {
        response = null;
      }
      if (response?.ok) return;
      if (response?.status === 403) {
        const { reason } = await response.json().catch(() => ({ reason: "expired" }));
        throw new EndedError(reason);
      }
      if (attempt >= 3 || (response && response.status < 500)) {
        throw new Error(response ? `upload failed (HTTP ${response.status})` : "network error");
      }
      await sleep(800 * (attempt + 1));
    }
  }

  async function uploadItem(item: Item, chunkSize: number) {
    const { dir, name } = keys.current!;
    update(item.key, { state: "uploading", done: 0, error: undefined });
    const size = item.file.size;
    const count = Math.max(1, Math.ceil(size / chunkSize));
    // A retry re-sends every chunk of the same server-side file (same salt).
    let { fileId, contentSalt } = item;
    if (!fileId || !contentSalt) {
      contentSalt = b64urlEncode(randomBytes(16));
      ({ fileId } = await call("file", {
        path_enc: await encryptName(name, item.path),
        content_salt: contentSalt,
        size,
        chunk_size: chunkSize,
        chunk_count: count,
      }));
      update(item.key, { fileId, contentSalt });
    }
    const fileKey = await deriveFileKey(dir, contentSalt!);

    let done = 0;
    let next = 0;
    const worker = async () => {
      while (next < count) {
        const index = next++;
        const start = index * chunkSize;
        const plain = new Uint8Array(await item.file.slice(start, Math.min(size, start + chunkSize)).arrayBuffer());
        const ciphertext = await encryptChunk(fileKey, index, index === count - 1, plain);
        await putChunk(fileId!, index, ciphertext);
        done += plain.byteLength;
        update(item.key, { done });
      }
    };
    await Promise.all(Array.from({ length: Math.min(6, count) }, worker)); // 6 chunks in flight
    await call("file-done", { file_id: fileId! });
    update(item.key, { state: "done", done: size });
  }

  async function send() {
    if (phase.kind !== "ready" || !items.length || tooMany || tooBig) return;
    setSending("sending");
    try {
      for (const item of items) {
        if (item.state === "done") continue;
        try {
          await uploadItem(item, phase.chunkSize);
        } catch (error) {
          if (error instanceof EndedError) throw error;
          update(item.key, { state: "error", error: error instanceof Error ? error.message : "failed" });
          throw error;
        }
      }
      await call("finish", {});
      setSending("sent");
    } catch (error) {
      if (error instanceof EndedError) setEnded(error.reason);
      setSending("failed");
    }
  }

  async function onDrop(event: React.DragEvent) {
    event.preventDefault();
    setDragging(false);
    const transfer = event.dataTransfer;
    // Read the entries synchronously: the DataTransfer is gone after this tick.
    const entries = [...transfer.items]
      .map((item) => item.webkitGetAsEntry?.())
      .filter((entry): entry is FileSystemEntry => Boolean(entry));
    if (!entries.length) {
      add([...transfer.files].map((file) => ({ file, path: file.name })));
      return;
    }
    const out: { file: File; path: string }[] = [];
    for (const entry of entries) await filesFromEntry(entry, out);
    add(out);
  }

  const pct = totalBytes ? Math.floor((100 * doneBytes) / totalBytes) : 100;
  const supportsFolders =
    typeof window !== "undefined" && "webkitdirectory" in document.createElement("input");

  return (
    <div className="mx-auto max-w-3xl px-6 pt-16 pb-24 md:pt-24">
      <p className="eyebrow mb-4">Send files</p>
      <h1 className="font-serif text-5xl md:text-6xl tracking-tight leading-tight break-all">
        {phase.label ?? "Upload"}
      </h1>
      <p className="mt-5 flex items-start gap-2 text-sm leading-relaxed text-neutral-500">
        <Lock size={14} className="mt-0.5 shrink-0 text-accent" />
        End-to-end encrypted
      </p>

      {ended && (
        <div className="mt-8 flex items-start gap-3 rounded-2xl border border-red-200 bg-red-50/70 px-5 py-4 text-sm text-red-900">
          <TimerOff size={18} className="mt-0.5 shrink-0" />
          <p>{ENDED_TEXT[ended] ?? ENDED_TEXT.expired}</p>
        </div>
      )}

      {sending === "received" ? (
        <div className="mt-10 flex items-start gap-3 rounded-2xl border border-emerald-200 bg-emerald-50/70 px-5 py-5 text-emerald-900">
          <CircleCheck size={22} className="mt-0.5 shrink-0" />
          <div>
            <p className="font-medium">Received</p>
            <p className="mt-1 text-sm">
              {items.length} {items.length === 1 ? "file" : "files"} · {formatBytes(totalBytes)}
            </p>
          </div>
        </div>
      ) : (
        !locked &&
        !ended && (
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={onDrop}
            className={`mt-10 flex flex-col items-center justify-center rounded-2xl border-2 border-dashed px-6 py-12 text-center transition-colors ${
              dragging ? "border-accent bg-accent/5" : "border-neutral-300 bg-white/40"
            }`}
          >
            <Upload size={26} className="text-accent" />
            <p className="mt-3 text-neutral-700">Drop files or folders here</p>
            <div className="mt-5 flex flex-wrap justify-center gap-3">
              <PickButton icon={<FileUp size={16} />} label="Choose files" onPick={add} />
              {supportsFolders && <PickButton icon={<FolderUp size={16} />} label="Choose a folder" folder onPick={add} />}
            </div>
          </div>
        )
      )}

      {items.length > 0 && (
        <ul className="mt-8 divide-y divide-neutral-300/60 overflow-hidden rounded-2xl border border-neutral-300/70 bg-white/50">
          {items.map((item) => (
            <li key={item.key} className="relative">
              <div className="flex items-center gap-3 px-4 py-3 sm:px-5">
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-[15px] text-neutral-800" title={item.path}>
                    {item.path}
                  </span>
                  {item.error && <span className="block text-xs text-red-700">{item.error}</span>}
                </span>
                <span className="shrink-0 font-mono text-xs text-neutral-400 tabular-nums">
                  {item.state === "uploading"
                    ? `${Math.floor((100 * item.done) / Math.max(1, item.file.size))}%`
                    : formatBytes(item.file.size)}
                </span>
                {item.state === "done" ? (
                  <CircleCheck size={17} className="shrink-0 text-emerald-600" aria-label="uploaded" />
                ) : item.state === "uploading" ? (
                  <LoaderCircle size={17} className="shrink-0 animate-spin text-neutral-400" />
                ) : (
                  !locked && (
                    <button
                      type="button"
                      aria-label={`Remove ${item.path}`}
                      onClick={() => setItems((current) => current.filter((i) => i.key !== item.key))}
                      className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-full text-neutral-400 hover:bg-neutral-200/70 hover:text-foreground"
                    >
                      <X size={15} />
                    </button>
                  )
                )}
              </div>
              {item.state === "uploading" && (
                <div className="absolute inset-x-0 bottom-0 h-0.5 bg-neutral-200/70">
                  <div
                    className="h-full bg-accent transition-[width] duration-300"
                    style={{ width: `${(100 * item.done) / Math.max(1, item.file.size)}%` }}
                  />
                </div>
              )}
            </li>
          ))}
        </ul>
      )}

      {items.length > 0 && sending !== "received" && (
        <div className="mt-6 flex flex-wrap items-center gap-x-5 gap-y-3">
          <button
            type="button"
            onClick={send}
            disabled={locked || Boolean(ended) || tooMany || tooBig}
            className="inline-flex items-center gap-2 rounded-full bg-foreground px-5 py-2.5 text-sm font-medium text-background transition-colors hover:bg-accent disabled:cursor-not-allowed disabled:opacity-40"
          >
            {sending === "sending" || sending === "sent" ? (
              <LoaderCircle size={16} className="animate-spin" />
            ) : (
              <Upload size={16} />
            )}
            {sending === "sending"
              ? `Sending… ${pct}%`
              : sending === "sent"
                ? "Sent, waiting for the receiver…"
                : sending === "failed"
                  ? "Try again"
                  : `Send ${items.length} ${items.length === 1 ? "file" : "files"}`}
          </button>
          <span className="text-sm text-neutral-500">
            {items.length} {items.length === 1 ? "file" : "files"} · {formatBytes(totalBytes)}
          </span>
          {(tooMany || tooBig) && (
            <span className="text-sm text-red-700">
              {tooMany
                ? `At most ${phase.maxFiles} ${phase.maxFiles === 1 ? "file" : "files"}.`
                : `At most ${formatBytes(phase.maxBytes)} in total.`}
            </span>
          )}
        </div>
      )}
    </div>
  );
}

function PickButton({
  icon,
  label,
  folder,
  onPick,
}: {
  icon: ReactNode;
  label: string;
  folder?: boolean;
  onPick: (entries: { file: File; path: string }[]) => void;
}) {
  return (
    <label className="inline-flex cursor-pointer items-center gap-2 rounded-full border border-neutral-300/70 bg-white/60 px-4 py-2 text-sm font-medium text-neutral-700 transition-colors hover:border-accent hover:text-accent">
      {icon}
      {label}
      <input
        type="file"
        multiple
        className="sr-only"
        ref={(el) => {
          if (el && folder) el.setAttribute("webkitdirectory", "");
        }}
        onChange={(event) => {
          const files = [...(event.target.files ?? [])];
          onPick(files.map((file) => ({ file, path: file.webkitRelativePath || file.name })));
          event.target.value = "";
        }}
      />
    </label>
  );
}

function StatusView({ phase }: { phase: Exclude<Phase, { kind: "ready" }> }) {
  if (phase.kind === "loading") {
    return (
      <Shell>
        <LoaderCircle size={22} className="animate-spin text-neutral-400" />
        <p className="mt-4 text-neutral-500">Opening…</p>
      </Shell>
    );
  }
  const view =
    phase.kind === "missing-key"
      ? { icon: <KeyRound size={22} />, title: "This link is incomplete", text: "" }
      : phase.kind === "bad-key"
        ? { icon: <KeyRound size={22} />, title: "This link doesn't work", text: "" }
        : phase.kind === "denied"
          ? { icon: <ShieldX size={22} />, title: ENDED_TEXT[phase.reason] ?? "This link isn't valid.", text: "" }
          : { icon: <ShieldX size={22} />, title: "Something went wrong", text: phase.message };
  return (
    <Shell>
      <span className="flex h-11 w-11 items-center justify-center rounded-full bg-white/70 text-accent ring-1 ring-neutral-300/70">
        {view.icon}
      </span>
      <h1 className="mt-6 font-serif text-4xl tracking-tight">{view.title}</h1>
      {view.text && <p className="mt-3 max-w-md leading-relaxed text-neutral-600">{view.text}</p>}
    </Shell>
  );
}

function Shell({ children }: { children: ReactNode }) {
  return (
    <div className="mx-auto flex min-h-[60vh] max-w-3xl flex-col items-start justify-center px-6 py-24">
      {children}
    </div>
  );
}
