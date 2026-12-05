"use client";

import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  ChevronRight,
  Clock,
  Download,
  Eye,
  File,
  FileArchive,
  FileAudio,
  FileCode,
  FileImage,
  FileSpreadsheet,
  FileText,
  FileVideo,
  Folder,
  FolderOpen,
  KeyRound,
  LoaderCircle,
  Lock,
  ShieldX,
  TimerOff,
} from "lucide-react";
import {
  decryptName,
  deriveNameKey,
  importDirKey,
} from "@/lib/celomem/crypto";
import {
  AccessEndedError,
  CancelledError,
  PREVIEW_MAX_BYTES,
  ZIP_MAX_BYTES,
  ZIP_MAX_ENTRIES,
  ZipWriter,
  decryptFile,
  openSink,
  previewType,
  saveBlob,
  type ShareContext,
  type ShareFile,
} from "@/lib/celomem/download";

type Phase =
  | { kind: "loading" }
  | { kind: "missing-key" }
  | { kind: "bad-key" }
  | { kind: "denied"; reason: string }
  | { kind: "error"; message: string }
  | { kind: "ready"; files: ShareFile[]; expiresAt: number };

type Job = { done: number; total: number; error?: string };

interface Props {
  dir: string;
  token: string;
  source: string | null;
}

// ------------------------------------------------------------------ helpers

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

function formatRemaining(ms: number) {
  const total = Math.max(0, Math.ceil(ms / 1000));
  if (total >= 2 * 86400) return `${Math.floor(total / 86400)} days`;
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  const pad = (n: number) => String(n).padStart(2, "0");
  return h ? `${h}:${pad(m)}:${pad(s)}` : `${m}:${pad(s)}`;
}

const basename = (path: string) => path.slice(path.lastIndexOf("/") + 1);

function FileIcon({ path }: { path: string }) {
  const ext = path.split(".").pop()?.toLowerCase() ?? "";
  const props = { size: 18, className: "shrink-0 text-neutral-400" };
  if (/^(png|jpe?g|gif|webp|avif|bmp|svg|heic|tiff?)$/.test(ext)) return <FileImage {...props} />;
  if (/^(mp4|webm|mov|mkv|avi)$/.test(ext)) return <FileVideo {...props} />;
  if (/^(mp3|m4a|wav|ogg|flac|aac)$/.test(ext)) return <FileAudio {...props} />;
  if (/^(zip|tar|gz|tgz|bz2|xz|7z|rar)$/.test(ext)) return <FileArchive {...props} />;
  if (/^(csv|tsv|xlsx?|ods|parquet)$/.test(ext)) return <FileSpreadsheet {...props} />;
  if (/^(py|ts|tsx|js|jsx|go|rs|c|cc|cpp|h|java|kt|rb|sh|sql|ipynb|json|ya?ml|toml|tex|html|css)$/.test(ext)) return <FileCode {...props} />;
  if (/^(txt|md|pdf|docx?|odt|rtf|pptx?|key|pages)$/.test(ext)) return <FileText {...props} />;
  return <File {...props} />;
}

interface FolderNode {
  name: string;
  path: string;
  folders: FolderNode[];
  files: ShareFile[];
  all: ShareFile[];
  size: number;
}

function buildTree(files: ShareFile[]): FolderNode {
  const root: FolderNode = { name: "", path: "", folders: [], files: [], all: [], size: 0 };
  const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
  for (const file of files) {
    const parts = file.path.split("/");
    let node = root;
    node.all.push(file);
    node.size += file.size;
    for (const part of parts.slice(0, -1)) {
      let child = node.folders.find((f) => f.name === part);
      if (!child) {
        child = {
          name: part,
          path: node.path ? `${node.path}/${part}` : part,
          folders: [],
          files: [],
          all: [],
          size: 0,
        };
        node.folders.push(child);
      }
      node = child;
      node.all.push(file);
      node.size += file.size;
    }
    node.files.push(file);
  }
  const sort = (node: FolderNode) => {
    node.folders.sort((a, b) => collator.compare(a.name, b.name));
    node.files.sort((a, b) => collator.compare(a.path, b.path));
    node.folders.forEach(sort);
  };
  sort(root);
  return root;
}

const zippable = (files: ShareFile[]) =>
  files.length <= ZIP_MAX_ENTRIES &&
  files.reduce((sum, f) => sum + f.size + 200, 0) < ZIP_MAX_BYTES;

// ---------------------------------------------------------------- component

export default function ShareView({ dir, token, source }: Props) {
  const [phase, setPhase] = useState<Phase>({ kind: "loading" });
  const [now, setNow] = useState(() => Date.now());
  const [jobs, setJobs] = useState<Record<string, Job>>({});
  const [ended, setEnded] = useState(false);
  const ctx = useRef<ShareContext | null>(null);
  const started = useRef(false);

  // Open the link: this consumes one use, or resumes this visitor's session.
  useEffect(() => {
    if (started.current) return;
    started.current = true;

    async function open(): Promise<Phase> {
      // The key never leaves the browser: fragments are not sent to servers.
      const fragment = window.location.hash.match(/^#([A-Za-z0-9_-]{43})/)?.[1];
      if (!fragment) return { kind: "missing-key" };

      let dirKey: CryptoKey;
      try {
        dirKey = await importDirKey(fragment);
      } catch {
        return { kind: "bad-key" };
      }

      const response = await fetch("/api/celomem/open", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          dir,
          token,
          source,
          referrer: document.referrer || null,
        }),
        cache: "no-store",
      });
      if (response.status === 403) {
        const body = await response.json().catch(() => ({}));
        return { kind: "denied", reason: body.reason ?? "invalid" };
      }
      if (!response.ok) return { kind: "error", message: `The server answered ${response.status}.` };

      const data: {
        expiresAt: string;
        serverTime: string;
        files: (Omit<ShareFile, "path"> & { pathEnc: string })[];
      } = await response.json();

      const nameKey = await deriveNameKey(dirKey);
      let files: ShareFile[];
      try {
        files = await Promise.all(
          data.files.map(async ({ pathEnc, ...f }) => ({
            ...f,
            path: await decryptName(nameKey, pathEnc),
          }))
        );
      } catch {
        return { kind: "bad-key" };
      }

      ctx.current = { dir, token, dirKey };
      const skew = Date.parse(data.serverTime) - Date.now();
      return { kind: "ready", files, expiresAt: Date.parse(data.expiresAt) - skew };
    }

    open()
      .then(setPhase)
      .catch((error: unknown) =>
        setPhase({ kind: "error", message: error instanceof Error ? error.message : String(error) })
      );
  }, [dir, token, source]);

  // Countdown to the end of the access window.
  useEffect(() => {
    if (phase.kind !== "ready") return;
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, [phase.kind]);

  const tree = useMemo(
    () => (phase.kind === "ready" ? buildTree(phase.files) : null),
    [phase]
  );

  if (phase.kind !== "ready") return <StatusView phase={phase} />;
  if (!tree) return null;

  const remaining = phase.expiresAt - now;
  const expired = ended || remaining <= 0;

  const setJob = (key: string, job: Job | null) =>
    setJobs((current) => {
      const next = { ...current };
      if (job) next[key] = job;
      else delete next[key];
      return next;
    });

  async function run(
    key: string,
    total: number,
    task: (progress: (bytes: number) => void) => Promise<void>
  ) {
    if (jobs[key] && !jobs[key].error) return;
    let done = 0;
    setJob(key, { done, total });
    try {
      await task((bytes) => {
        done += bytes;
        setJob(key, { done, total });
      });
      setJob(key, null);
    } catch (error) {
      if (error instanceof CancelledError) return setJob(key, null);
      if (error instanceof AccessEndedError) {
        setEnded(true);
        return setJob(key, null);
      }
      setJob(key, { done, total, error: error instanceof Error ? error.message : "Download failed" });
    }
  }

  function downloadFile(file: ShareFile) {
    const share = ctx.current!;
    return run(file.id, file.size, async (progress) => {
      const sink = await openSink(basename(file.path), file.size);
      try {
        await decryptFile(share, file, (bytes) => sink.write(bytes), progress);
        await sink.close();
      } catch (error) {
        await sink.abort().catch(() => {});
        throw error;
      }
    });
  }

  function downloadZip(key: string, node: FolderNode) {
    const share = ctx.current!;
    const zipName = `${node.name || dir}.zip`;
    const base = node.path ? `${node.path}/` : "";
    const top = node.name || dir;
    return run(key, node.size, async (progress) => {
      const sink = await openSink(zipName, node.size);
      try {
        const zip = new ZipWriter(sink);
        for (const file of node.all) {
          const modified = new Date(file.completedAt ?? Date.now());
          await zip.add(`${top}/${file.path.slice(base.length)}`, modified, (write) =>
            decryptFile(share, file, write, progress)
          );
        }
        await zip.finish();
      } catch (error) {
        await sink.abort().catch(() => {});
        throw error;
      }
    });
  }

  function preview(file: ShareFile) {
    const share = ctx.current!;
    const type = previewType(file.path)!;
    // Open the tab during the click, or popup blockers step in.
    const tab = window.open("", "_blank");
    tab?.document.write(
      '<!doctype html><p style="font:15px system-ui;color:#555;padding:2rem">Opening…</p>'
    );
    return run(`preview:${file.id}`, file.size, async (progress) => {
      const parts: BlobPart[] = [];
      try {
        await decryptFile(share, file, (bytes) => void parts.push(bytes), progress);
      } catch (error) {
        tab?.close();
        throw error;
      }
      const blob = new Blob(parts, { type });
      if (tab && !tab.closed) tab.location.href = URL.createObjectURL(blob);
      else saveBlob(blob, basename(file.path));
    });
  }

  const actions: Actions = { downloadFile, downloadZip, preview, jobs, disabled: expired };
  const fileCount = phase.files.length;
  const canZip = fileCount > 1 && zippable(tree.all);
  const zipJob = jobs["zip:"];

  return (
    <div className="mx-auto max-w-3xl px-6 pt-16 pb-24 md:pt-24">
      <p className="eyebrow mb-4">Shared with you</p>
      <h1 className="font-serif text-5xl md:text-6xl tracking-tight leading-tight break-all">
        {dir}
      </h1>

      <div className="mt-5 flex flex-wrap items-center gap-x-5 gap-y-2 text-sm text-neutral-500">
        <span>
          {fileCount} {fileCount === 1 ? "file" : "files"} · {formatBytes(tree.size)}
        </span>
        <span className="inline-flex items-center gap-1.5">
          <Lock size={14} className="text-accent" />
          End-to-end encrypted
        </span>
        <span
          className={`inline-flex items-center gap-1.5 tabular-nums ${
            expired ? "text-red-700" : remaining < 5 * 60_000 ? "text-amber-700" : ""
          }`}
        >
          <Clock size={14} />
          {expired ? "Access ended" : `Access ends in ${formatRemaining(remaining)}`}
        </span>
      </div>

      {expired && (
        <div className="mt-8 flex items-start gap-3 rounded-2xl border border-red-200 bg-red-50/70 px-5 py-4 text-sm text-red-900">
          <TimerOff size={18} className="mt-0.5 shrink-0" />
          <p>Access has ended.</p>
        </div>
      )}

      {canZip && (
        <button
          type="button"
          disabled={expired || Boolean(zipJob && !zipJob.error)}
          onClick={() => downloadZip("zip:", tree)}
          className="mt-8 inline-flex items-center gap-2 rounded-full bg-foreground px-5 py-2.5 text-sm font-medium text-background transition-colors hover:bg-accent disabled:cursor-not-allowed disabled:opacity-40"
        >
          {zipJob && !zipJob.error ? (
            <LoaderCircle size={16} className="animate-spin" />
          ) : (
            <Download size={16} />
          )}
          {zipJob && !zipJob.error
            ? `Preparing ${dir}.zip · ${Math.floor((100 * zipJob.done) / Math.max(1, zipJob.total))}%`
            : `Download all (.zip)`}
        </button>
      )}
      {zipJob?.error && <p className="mt-3 text-sm text-red-700">{zipJob.error}</p>}

      <ul className="mt-8 divide-y divide-neutral-300/60 overflow-hidden rounded-2xl border border-neutral-300/70 bg-white/50">
        {fileCount === 0 && (
          <li className="px-5 py-10 text-center text-sm text-neutral-500">This folder is empty.</li>
        )}
        <FolderContents node={tree} depth={0} actions={actions} />
      </ul>

    </div>
  );
}

// ------------------------------------------------------------------- rows

interface Actions {
  downloadFile: (file: ShareFile) => void;
  downloadZip: (key: string, node: FolderNode) => void;
  preview: (file: ShareFile) => void;
  jobs: Record<string, Job>;
  disabled: boolean;
}

function FolderContents({ node, depth, actions }: { node: FolderNode; depth: number; actions: Actions }) {
  return (
    <>
      {node.folders.map((folder) => (
        <FolderRow key={folder.path} node={folder} depth={depth} actions={actions} />
      ))}
      {node.files.map((file) => (
        <FileRow key={file.id} file={file} depth={depth} actions={actions} />
      ))}
    </>
  );
}

function FolderRow({ node, depth, actions }: { node: FolderNode; depth: number; actions: Actions }) {
  const [open, setOpen] = useState(depth === 0 && node.all.length <= 20);
  const job = actions.jobs[`zip:${node.path}`];
  const running = Boolean(job && !job.error);
  return (
    <>
      <li className="relative">
        <div className="flex items-center gap-3 py-3 pr-3 sm:pr-4" style={{ paddingLeft: 16 + depth * 22 }}>
          <button
            type="button"
            onClick={() => setOpen(!open)}
            aria-expanded={open}
            className="flex min-w-0 flex-1 items-center gap-2.5 text-left"
          >
            <ChevronRight
              size={15}
              className={`shrink-0 text-neutral-400 transition-transform ${open ? "rotate-90" : ""}`}
            />
            {open ? (
              <FolderOpen size={18} className="shrink-0 text-accent" />
            ) : (
              <Folder size={18} className="shrink-0 text-accent" />
            )}
            <span className="truncate text-[15px] font-medium text-neutral-800">{node.name}</span>
          </button>
          <span className="hidden shrink-0 font-mono text-xs text-neutral-400 tabular-nums sm:inline">
            {running ? percent(job) : `${node.all.length} · ${formatBytes(node.size)}`}
          </span>
          {zippable(node.all) && (
            <IconButton
              label={`Download ${node.name} as .zip`}
              disabled={actions.disabled || running}
              onClick={() => actions.downloadZip(`zip:${node.path}`, node)}
            >
              {running ? <LoaderCircle size={16} className="animate-spin" /> : <FileArchive size={16} />}
            </IconButton>
          )}
        </div>
        <ProgressBar job={job} />
      </li>
      {open && <FolderContents node={node} depth={depth + 1} actions={actions} />}
    </>
  );
}

function FileRow({ file, depth, actions }: { file: ShareFile; depth: number; actions: Actions }) {
  const job = actions.jobs[file.id];
  const previewJob = actions.jobs[`preview:${file.id}`];
  const running = Boolean(job && !job.error);
  const canPreview = previewType(file.path) !== null && file.size <= PREVIEW_MAX_BYTES;
  const shown = running ? job : previewJob && !previewJob.error ? previewJob : null;
  const error = job?.error ?? previewJob?.error;

  return (
    <li className="relative">
      <div className="flex items-center gap-3 py-3 pr-3 sm:pr-4" style={{ paddingLeft: 16 + depth * 22 + 23 }}>
        <FileIcon path={file.path} />
        <span className="min-w-0 flex-1">
          <span className="block truncate text-[15px] text-neutral-800" title={file.path}>
            {basename(file.path)}
          </span>
          {error && <span className="block text-xs text-red-700">{error}</span>}
        </span>
        <span className="shrink-0 font-mono text-xs text-neutral-400 tabular-nums">
          {shown ? percent(shown) : formatBytes(file.size)}
        </span>
        {canPreview && (
          <IconButton
            label={`Open ${basename(file.path)}`}
            disabled={actions.disabled || Boolean(previewJob && !previewJob.error)}
            onClick={() => actions.preview(file)}
          >
            <Eye size={16} />
          </IconButton>
        )}
        <IconButton
          label={`Download ${basename(file.path)}`}
          disabled={actions.disabled || running}
          onClick={() => actions.downloadFile(file)}
        >
          {running ? <LoaderCircle size={16} className="animate-spin" /> : <Download size={16} />}
        </IconButton>
      </div>
      <ProgressBar job={shown ?? undefined} />
    </li>
  );
}

const percent = (job: Job) => `${Math.floor((100 * job.done) / Math.max(1, job.total))}%`;

function ProgressBar({ job }: { job?: Job }) {
  if (!job || job.error) return null;
  return (
    <div className="absolute inset-x-0 bottom-0 h-0.5 bg-neutral-200/70">
      <div
        className="h-full bg-accent transition-[width] duration-300"
        style={{ width: `${(100 * job.done) / Math.max(1, job.total)}%` }}
      />
    </div>
  );
}

function IconButton({
  label,
  disabled,
  onClick,
  children,
}: {
  label: string;
  disabled?: boolean;
  onClick: () => void;
  children: ReactNode;
}) {
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      disabled={disabled}
      onClick={onClick}
      className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-full text-neutral-500 transition-colors hover:bg-neutral-200/70 hover:text-accent disabled:cursor-not-allowed disabled:opacity-35 disabled:hover:bg-transparent disabled:hover:text-neutral-500"
    >
      {children}
    </button>
  );
}

// ------------------------------------------------------------ status pages

function StatusView({ phase }: { phase: Exclude<Phase, { kind: "ready" }> }) {
  if (phase.kind === "loading") {
    return (
      <Shell>
        <LoaderCircle size={22} className="animate-spin text-neutral-400" />
        <p className="mt-4 text-neutral-500">Opening…</p>
      </Shell>
    );
  }

  const content: Record<string, { icon: ReactNode; title: string; text?: string }> = {
    "missing-key": { icon: <KeyRound size={22} />, title: "This link is incomplete" },
    "bad-key": { icon: <KeyRound size={22} />, title: "This link doesn't work" },
    exhausted: { icon: <ShieldX size={22} />, title: "This link has already been used" },
    revoked: { icon: <ShieldX size={22} />, title: "This link has been turned off" },
    link_expired: { icon: <TimerOff size={22} />, title: "This link has expired" },
    bot: { icon: <ShieldX size={22} />, title: "Open this link in a browser" },
    invalid: { icon: <ShieldX size={22} />, title: "This link isn't valid" },
  };
  const key = phase.kind === "denied" ? phase.reason : phase.kind;
  const view =
    phase.kind === "error"
      ? { icon: <ShieldX size={22} />, title: "Something went wrong", text: phase.message }
      : (content[key] ?? content.invalid);

  return (
    <Shell>
      <span className="flex h-11 w-11 items-center justify-center rounded-full bg-white/70 text-accent ring-1 ring-neutral-300/70">
        {view.icon}
      </span>
      {phase.kind === "denied" && <p className="eyebrow mt-6">403 · Forbidden</p>}
      <h1 className="mt-3 font-serif text-4xl tracking-tight">{view.title}</h1>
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
