import { NextResponse, after, type NextRequest } from "next/server";
import { dirPrefix, readChunk } from "@/lib/celomem/blob";
import { markDownloadedLater, sweepDirsLater } from "@/lib/celomem/sweep";
import {
  DIR_NAME_RE,
  TOKEN_RE,
  UUID_RE,
  chunkCipherLength,
  sessionCookieName,
} from "@/lib/celomem/constants";
import {
  activeSession,
  db,
  logAccess,
  sha256hex,
  visitorFrom,
} from "@/lib/celomem/server";

// Streams one encrypted chunk to a visitor whose session for this link is
// still inside its access window. The browser decrypts it.
//   GET /api/celomem/chunk?dir=<dir>&file=<file id>&i=<index>
//   header x-celomem-token: <token>   (cookie: the session from /api/celomem/open)
export const runtime = "nodejs";
export const maxDuration = 60;

const noStore = { "cache-control": "no-store" };

export async function GET(request: NextRequest) {
  const params = request.nextUrl.searchParams;
  const dir = params.get("dir") ?? "";
  const fileId = params.get("file") ?? "";
  const indexText = params.get("i") ?? "";
  const token = request.headers.get("x-celomem-token") ?? "";

  if (
    !DIR_NAME_RE.test(dir) ||
    !UUID_RE.test(fileId) ||
    !/^\d{1,9}$/.test(indexText) ||
    !TOKEN_RE.test(token)
  ) {
    return NextResponse.json({ error: "bad request" }, { status: 400, headers: noStore });
  }
  const index = Number(indexText);

  const tokenHash = sha256hex(token);
  const cookie = request.cookies.get(sessionCookieName(tokenHash))?.value;
  const session = cookie ? await activeSession(dir, tokenHash, sha256hex(cookie)) : null;
  const visitor = visitorFrom(request.headers, null);

  if (!session) {
    after(() =>
      logAccess({
        event: "denied",
        reason: cookie ? "session_expired" : "no_session",
        dir_name: dir,
        file_id: fileId,
        visitor,
      })
    );
    return NextResponse.json({ error: "forbidden" }, { status: 403, headers: noStore });
  }

  const { data: file, error } = await db()
    .from("celomem_files")
    .select("id, dir_id, size, chunk_size, chunk_count, status")
    .eq("id", fileId)
    .maybeSingle();
  if (error) throw error;
  if (
    !file ||
    file.dir_id !== session.dir_id ||
    file.status !== "ready" ||
    index >= file.chunk_count
  ) {
    return NextResponse.json({ error: "not found" }, { status: 404, headers: noStore });
  }

  const expected = chunkCipherLength(file.size, file.chunk_size, file.chunk_count, index);
  const body = await readChunk(dirPrefix(file.dir_id), file.id, index, expected);
  if (body === null) {
    return NextResponse.json({ error: "chunk missing" }, { status: 404, headers: noStore });
  }
  if (body === "short") {
    return NextResponse.json({ error: "chunk incomplete" }, { status: 502, headers: noStore });
  }

  sweepDirsLater();
  if (index === 0) {
    markDownloadedLater(file.dir_id);
    after(() =>
      logAccess({
        event: "download",
        dir_name: dir,
        token_id: session.token_id,
        token_hint: session.token_hint,
        session_id: session.session_id,
        file_id: file.id,
        source: session.source,
        visitor,
      })
    );
  }

  return new Response(body, {
    headers: {
      "content-type": "application/octet-stream",
      "content-length": String(body.byteLength),
      "cache-control": "private, no-store",
      "x-content-type-options": "nosniff",
    },
  });
}
