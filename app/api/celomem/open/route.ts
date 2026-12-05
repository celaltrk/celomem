import { NextResponse, after, type NextRequest } from "next/server";
import {
  DIR_NAME_RE,
  SOURCE_MAX,
  TOKEN_RE,
  sessionCookieName,
} from "@/lib/celomem/constants";
import { notifyVisit } from "@/lib/celomem/notify";
import { sweepDirsLater } from "@/lib/celomem/sweep";
import {
  db,
  isLikelyBot,
  isProduction,
  logAccess,
  manifest,
  oneLine,
  openShare,
  randomId,
  sha256hex,
  str,
  visitorFrom,
} from "@/lib/celomem/server";

// Called by the share page's JavaScript right after it loads. This is where a
// link use is consumed (or an existing session resumed), so link previews that
// only fetch the HTML never use up a link.
export const runtime = "nodejs";

const noStore = { "cache-control": "no-store" };

export async function POST(request: NextRequest) {
  const body = await request.json().catch(() => null);
  const dir = str(body?.dir, 100);
  const token = str(body?.token, 100);
  const source = oneLine(body?.source, SOURCE_MAX) || null;
  const visitor = visitorFrom(request.headers, str(body?.referrer, 500) || null);

  const deny = (reason: string, extra: { token_id?: string; token_hint?: string } = {}) => {
    after(() =>
      logAccess({
        event: "denied",
        reason,
        dir_name: DIR_NAME_RE.test(dir) ? dir : null,
        source,
        visitor,
        ...extra,
      })
    );
    return NextResponse.json({ error: "forbidden", reason }, { status: 403, headers: noStore });
  };

  if (!DIR_NAME_RE.test(dir) || !TOKEN_RE.test(token)) return deny("invalid");
  if (isLikelyBot(visitor.user_agent)) return deny("bot");

  const tokenHash = sha256hex(token);
  const cookieName = sessionCookieName(tokenHash);
  const existing = request.cookies.get(cookieName)?.value;
  const newCookie = randomId(32);

  const result = await openShare({
    dir,
    tokenHash,
    cookieHash: existing ? sha256hex(existing) : null,
    newCookieHash: sha256hex(newCookie),
    consume: true,
    visitor,
    source,
  });

  if (result.status !== "active") {
    return deny(result.status === "denied" ? result.reason : "invalid", {
      token_id: "token_id" in result ? result.token_id : undefined,
      token_hint: "token_hint" in result ? result.token_hint : undefined,
    });
  }

  after(() =>
    logAccess({
      event: result.resumed ? "resume" : "open",
      reason: result.via,
      dir_name: dir,
      token_id: result.token_id,
      token_hint: result.token_hint,
      session_id: result.session_id,
      source,
      visitor,
    })
  );

  sweepDirsLater();
  const [files, { data: link, error: linkError }, { data: share }] = await Promise.all([
    manifest(result.dir_id),
    db().from("celomem_tokens").select("expires_at").eq("id", result.token_id).single(),
    db().from("celomem_dirs").select("delete_at").eq("id", result.dir_id).maybeSingle(),
  ]);
  if (linkError) throw linkError;
  // Access ends at the earliest of: the visitor's window, the link's expiry, the share's deletion.
  const endsAt = [result.expires_at, link.expires_at, share?.delete_at]
    .filter((t): t is string => Boolean(t))
    .reduce((a, b) => (Date.parse(b) < Date.parse(a) ? b : a));

  if (result.via === "new") {
    // A new visitor (not a refresh or a second browser on the same IP).
    after(() =>
      notifyVisit({
        dirId: result.dir_id,
        dirName: dir,
        tokenId: result.token_id,
        tokenHint: result.token_hint,
        sessionId: result.session_id,
        source,
        accessUntil: endsAt,
        visitor,
        siteUrl: request.nextUrl.origin,
      })
    );
  }

  const response = NextResponse.json(
    {
      dir,
      expiresAt: endsAt,
      serverTime: new Date().toISOString(),
      files: files.map((f) => ({
        id: f.id,
        pathEnc: f.path_enc,
        size: f.size,
        chunkSize: f.chunk_size,
        chunkCount: f.chunk_count,
        contentSalt: f.content_salt,
        completedAt: f.completed_at,
      })),
    },
    { headers: noStore }
  );
  if (result.set_cookie) {
    response.cookies.set(cookieName, newCookie, {
      httpOnly: true,
      secure: isProduction,
      sameSite: "lax",
      path: "/",
      expires: new Date(endsAt),
    });
  }
  return response;
}
