import type { Metadata } from "next";
import { cookies, headers } from "next/headers";
import { forbidden } from "next/navigation";
import { after } from "next/server";
import ShareView from "@/components/celomem/share-view";
import {
  DIR_NAME_RE,
  SOURCE_MAX,
  TOKEN_RE,
  sessionCookieName,
} from "@/lib/celomem/constants";
import { logAccess, oneLine, openShare, sha256hex, visitorFrom } from "@/lib/celomem/server";

// /celomem/<dir>?token=<token>&source=<where it was shared>#<decryption key>
//
// This server render only *checks* the link (403 when it is invalid or used
// up for this visitor). Consuming a use happens in the browser, via
// /api/celomem/open, so link previews and crawlers can't burn a one-time link.

export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: "Shared files",
  robots: { index: false, follow: false },
  referrer: "no-referrer",
};

type Props = {
  params: Promise<{ dir: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
};

const first = (value: string | string[] | undefined) =>
  (Array.isArray(value) ? value[0] : value)?.trim() ?? "";

export default async function SharePage({ params, searchParams }: Props) {
  const { dir } = await params;
  const query = await searchParams;
  const token = first(query.token);
  const source = oneLine(first(query.source), SOURCE_MAX) || null;
  const requestHeaders = await headers();
  const visitor = visitorFrom(requestHeaders, requestHeaders.get("referer"));

  const deny = (reason: string, extra: { token_id?: string; token_hint?: string } = {}): never => {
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
    forbidden();
  };

  if (!DIR_NAME_RE.test(dir) || !TOKEN_RE.test(token)) deny("invalid");

  const tokenHash = sha256hex(token);
  const cookie = (await cookies()).get(sessionCookieName(tokenHash))?.value;
  const result = await openShare({
    dir,
    tokenHash,
    cookieHash: cookie ? sha256hex(cookie) : null,
    newCookieHash: null,
    consume: false,
    visitor,
    source,
  });
  if (result.status === "denied") {
    deny(result.reason, { token_id: result.token_id, token_hint: result.token_hint });
  }

  return <ShareView dir={dir} token={token} source={source} />;
}
