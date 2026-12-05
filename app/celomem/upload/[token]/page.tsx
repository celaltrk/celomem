import type { Metadata } from "next";
import { cookies, headers } from "next/headers";
import { forbidden } from "next/navigation";
import AskUpload from "@/components/celomem/ask-upload";
import { askCookieName, peekAsk } from "@/lib/celomem/ask";
import { TOKEN_RE } from "@/lib/celomem/constants";
import { sha256hex, visitorFrom } from "@/lib/celomem/server";

// /celomem/upload/<token>#<key>: the page `celomem ask` links to. It only
// checks the link here; the browser claims it and uploads via /api/celomem/ask.

export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: "Send files",
  robots: { index: false, follow: false },
  referrer: "no-referrer",
};

export default async function UploadPage({ params }: { params: Promise<{ token: string }> }) {
  const { token } = await params;
  if (!TOKEN_RE.test(token)) forbidden();

  const requestHeaders = await headers();
  const cookie = (await cookies()).get(askCookieName(sha256hex(token)))?.value;
  const result = await peekAsk(token, cookie, visitorFrom(requestHeaders, requestHeaders.get("referer")));
  if (result.status === "denied") forbidden();

  return <AskUpload token={token} />;
}
