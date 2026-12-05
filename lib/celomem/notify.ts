// Emails the owner when a new visitor opens a link of a directory that has
// notifications on (`celomem toggle-notify DIR`). Runs inside after(), so the
// visitor never waits for it; the outcome is written to the access log.

import { Resend } from "resend";
import { emailConfig } from "./config";
import { renderVisitEmail } from "./notify-email";
import { db, logAccess, type Visitor } from "./server";

export async function notifyVisit(visit: {
  dirId: string;
  dirName: string;
  tokenId: string;
  tokenHint: string;
  sessionId: string;
  source: string | null;
  accessUntil: string;
  visitor: Visitor;
  siteUrl: string;
}) {
  try {
    const [{ data: dir }, { data: token }] = await Promise.all([
      db().from("celomem_dirs").select("notify").eq("id", visit.dirId).maybeSingle(),
      db().from("celomem_tokens").select("uses, max_uses").eq("id", visit.tokenId).maybeSingle(),
    ]);
    if (!dir?.notify) return;

    const record = (reason: string) =>
      logAccess({
        event: "notify",
        reason,
        dir_name: visit.dirName,
        token_id: visit.tokenId,
        token_hint: visit.tokenHint,
        session_id: visit.sessionId,
        source: visit.source,
        visitor: visit.visitor,
      });

    const email = emailConfig();
    if (!email.apiKey || !email.ownerEmail) {
      await record(`failed: ${email.apiKey ? "CELOMEM_OWNER_EMAIL" : "RESEND_API_KEY"} is not set`);
      return;
    }
    const v = visit.visitor;
    const message = renderVisitEmail({
      dir: visit.dirName,
      tokenHint: visit.tokenHint,
      uses: token?.uses ?? null,
      maxUses: token?.max_uses ?? null,
      source: visit.source,
      openedAt: new Date(),
      accessUntil: visit.accessUntil,
      ip: v.ip,
      city: v.city,
      region: v.region,
      country: v.country,
      latitude: v.latitude,
      longitude: v.longitude,
      timezone: v.timezone,
      language: v.language,
      referrer: v.referrer,
      userAgent: v.user_agent,
      siteUrl: visit.siteUrl,
    });
    const { data, error } = await new Resend(email.apiKey).emails.send({
      from: email.notifyFrom,
      to: email.ownerEmail,
      subject: message.subject,
      html: message.html,
      text: message.text,
    });
    await record(error ? `failed: ${error.message}`.slice(0, 300) : `sent ${data?.id ?? ""}`.trim());
  } catch (error) {
    console.error("celomem notify", error);
  }
}
