// The "files for you" email that `celomem link SHARE send LINK --to EMAIL`
// sends. Email-safe HTML (tables and inline styles), in the site's colours.
// Visitor-facing: essentials only.

import { timeZoneNote } from "./config";
import { C, MONO, SANS, SERIF, esc, when } from "./notify-email";

export interface ShareEmail {
  owner: string;
  dir: string;
  url: string;
  files: number | null;
  bytes: number | null;
  opensLeft: number;
  windowMinutes: number;
  expiresAt: string | null;
  message: string | null;
}

function size(bytes: number) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return unit === 0 ? `${value} B` : `${value.toFixed(1)} ${units[unit]}`;
}

function span(minutes: number) {
  const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;
  if (minutes % 1440 === 0) return plural(minutes / 1440, "day");
  if (minutes % 60 === 0) return plural(minutes / 60, "hour");
  return plural(minutes, "minute");
}

export function renderShareEmail(e: ShareEmail) {
  const host = new URL(e.url).host;
  const contents =
    e.files != null && e.files > 0
      ? `${e.files} file${e.files === 1 ? "" : "s"}${e.bytes != null ? ` · ${size(e.bytes)}` : ""}`
      : null;
  const opens = e.opensLeft === 1 ? "once" : e.opensLeft === 2 ? "twice" : `${e.opensLeft} times`;
  const details = [
    `You can open the link ${opens}.`,
    `After opening it, you have ${span(e.windowMinutes)} to download the files.`,
    e.expiresAt ? `The link expires on ${when(new Date(e.expiresAt))} ${timeZoneNote()}.` : null,
  ].filter(Boolean) as string[];

  const note = e.message
    ? `
        <tr><td style="padding:18px 32px 0;">
          <div style="border-left:3px solid ${C.accent};padding:2px 0 2px 14px;font:15px/1.6 ${SANS};color:${C.text};">${esc(e.message).replace(/\r?\n/g, "<br>")}</div>
        </td></tr>`
    : "";

  const html = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light"><title>${esc(e.owner)} shared files with you</title></head>
<body style="margin:0;padding:0;background:${C.page};">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:${C.page};">
    <tr><td align="center" style="padding:32px 14px;">
      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px;background:${C.card};border:1px solid ${C.border};border-radius:16px;overflow:hidden;">
        <tr><td style="height:4px;background:${C.accent};font-size:0;line-height:0;">&nbsp;</td></tr>
        <tr><td style="padding:28px 32px 0;">
          <div style="font:11px/1.4 ${MONO};letter-spacing:0.2em;text-transform:uppercase;color:${C.muted};">celomem</div>
          <div style="font:400 28px/1.2 ${SERIF};color:${C.text};margin-top:12px;">${esc(e.owner)} shared files with you</div>
        </td></tr>${note}
        <tr><td style="padding:22px 32px 0;">
          <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:${C.page};border:1px solid ${C.border};border-radius:12px;">
            <tr><td style="padding:16px 18px;">
              <div style="font:600 17px/1.4 ${SANS};color:${C.text};word-break:break-all;">${esc(e.dir)}</div>
              ${contents ? `<div style="font:13px/1.5 ${SANS};color:${C.muted};margin-top:2px;">${esc(contents)}</div>` : ""}
            </td></tr>
          </table>
        </td></tr>
        <tr><td style="padding:22px 32px 0;">
          <table role="presentation" cellpadding="0" cellspacing="0"><tr>
            <td style="border-radius:10px;background:${C.accent};">
              <a href="${esc(e.url)}" style="display:inline-block;padding:13px 26px;font:600 15px/1 ${SANS};color:#ffffff;text-decoration:none;border-radius:10px;">Open files</a>
            </td>
          </tr></table>
        </td></tr>
        <tr><td style="padding:18px 32px 0;font:14px/1.6 ${SANS};color:${C.soft};">
          ${details.map(esc).join("<br>")}
        </td></tr>
        <tr><td style="padding:14px 32px 0;font:13px/1.5 ${SANS};color:${C.soft};">
          &#128274;&nbsp;End-to-end encrypted
        </td></tr>
        <tr><td style="padding:22px 32px 28px;">
          <div style="border-top:1px solid ${C.border};padding-top:16px;font:12px/1.6 ${SANS};color:${C.muted};">
            If the button doesn't work, copy this link into your browser.
            <div style="font:12px/1.5 ${MONO};color:${C.soft};word-break:break-all;margin-top:6px;">${esc(e.url)}</div>
          </div>
        </td></tr>
      </table>
      <div style="font:12px/1.5 ${SANS};color:${C.muted};margin-top:14px;">${esc(host)}</div>
    </td></tr>
  </table>
</body>
</html>`;

  const subject = `${e.owner} shared “${e.dir}” with you`.replace(/[\r\n]+/g, " ");
  const text = [
    `${e.owner} shared files with you.`,
    "",
    ...(e.message ? [e.message, ""] : []),
    contents ? `${e.dir} (${contents})` : e.dir,
    "",
    `Open the files: ${e.url}`,
    "",
    ...details,
    "End-to-end encrypted.",
  ].join("\n");

  return { subject, html, text };
}
