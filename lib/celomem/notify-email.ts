// The "someone opened your link" email (celomem toggle-notify). Email-safe
// HTML: tables and inline styles only, in the share page's colours.

import { timeZone, timeZoneNote } from "./config";

export interface VisitEmail {
  dir: string;
  tokenHint: string;
  uses: number | null;
  maxUses: number | null;
  source: string | null;
  openedAt: Date;
  accessUntil: string;
  ip: string;
  city: string | null;
  region: string | null;
  country: string | null;
  latitude: number | null;
  longitude: number | null;
  timezone: string | null;
  language: string | null;
  referrer: string | null;
  userAgent: string | null;
  siteUrl: string;
}

export const C = {
  page: "#f3f1ec",
  card: "#ffffff",
  border: "#e4dfd5",
  text: "#201e1b",
  muted: "#8a847a",
  soft: "#5b5650",
  accent: "#a2543a",
};
export const SANS = "-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif";
export const SERIF = "Georgia,'Times New Roman',serif";
export const MONO = "ui-monospace,SFMono-Regular,Menlo,Consolas,monospace";

export const esc = (value: string) =>
  value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");

function countryName(code: string | null) {
  if (!code) return null;
  try {
    return new Intl.DisplayNames(["en"], { type: "region" }).of(code.toUpperCase()) ?? code;
  } catch {
    return code;
  }
}

function flag(code: string | null) {
  if (!code || !/^[A-Za-z]{2}$/.test(code)) return "";
  return String.fromCodePoint(...[...code.toUpperCase()].map((c) => 0x1f1a5 + c.charCodeAt(0)));
}

export function deviceOf(userAgent: string | null) {
  const ua = userAgent ?? "";
  const browser =
    [["Edg/", "Edge"], ["OPR/", "Opera"], ["Firefox/", "Firefox"], ["CriOS/", "Chrome"], ["Chrome/", "Chrome"], ["Safari/", "Safari"]]
      .find(([token]) => ua.includes(token))?.[1] ?? "Unknown browser";
  const system =
    [["iPhone", "iPhone"], ["iPad", "iPad"], ["Android", "Android"], ["Windows", "Windows"], ["Mac OS X", "macOS"], ["Linux", "Linux"]]
      .find(([token]) => ua.includes(token))?.[1];
  return system ? `${browser} on ${system}` : browser;
}

export function when(date: Date) {
  return new Intl.DateTimeFormat("en-GB", {
    timeZone: timeZone(),
    weekday: "short",
    day: "numeric",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  }).format(date);
}

export function renderVisitEmail(v: VisitEmail) {
  const country = countryName(v.country);
  const place = [v.city, country].filter(Boolean).join(", ");
  const where = place ? `${flag(v.country)} ${place}`.trim() : null;
  const device = deviceOf(v.userAgent);
  const opens = v.uses != null && v.maxUses != null ? `${v.uses} of ${v.maxUses} opens used` : null;
  const map =
    v.latitude != null && v.longitude != null
      ? `https://www.openstreetmap.org/?mlat=${v.latitude}&mlon=${v.longitude}#map=11/${v.latitude}/${v.longitude}`
      : null;

  const rows: [string, string][] = [
    ["When", esc(`${when(v.openedAt)} ${timeZoneNote()}`)],
    ["Link", `<span style="font-family:${MONO};">${esc(v.tokenHint)}</span>${opens ? ` · ${esc(opens)}` : ""}`],
  ];
  if (v.source) rows.push(["Source", esc(v.source)]);
  rows.push(["Access until", esc(when(new Date(v.accessUntil)))]);
  if (where || v.region) {
    const detail = [where, v.region && !place.includes(v.region) ? v.region : null].filter(Boolean).join(" · ");
    rows.push([
      "Location",
      esc(detail) + (map ? ` · <a href="${esc(map)}" style="color:${C.accent};text-decoration:none;">map</a>` : ""),
    ]);
  }
  rows.push(["IP address", `<span style="font-family:${MONO};">${esc(v.ip)}</span>`]);
  rows.push(["Device", esc(device)]);
  if (v.language) rows.push(["Language", esc(v.language)]);
  if (v.timezone) rows.push(["Time zone", esc(v.timezone)]);
  if (v.referrer) rows.push(["Came from", esc(v.referrer)]);

  const rowHtml = rows
    .map(
      ([label, value]) => `
        <tr>
          <td style="padding:9px 0;border-top:1px solid ${C.border};width:128px;vertical-align:top;font:13px/1.5 ${SANS};color:${C.muted};">${label}</td>
          <td style="padding:9px 0;border-top:1px solid ${C.border};vertical-align:top;font:14px/1.5 ${SANS};color:${C.text};">${value}</td>
        </tr>`
    )
    .join("");

  const headline = where
    ? `was opened from <strong style="color:${C.text};font-weight:600;">${esc(where)}</strong>`
    : "was opened";

  const html = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light"><title>${esc(v.dir)} was opened</title></head>
<body style="margin:0;padding:0;background:${C.page};">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:${C.page};">
    <tr><td align="center" style="padding:32px 14px;">
      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px;background:${C.card};border:1px solid ${C.border};border-radius:16px;overflow:hidden;">
        <tr><td style="height:4px;background:${C.accent};font-size:0;line-height:0;">&nbsp;</td></tr>
        <tr><td style="padding:28px 32px 6px;">
          <div style="font:11px/1.4 ${MONO};letter-spacing:0.2em;text-transform:uppercase;color:${C.muted};">celomem · link opened</div>
          <div style="font:400 32px/1.15 ${SERIF};color:${C.text};margin-top:12px;word-break:break-all;">${esc(v.dir)}</div>
          <div style="font:15px/1.5 ${SANS};color:${C.soft};margin-top:8px;">${headline}</div>
        </td></tr>
        <tr><td style="padding:18px 32px 8px;">
          <table role="presentation" width="100%" cellpadding="0" cellspacing="0">${rowHtml}
          </table>
        </td></tr>
        ${
          v.userAgent
            ? `<tr><td style="padding:4px 32px 0;font:11px/1.5 ${MONO};color:${C.muted};word-break:break-all;">${esc(v.userAgent)}</td></tr>`
            : ""
        }
        <tr><td style="padding:22px 32px 28px;font:12px/1.6 ${SANS};color:${C.muted};">
          Turn these emails off with <span style="font-family:${MONO};color:${C.soft};">celomem toggle-notify ${esc(v.dir)}</span>.
          Full history: <span style="font-family:${MONO};color:${C.soft};">celomem log ${esc(v.dir)}</span>.
        </td></tr>
      </table>
      <div style="font:12px/1.5 ${SANS};color:${C.muted};margin-top:14px;">${esc(v.siteUrl.replace(/^https?:\/\//, ""))}</div>
    </td></tr>
  </table>
</body>
</html>`;

  const subject = `${v.dir} was opened${place ? ` from ${place}` : ""}`.replace(/[\r\n]+/g, " ");
  const text = [
    `${v.dir} ${where ? `was opened from ${place}` : "was opened"}`,
    "",
    ...rows.map(([label, value]) => `${label}: ${value.replace(/<[^>]+>/g, "").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;/g, "'")}`),
    v.userAgent ? `User agent: ${v.userAgent}` : "",
    "",
    `Turn these emails off with: celomem toggle-notify ${v.dir}`,
  ].join("\n");

  return { subject, html, text };
}
