import { NextResponse } from "next/server";
import { healthReport } from "@/lib/celomem/health";

// Public: what is configured, without secrets or raw error messages. The CLI
// uses it to recognise a celomem server (`celomem connect`); `celomem status`
// gets the detailed report through the signed admin API.
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  const report = await healthReport(false);
  return NextResponse.json(report, { headers: { "cache-control": "no-store" } });
}
