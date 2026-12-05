import { NextResponse } from "next/server";
import { handleUpload } from "@/lib/celomem/ask";

// Uploads from the /celomem/upload/<token> page (see lib/celomem/ask.ts).
export const runtime = "nodejs";
export const maxDuration = 60;

const OPS = new Set(["open", "status", "file", "chunk", "file-done", "finish"]);

async function handle(request: Request, { params }: { params: Promise<{ op: string }> }) {
  const { op } = await params;
  if (!OPS.has(op)) return NextResponse.json({ error: "not found" }, { status: 404 });
  if (request.method !== (op === "chunk" ? "PUT" : "POST")) {
    return NextResponse.json({ error: "method not allowed" }, { status: 405 });
  }
  return handleUpload(op, request);
}

export const POST = handle;
export const PUT = handle;
