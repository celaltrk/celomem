import { NextResponse } from "next/server";
import { AdminError, dispatch } from "@/lib/celomem/admin";
import { AskError } from "@/lib/celomem/ask";
import { verifyAdminRequest } from "@/lib/celomem/auth";
import { ConfigError } from "@/lib/celomem/server";
import { MAX_CHUNK_SIZE, TAG_BYTES } from "@/lib/celomem/constants";

// Signed requests from the celomem CLI only (see lib/celomem/auth.ts).
export const runtime = "nodejs";
export const maxDuration = 60;

async function handle(
  request: Request,
  { params }: { params: Promise<{ op: string[] }> }
) {
  const { op } = await params;
  const body = new Uint8Array(await request.arrayBuffer());
  if (body.byteLength > MAX_CHUNK_SIZE + TAG_BYTES) {
    return NextResponse.json({ error: "body too large" }, { status: 413 });
  }

  const auth = verifyAdminRequest(request, body);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error }, { status: auth.status });
  }

  try {
    return await dispatch(request.method, op, body);
  } catch (error) {
    if (error instanceof AdminError || error instanceof AskError) {
      return NextResponse.json({ error: error.message }, { status: error.status });
    }
    if (error instanceof ConfigError) {
      return NextResponse.json({ error: `${error.message} (see \`celomem status\`)` }, { status: 503 });
    }
    console.error("celomem admin", op.join("/"), error);
    const message =
      error && typeof error === "object" && "message" in error
        ? String(error.message)
        : "internal error";
    return NextResponse.json({ error: message }, { status: 500 });
  }
}

export const GET = handle;
export const POST = handle;
export const PUT = handle;
