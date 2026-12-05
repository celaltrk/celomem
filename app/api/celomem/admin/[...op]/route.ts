import { NextResponse } from "next/server";
import { AdminError, dispatch } from "@/lib/celomem/admin";
import { AskError } from "@/lib/celomem/ask";
import { verifyAdminRequest } from "@/lib/celomem/auth";
import { ConfigError, readBody } from "@/lib/celomem/server";
import { MAX_CHUNK_SIZE, TAG_BYTES } from "@/lib/celomem/constants";

// Signed requests from the celomem CLI only (see lib/celomem/auth.ts).
export const runtime = "nodejs";
export const maxDuration = 60;

async function handle(
  request: Request,
  { params }: { params: Promise<{ op: string[] }> }
) {
  const { op } = await params;
  // Unsigned requests are turned away before their body is read.
  if (!request.headers.get("x-celomem-signature") || !request.headers.get("x-celomem-timestamp")) {
    return NextResponse.json({ error: "missing signature" }, { status: 401 });
  }
  const body = await readBody(request, MAX_CHUNK_SIZE + TAG_BYTES);
  if (!body) {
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
