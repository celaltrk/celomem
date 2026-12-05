// Deletes self-deleting (quickshare) directories whose delete_at has passed.
// Runs after responses of the celomem API routes, at most once a minute per
// server instance, so no cron job is needed.

import { after } from "next/server";
import { deleteBlobs, dirPrefix } from "./blob";
import { db } from "./server";

let lastSweep = 0;

export async function sweepDirs() {
  const { data, error } = await db()
    .from("celomem_dirs")
    .select("id")
    .lte("delete_at", new Date().toISOString())
    .limit(20);
  if (error) throw error;
  for (const dir of data ?? []) {
    await deleteBlobs(dirPrefix(dir.id));
    await db().from("celomem_dirs").delete().eq("id", dir.id);
  }
}

export function sweepDirsLater() {
  if (Date.now() - lastSweep < 60_000) return;
  lastSweep = Date.now();
  after(async () => {
    try {
      await sweepDirs();
    } catch (error) {
      console.error("celomem sweep", error);
    }
  });
}

/** A visitor started downloading: a quickshare now deletes itself after its grace period. */
export function markDownloadedLater(dirId: string) {
  after(async () => {
    const { error } = await db().rpc("celomem_mark_downloaded", { p_dir_id: dirId });
    if (error) console.error("celomem mark downloaded", error.message);
  });
}
