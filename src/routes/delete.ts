/**
 * BUD-12: DELETE /:sha256[.ext]
 *
 * Auth required (BUD-11, t=delete).
 * Removes the signer's pin, then the blob once nobody pins it (draft BUD blob pinning).
 * Multiple x tags must NOT be interpreted as multi-delete.
 *
 * Accepts both bare-hash URLs (DELETE /<sha256>) and extension URLs
 * (DELETE /<sha256>.jpg) — the extension is ignored; the hash is extracted
 * and used to look up the blob's stored MIME type, which determines the
 * on-disk filename.
 */

import { Hono } from "@hono/hono";
import type { Client } from "@libsql/client";
import { extension as extFromMime } from "@std/media-types";
import type { IBlobStorage } from "../storage/interface.ts";
import { countOwners, deleteBlob, getBlob, getMediaThumbnailsForParent, isOwner, removeOwner } from "../db/blobs.ts";
import { requireAuth, requireXTag } from "../middleware/auth.ts";
import type { BlossomVariables } from "../middleware/auth.ts";
import { errorResponse } from "../middleware/errors.ts";

const SHA256_RE = /^[0-9a-f]{64}$/;

/** Derive the stored file extension from a MIME type. Empty string if none. */
function mimeToExt(mime: string | null): string {
  if (!mime || mime === "application/octet-stream") return "";
  return extFromMime(mime) ?? "";
}

export function buildDeleteRouter(
  db: Client,
  storage: IBlobStorage,
): Hono<{ Variables: BlossomVariables }> {
  const app = new Hono<{ Variables: BlossomVariables }>();

  // Accept both /<sha256> and /<sha256>.<ext> — extract hash from filename segment
  app.delete("/:filename", async (ctx) => {
    const filename = ctx.req.param("filename") ?? "";
    const match = filename.match(/([0-9a-f]{64})/);
    const hash = match?.[1] ?? "";

    if (!SHA256_RE.test(hash)) {
      return errorResponse(ctx, 400, "Invalid sha256 hash");
    }

    const auth = requireAuth(ctx, "delete");
    requireXTag(auth, hash);

    // A non-owner gets the same 404 as for a missing blob, so this does not reveal whether it exists
    if (!(await isOwner(db, hash, auth.pubkey))) {
      return errorResponse(ctx, 404, "Blob not found");
    }

    const blob = await getBlob(db, hash);
    if (!blob) {
      return errorResponse(ctx, 404, "Blob not found");
    }

    const ext = mimeToExt(blob.type);

    await removeOwner(db, hash, auth.pubkey);
    if ((await countOwners(db, hash)) > 0) {
      return ctx.body(null, 204);
    }

    const thumbnails = await getMediaThumbnailsForParent(db, hash);
    await deleteBlob(db, hash);

    // Remove from storage backend (best-effort — DB record is the source of truth)
    await storage.remove(hash, ext).catch((err) => console.warn(`Failed to remove blob ${hash} from storage:`, err));
    for (const thumbnail of thumbnails) {
      await deleteBlob(db, thumbnail.sha256).catch((err) =>
        console.warn(
          `Failed to remove thumbnail blob ${thumbnail.sha256} from DB:`,
          err,
        )
      );
      await storage.remove(thumbnail.sha256, mimeToExt(thumbnail.type)).catch((
        err,
      ) =>
        console.warn(
          `Failed to remove thumbnail blob ${thumbnail.sha256} from storage:`,
          err,
        )
      );
    }

    return ctx.body(null, 204);
  });

  return app;
}
