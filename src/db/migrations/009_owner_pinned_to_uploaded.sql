-- 007_owner_pinned stored pin dates in owners.pinned, which upstream then added as
-- owners.uploaded in 007_owner_uploaded. Keep the real pin dates over the backfill
-- from blobs.uploaded, then drop the duplicate column.
UPDATE owners SET uploaded = pinned WHERE pinned IS NOT NULL;
ALTER TABLE owners DROP COLUMN pinned;
