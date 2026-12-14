-- HK 2026 — Bagitto: archive outbox without duplicating the WORM bytes.
--
-- The durable intake row already stores the sanitised archive fragments
-- (compressed once).  Materialising a batch no longer copies a second ~171 KB
-- compressed archive blob into archive_pending: the row keeps the metadata
-- (object_key, sha256, size) with object_bytes NULL, and the archive worker
-- rebuilds the exact WORM bytes from intake_batches.payload + custody
-- previous_hash/current_hash (verified against archive_sha256) just before the
-- idempotent PUTs.  Older rows with object_bytes set keep working unchanged.
ALTER TABLE archive_pending ALTER COLUMN object_bytes DROP NOT NULL;
