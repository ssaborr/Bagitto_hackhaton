-- HK 2026 — Bagitto archive staging storage
-- `archive_pending.object_bytes` already holds compressed bytes (zstd level 1),
-- so PostgreSQL's default TOAST compression (pglz) only burns CPU trying to
-- compress incompressible data on every insert.  EXTERNAL stores it out of line
-- without a second compression pass.  `custody.merkle_leaves_bytes` is a packed
-- digest block (32 random bytes per leaf) with the same property.
ALTER TABLE archive_pending ALTER COLUMN object_bytes SET STORAGE EXTERNAL;
ALTER TABLE custody ALTER COLUMN merkle_leaves_bytes SET STORAGE EXTERNAL;
