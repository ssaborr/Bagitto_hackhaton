-- HK 2026 — Bagitto hot-path index trimming
-- The ingest COPY is the largest CPU cost inside the Hot transaction.  A
-- 5 000-row benchmark on the target Hot instance measured ~34 ms for an
-- unindexed COPY, ~94 ms with two hash indexes and ~137-203 ms with the GIN
-- pseudonym expression index on top: index maintenance was ~80% of the COPY.
-- The forensic API only performs equality lookups on events:
--   * uuid search: log_id = x OR batch_id = x;
--   * pseudonym search: one of the four pseudonym columns equals x.
-- received_at is never filtered or ordered on by the API (the hypertable
-- already prunes chunks by time), so its index only costs insert work.
-- The batch_id hash index is kept because it makes a batch lookup on a recent
-- chunk instant; pseudonym searches use a sequential scan over the 24 h Hot
-- window (measured well below the 2 s forensic budget) and the archive
-- fallback remains available for older batches.
DROP INDEX IF EXISTS events_received_at_idx;
DROP INDEX IF EXISTS events_action;
DROP INDEX IF EXISTS events_event_type;
DROP INDEX IF EXISTS events_log_id;
DROP INDEX IF EXISTS events_batch;
DROP INDEX IF EXISTS events_src_ip;
DROP INDEX IF EXISTS events_subject;
DROP INDEX IF EXISTS events_log_id_hash;
DROP INDEX IF EXISTS events_pseudonym_gin;

CREATE INDEX IF NOT EXISTS events_batch_hash ON events USING hash (batch_id);
