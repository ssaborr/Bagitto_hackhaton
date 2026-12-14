-- HK 2026 — Bagitto: cheap time filter for the recent-events sample.
--
-- The provided postgres-exporter secret detector reads the most recent rows of
-- ``events``.  Without a time index TimescaleDB scans the whole active chunk
-- and sorts it (~1.2 s under a 15k events/s load), which competes with ingest.
-- A BRIN index is a few KiB per chunk and costs almost nothing on INSERT, while
-- letting the detector's ``received_at > now() - interval '10 seconds'`` skip
-- every older block (~3 ms measured).  TimescaleDB propagates the index to
-- existing chunks and to chunks created later automatically.
CREATE INDEX IF NOT EXISTS events_received_at_brin
    ON events USING brin (received_at) WITH (pages_per_range = 32);
