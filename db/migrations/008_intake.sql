-- HK 2026 — Bagitto durable intake (fast 202, asynchronous materialisation)
--
-- The request path commits ONE small durable row per accepted batch in Hot
-- (all seven checks already passed, secrets masked, identifiers pseudonymised,
-- personal data AES-GCM encrypted before this row is written).  The 202 is
-- returned once this row is fsync'ed: that IS the durable Hot write measured by
-- hk_ingestion_seconds.  A dedicated pipeline process then materialises, within
-- the contract's 5 s budget, the custody link (hash chain), the events rows,
-- the archive outbox bytes and the three replication jobs in one transaction.
--
-- Rows are kept forever with state='done' and payload/leaves set to NULL so
-- the primary key on batch_id remains the authoritative replay registry.
CREATE TABLE IF NOT EXISTS intake_batches (
    seq                  bigserial   PRIMARY KEY,
    batch_id             uuid        NOT NULL UNIQUE,
    received_at          timestamptz NOT NULL,
    source_module        text        NOT NULL,
    key_fingerprint      text        NOT NULL,
    created_at_raw       text        NOT NULL,
    payload_hash         text        NOT NULL,
    merkle_root          text        NOT NULL,
    event_count          smallint    NOT NULL,
    pow_nonce            bigint      NOT NULL,
    pow_difficulty       smallint    NOT NULL,
    required_difficulty  smallint    NOT NULL,
    leaves_bytes         bytea,
    payload              bytea,
    state                text        NOT NULL DEFAULT 'pending'
                         CHECK (state IN ('pending', 'done', 'failed')),
    attempts             integer     NOT NULL DEFAULT 0,
    created_at           timestamptz NOT NULL DEFAULT now(),
    processed_at         timestamptz
);
CREATE INDEX IF NOT EXISTS intake_batches_pending
    ON intake_batches (seq) WHERE state = 'pending';
ALTER TABLE intake_batches ALTER COLUMN payload SET STORAGE EXTERNAL;
ALTER TABLE intake_batches ALTER COLUMN leaves_bytes SET STORAGE EXTERNAL;
