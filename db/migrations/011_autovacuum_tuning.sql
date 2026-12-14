-- 011_autovacuum_tuning.sql
-- High-churn tables: make autovacuum less trigger-happy so the TOAST vacuum
-- of freed intake payloads does not create periodic I/O bursts during the
-- 15k events/s trial.  Defaults trigger after ~20 % dead rows (a few hundred
-- batches here); these thresholds keep the first vacuum out of a short run
-- while still reclaiming space on a long-lived volume.
ALTER TABLE intake_batches
    SET (autovacuum_vacuum_scale_factor = 0.5,
         autovacuum_vacuum_threshold = 5000,
         autovacuum_vacuum_cost_delay = 10);
ALTER TABLE custody
    SET (autovacuum_vacuum_scale_factor = 0.2,
         autovacuum_vacuum_threshold = 5000,
         autovacuum_vacuum_cost_delay = 10);
ALTER TABLE replication_jobs
    SET (autovacuum_vacuum_scale_factor = 0.2,
         autovacuum_vacuum_threshold = 5000,
         autovacuum_vacuum_cost_delay = 10);
ALTER TABLE archive_pending
    SET (autovacuum_vacuum_scale_factor = 0.2,
         autovacuum_vacuum_threshold = 2000,
         autovacuum_vacuum_cost_delay = 10);
