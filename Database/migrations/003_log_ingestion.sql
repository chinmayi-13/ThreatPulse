USE threatpulse;
-- Existing websites have no API key until one is provisioned locally.
ALTER TABLE websites ADD COLUMN ingestion_key_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL;
-- CSV imports retain NULL event IDs; MySQL permits multiple NULLs in a unique index.
ALTER TABLE security_logs ADD COLUMN external_event_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL,
    ADD UNIQUE KEY uq_website_event (website_id, external_event_id);
