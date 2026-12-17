-- One-time migration. Back up first. Keeps all existing block history.
USE threatpulse;
-- The original unnamed UNIQUE(website_id,ip_address) is named website_id by MySQL.
-- Add a separate FK-supporting index before dropping it. Terminal records get NULL;
-- MySQL permits multiple NULLs in a UNIQUE index. All other states reserve the slot.
ALTER TABLE blocked_ips
    ADD INDEX idx_blocks_website (website_id),
    ADD COLUMN open_slot TINYINT GENERATED ALWAYS AS
        (CASE WHEN status IN ('cancelled','expired','unblocked') THEN NULL ELSE 1 END) STORED,
    ADD UNIQUE KEY uq_open_website_ip (website_id, ip_address, open_slot),
    DROP INDEX website_id;
