-- ThreatPulse: one-time migration for existing database.
-- Back up before running. Do not rerun if already applied.
-- Existing websites remain unassigned (NULL); existing data is retained.
USE threatpulse;

ALTER TABLE websites
    ADD COLUMN owner_user_id INT NULL,
    ADD CONSTRAINT fk_websites_owner FOREIGN KEY (owner_user_id)
        REFERENCES users(user_id);

-- Plans and billing schema only. No payments or active subscriptions are created.
CREATE TABLE plans (
    plan_id INT PRIMARY KEY AUTO_INCREMENT,
    plan_name VARCHAR(100) NOT NULL UNIQUE,
    amount_paise INT UNSIGNED NOT NULL,
    duration_days INT UNSIGNED NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    CHECK (duration_days > 0)
);

CREATE TABLE subscriptions (
    subscription_id INT PRIMARY KEY AUTO_INCREMENT,
    user_id INT NOT NULL,
    plan_id INT NOT NULL,
    status ENUM('pending','active','expired','cancelled') NOT NULL DEFAULT 'pending',
    starts_at DATETIME NULL,
    expires_at DATETIME NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(user_id),
    FOREIGN KEY (plan_id) REFERENCES plans(plan_id),
    CHECK (expires_at IS NULL OR (starts_at IS NOT NULL AND expires_at > starts_at))
);

CREATE TABLE transactions (
    transaction_id CHAR(36) PRIMARY KEY,
    subscription_id INT NOT NULL,
    amount_paise INT UNSIGNED NOT NULL,
    currency CHAR(3) NOT NULL DEFAULT 'INR',
    payment_mode ENUM('simulated','gateway_test') NOT NULL,
    status ENUM('pending','success','failed') NOT NULL DEFAULT 'pending',
    provider_reference VARCHAR(191) UNIQUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (subscription_id) REFERENCES subscriptions(subscription_id)
);

-- Admin assigns an existing website only after verifying ownership.
-- Run these SELECTs first to identify actual IDs:
-- SELECT user_id, username, role FROM users;
-- SELECT website_id, website_name, owner_user_id FROM websites;
-- Example (replace IDs; do not execute blindly):
-- UPDATE websites w JOIN users u ON u.user_id = 7 AND u.role = 'Client'
-- SET w.owner_user_id = u.user_id WHERE w.website_id = 3 AND w.owner_user_id IS NULL;
