-- Tracks new exact-file imports only. Existing logs are not deleted or modified.
USE threatpulse;
CREATE TABLE IF NOT EXISTS csv_imports (
    website_id INT NOT NULL,
    file_sha256 CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    imported_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (website_id, file_sha256),
    FOREIGN KEY (website_id) REFERENCES websites(website_id) ON DELETE CASCADE
) ENGINE=InnoDB;
