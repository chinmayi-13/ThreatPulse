CREATE DATABASE threatpulse;
USE threatpulse;
create table websites(website_id int PRIMARY KEY AUTO_INCREMENT, website_name varchar(100) NOT NULL, website_url VARCHAR(255) NOT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
DESC websites;
INSERT INTO websites (website_name, website_url)
VALUES ('Student Portal', 'https://student.example.com');
select * from websites;
UPDATE websites
SET website_name = 'College Portal'
WHERE website_id = 1;
DELETE FROM websites
WHERE website_id = 1;
SELECT * FROM websites;
CREATE TABLE users (
    user_id INT PRIMARY KEY AUTO_INCREMENT,
    username VARCHAR(50) UNIQUE NOT NULL,
    display_name VARCHAR(100) NOT NULL,
    email VARCHAR(100) UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(30) DEFAULT 'Admin',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE security_logs (
    log_id INT PRIMARY KEY AUTO_INCREMENT,
    website_id INT,
    source_ip VARCHAR(45) NOT NULL,
    username VARCHAR(100),
    endpoint VARCHAR(255),
    status_code INT,
    user_agent VARCHAR(500),
    request_data TEXT,
    log_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (website_id)
        REFERENCES websites(website_id)
);
CREATE TABLE incidents (
    incident_id INT PRIMARY KEY AUTO_INCREMENT,
    website_id INT,
    threat_type VARCHAR(50) NOT NULL,
    source_ip VARCHAR(45) NOT NULL,
    username VARCHAR(100),
    endpoint VARCHAR(255),
    severity VARCHAR(20) NOT NULL,
    risk_score DECIMAL(5,2),
    description TEXT,
    explanation TEXT,
    status VARCHAR(30) DEFAULT 'open',
    notes TEXT,
    detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    resolved_at TIMESTAMP NULL,
    FOREIGN KEY (website_id)
        REFERENCES websites(website_id)
);
CREATE TABLE blocked_ips (
    block_id INT PRIMARY KEY AUTO_INCREMENT,
    website_id INT NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    reason VARCHAR(255) NOT NULL,
    duration_minutes INT NOT NULL,
    status VARCHAR(20) DEFAULT 'pending',
    blocked_at TIMESTAMP NULL,
    expires_at TIMESTAMP NULL,
    FOREIGN KEY (website_id)
        REFERENCES websites(website_id),
    UNIQUE (website_id, ip_address)
);
CREATE TABLE settings (
    settings_id INT PRIMARY KEY,
    max_login_attempts INT DEFAULT 10,
    detection_window INT DEFAULT 60,
    block_duration INT DEFAULT 30,
    auto_block BOOLEAN DEFAULT FALSE,
    critical_email BOOLEAN DEFAULT TRUE,
    weekly_summary BOOLEAN DEFAULT TRUE,
    browser_alerts BOOLEAN DEFAULT FALSE
);
INSERT INTO settings (settings_id)
VALUES (1);
SHOW TABLES;
INSERT INTO websites (website_name, website_url)
VALUES ('Student Portal', 'https://student.example.com');
SELECT * FROM websites;
SELECT username, display_name, role FROM users;
SELECT * FROM settings;