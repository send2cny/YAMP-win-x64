-- upgrade.sql - bring an EXISTING install up to the full control set.
--
-- Safe to run against a database that already has app_account/audit_log. New tables use IF NOT EXISTS
-- (idempotent). For the new COLUMNS, MySQL has no "ADD COLUMN IF NOT EXISTS" - if a column already
-- exists you'll get a harmless "Duplicate column" error on that line; skip it and continue.
--
--   python stack.py mysql < workspace\php\secure-app\sql\upgrade.sql
-- Then re-grant (below) and run:  php cli.php assess   to confirm everything is in place.

USE app_demo;

-- new columns on app_account (ignore a "Duplicate column name" error if already applied)
ALTER TABLE app_account ADD COLUMN mfa_secret     VARBINARY(256) NOT NULL DEFAULT '';
ALTER TABLE app_account ADD COLUMN email_verified TINYINT(1)     NOT NULL DEFAULT 1;  -- existing users stay usable

-- new tables (idempotent)
CREATE TABLE IF NOT EXISTS login_throttle (
    username   VARCHAR(32) PRIMARY KEY,
    fails      INT NOT NULL DEFAULT 0,
    last_fail  TIMESTAMP NULL DEFAULT NULL,
    locked_until TIMESTAMP NULL DEFAULT NULL
);
CREATE TABLE IF NOT EXISTS app_token (
    id         BIGINT AUTO_INCREMENT PRIMARY KEY,
    purpose    ENUM('verify','reset') NOT NULL,
    username   VARCHAR(32) NOT NULL,
    token_hash CHAR(64) NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    used_at    TIMESTAMP NULL DEFAULT NULL,
    INDEX (token_hash)
);
CREATE TABLE IF NOT EXISTS app_recovery_code (
    id BIGINT AUTO_INCREMENT PRIMARY KEY, username VARCHAR(32) NOT NULL,
    code_hash CHAR(64) NOT NULL, used_at TIMESTAMP NULL DEFAULT NULL, INDEX (username)
);
CREATE TABLE IF NOT EXISTS app_setting (
    name VARCHAR(64) PRIMARY KEY, value VARCHAR(2000) NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS app_rate (
    rkey VARCHAR(160) PRIMARY KEY, hits INT NOT NULL DEFAULT 0,
    window_start TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS api_token (
    id BIGINT AUTO_INCREMENT PRIMARY KEY, username VARCHAR(32) NOT NULL, token_hash CHAR(64) NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, last_used TIMESTAMP NULL DEFAULT NULL,
    expires_at TIMESTAMP NOT NULL, INDEX (token_hash)
);

-- extend the least-privilege grants to the new objects/columns
GRANT SELECT, INSERT, UPDATE, DELETE ON app_demo.login_throttle    TO 'app_user'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON app_demo.app_token         TO 'app_user'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON app_demo.app_recovery_code TO 'app_user'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON app_demo.app_setting       TO 'app_user'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON app_demo.app_rate          TO 'app_user'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON app_demo.api_token         TO 'app_user'@'localhost';
GRANT SELECT (id, username, role, created_at, email_verified)   ON app_demo.app_account TO 'app_admin'@'localhost';
GRANT INSERT (username, role, pw_hash, email_enc, nric_enc, email_verified) ON app_demo.app_account TO 'app_admin'@'localhost';
FLUSH PRIVILEGES;
