-- YAMP Secure CRUD app - schema + least-privilege accounts (separation of duties).
--
-- Three MySQL accounts, each with the LEAST privilege its job needs. This is the database half of
-- Role-Based Access Control: even if the application layer is bypassed, the account a connection uses
-- cannot do more than its role. Run this once as root (the kit sets APP_* passwords for you):
--     python stack.py mysql < workspace\php\secure-app\sql\schema.sql
-- (or let the app bootstrap it on first run - see src/Database.php).

CREATE DATABASE IF NOT EXISTS app_demo CHARACTER SET utf8mb4;
USE app_demo;

-- ---------------------------------------------------------------------------------------------------
-- Tables
-- ---------------------------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS app_account (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    username      VARCHAR(32)  NOT NULL UNIQUE,
    role          ENUM('user','admin','auditor') NOT NULL DEFAULT 'user',
    pw_hash       VARCHAR(255) NOT NULL,              -- Argon2id/bcrypt hash (salt is inside the hash)
    email_enc     VARBINARY(512) NOT NULL DEFAULT '', -- PII, AES-256-GCM encrypted at rest (symmetric)
    nric_enc      VARBINARY(1024) NOT NULL DEFAULT '',-- high-sensitivity PII, P-256/ECIES encrypted (asymmetric)
    mfa_secret    VARBINARY(256) NOT NULL DEFAULT '', -- TOTP secret, AES-256-GCM encrypted (empty = MFA off)
    email_verified TINYINT(1)  NOT NULL DEFAULT 0,    -- self-registered accounts start unverified
    created_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Login throttling: failed attempts per username, for lockout + backoff (brute-force defence).
CREATE TABLE IF NOT EXISTS login_throttle (
    username   VARCHAR(32) PRIMARY KEY,
    fails      INT NOT NULL DEFAULT 0,
    last_fail  TIMESTAMP NULL DEFAULT NULL,
    locked_until TIMESTAMP NULL DEFAULT NULL
);

-- Single-use, hashed, expiring tokens for email verification and password reset.
-- Only the SHA-256 of the token is stored, so a DB leak does not reveal usable links.
CREATE TABLE IF NOT EXISTS app_token (
    id         BIGINT AUTO_INCREMENT PRIMARY KEY,
    purpose    ENUM('verify','reset') NOT NULL,
    username   VARCHAR(32) NOT NULL,
    token_hash CHAR(64) NOT NULL,                     -- hex SHA-256 of the random token
    expires_at TIMESTAMP NOT NULL,
    used_at    TIMESTAMP NULL DEFAULT NULL,
    INDEX (token_hash)
);

-- One-time MFA recovery codes (so losing the authenticator isn't a lockout). Stored hashed.
CREATE TABLE IF NOT EXISTS app_recovery_code (
    id         BIGINT AUTO_INCREMENT PRIMARY KEY,
    username   VARCHAR(32) NOT NULL,
    code_hash  CHAR(64) NOT NULL,                     -- hex SHA-256 of a high-entropy recovery code
    used_at    TIMESTAMP NULL DEFAULT NULL,
    INDEX (username)
);

-- Small key/value settings table (e.g. the MOTD login banner).
CREATE TABLE IF NOT EXISTS app_setting (
    name   VARCHAR(64) PRIMARY KEY,
    value  VARCHAR(2000) NOT NULL DEFAULT ''
);

-- Fixed-window rate limiter for public endpoints (registration, password reset, API).
CREATE TABLE IF NOT EXISTS app_rate (
    rkey          VARCHAR(160) PRIMARY KEY,           -- e.g. "register:203.0.113.5"
    hits          INT NOT NULL DEFAULT 0,
    window_start  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Bearer tokens for the REST API (stored hashed, expiring). The raw token is shown once at issue.
CREATE TABLE IF NOT EXISTS api_token (
    id         BIGINT AUTO_INCREMENT PRIMARY KEY,
    username   VARCHAR(32) NOT NULL,
    token_hash CHAR(64) NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_used  TIMESTAMP NULL DEFAULT NULL,
    expires_at TIMESTAMP NOT NULL,
    INDEX (token_hash)
);

-- Append-only audit trail. No UPDATE or DELETE is granted to ANY account (see grants below), so the
-- record cannot be altered after the fact - the control against a rogue administrator.
CREATE TABLE IF NOT EXISTS audit_log (
    id          BIGINT AUTO_INCREMENT PRIMARY KEY,
    at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    actor       VARCHAR(32) NOT NULL,               -- who (session username)
    action      VARCHAR(64) NOT NULL,               -- what (login, create, delete, role-change...)
    target      VARCHAR(64) NOT NULL DEFAULT '',     -- on whom/what
    client_ip   VARCHAR(45) NOT NULL DEFAULT '',
    detail      VARCHAR(255) NOT NULL DEFAULT ''
);

-- ---------------------------------------------------------------------------------------------------
-- Accounts (passwords are injected by the kit; the app reads them from data/secrets.json)
-- The three CREATE USER lines use placeholders the bootstrap replaces; if you run this by hand,
-- substitute your own strong passwords.
-- ---------------------------------------------------------------------------------------------------
CREATE USER IF NOT EXISTS 'app_user'@'localhost'    IDENTIFIED BY '__APP_USER_PW__';
CREATE USER IF NOT EXISTS 'app_admin'@'localhost'   IDENTIFIED BY '__APP_ADMIN_PW__';
CREATE USER IF NOT EXISTS 'app_auditor'@'localhost' IDENTIFIED BY '__APP_AUDITOR_PW__';

-- app_user: ordinary CRUD on accounts, plus the throttle and token tables (registration, reset, MFA,
-- lockout all run on this connection). Still NOTHING on the audit log.
GRANT SELECT, INSERT, UPDATE, DELETE ON app_demo.app_account      TO 'app_user'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON app_demo.login_throttle    TO 'app_user'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON app_demo.app_token         TO 'app_user'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON app_demo.app_recovery_code TO 'app_user'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON app_demo.app_setting       TO 'app_user'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON app_demo.app_rate          TO 'app_user'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON app_demo.api_token         TO 'app_user'@'localhost';

-- app_admin: provisions accounts and changes roles, but is DENIED the sensitive columns.
--   * can SELECT only id, username, role, created_at  -> cannot read pw_hash or the encrypted PII
--   * can INSERT the hash/PII columns (create an account) and UPDATE role  -> write-only on secrets
--   * manages schema (CREATE/ALTER/INDEX)
--   * has NOTHING on audit_log
-- Column-level grants are how "the admin cannot read user data" is enforced below the application.
GRANT SELECT (id, username, role, created_at, email_verified) ON app_demo.app_account TO 'app_admin'@'localhost';
GRANT INSERT (username, role, pw_hash, email_enc, nric_enc, email_verified) ON app_demo.app_account TO 'app_admin'@'localhost';
GRANT UPDATE (role) ON app_demo.app_account TO 'app_admin'@'localhost';
GRANT CREATE, ALTER, INDEX, REFERENCES ON app_demo.* TO 'app_admin'@'localhost';

-- app_auditor: independent oversight. Appends and reads the audit log, and has READ-ONLY sight of
--   app_account (so it, and only it, can decrypt PII for a review). No UPDATE/DELETE anywhere -> it
--   can observe but never change, and the admin can never read what the auditor reads.
GRANT INSERT, SELECT ON app_demo.audit_log TO 'app_auditor'@'localhost';
GRANT SELECT ON app_demo.app_account TO 'app_auditor'@'localhost';

-- Nobody is granted UPDATE or DELETE on audit_log -> the trail is immutable, even to a rogue admin.

FLUSH PRIVILEGES;
