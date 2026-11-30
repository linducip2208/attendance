-- ATTENDANCE GUARD — migration 002 (additive only; never drops/recreates)
-- Run after 001_init.sql. Safe to re-run (IF NOT EXISTS / guarded seeds).
USE attendance_guard;

-- Employee -> department link (enables branch -> geofence resolution per employee)
SET @has_dept = (SELECT COUNT(*) FROM information_schema.columns
  WHERE table_schema = DATABASE() AND table_name = 'employees' AND column_name = 'department_id');
SET @ddl = IF(@has_dept = 0,
  'ALTER TABLE employees ADD COLUMN department_id BIGINT UNSIGNED NULL, ADD CONSTRAINT fk_emp_dept FOREIGN KEY (department_id) REFERENCES departments(id) ON DELETE SET NULL, ADD INDEX idx_emp_dept (tenant_id, department_id)',
  'SELECT 1');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;

-- Account lockout marker (Phase C brute-force policy)
SET @has_lock = (SELECT COUNT(*) FROM information_schema.columns
  WHERE table_schema = DATABASE() AND table_name = 'users' AND column_name = 'locked_until');
SET @ddl2 = IF(@has_lock = 0,
  'ALTER TABLE users ADD COLUMN locked_until TIMESTAMP NULL, ADD INDEX idx_user_lock (tenant_id, locked_until)',
  'SELECT 1');
PREPARE stmt2 FROM @ddl2; EXECUTE stmt2; DEALLOCATE PREPARE stmt2;

-- Audit request correlation (Phase N)
SET @has_rid = (SELECT COUNT(*) FROM information_schema.columns
  WHERE table_schema = DATABASE() AND table_name = 'audit_logs' AND column_name = 'request_id');
SET @ddl3 = IF(@has_rid = 0,
  'ALTER TABLE audit_logs ADD COLUMN request_id VARCHAR(64) NULL, ADD INDEX idx_audit_rid (request_id)',
  'SELECT 1');
PREPARE stmt3 FROM @ddl3; EXECUTE stmt3; DEALLOCATE PREPARE stmt3;

-- Pending-correction flag on attendance (Phase G; original events never rewritten)
SET @has_pc = (SELECT COUNT(*) FROM information_schema.columns
  WHERE table_schema = DATABASE() AND table_name = 'attendance' AND column_name = 'has_pending_correction');
SET @ddl4 = IF(@has_pc = 0,
  'ALTER TABLE attendance ADD COLUMN has_pending_correction TINYINT(1) NOT NULL DEFAULT 0, ADD INDEX idx_att_pc (tenant_id, has_pending_correction)',
  'SELECT 1');
PREPARE stmt4 FROM @ddl4; EXECUTE stmt4; DEALLOCATE PREPARE stmt4;

-- Phone-change OTP workflow columns (Phase D; code never stored raw)
SET @has_otp = (SELECT COUNT(*) FROM information_schema.columns
  WHERE table_schema = DATABASE() AND table_name = 'phone_change_requests' AND column_name = 'code_hash');
SET @ddl5 = IF(@has_otp = 0,
  'ALTER TABLE phone_change_requests ADD COLUMN code_hash CHAR(64) NULL, ADD COLUMN expires_at TIMESTAMP NULL, ADD COLUMN verified_at TIMESTAMP NULL, ADD COLUMN attempts INT NOT NULL DEFAULT 0',
  'SELECT 1');
PREPARE stmt5 FROM @ddl5; EXECUTE stmt5; DEALLOCATE PREPARE stmt5;

CREATE TABLE IF NOT EXISTS password_reset_tokens (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id BIGINT UNSIGNED NOT NULL,
  token_hash CHAR(64) NOT NULL UNIQUE COMMENT 'SHA-256 of the raw token; rotation = delete-on-use',
  expires_at TIMESTAMP NOT NULL,
  used_at TIMESTAMP NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  INDEX idx_prt_user (user_id, expires_at)
) ENGINE=InnoDB;

-- Configurable fraud weights per tenant (Phase J; falls back to code defaults)
CREATE TABLE IF NOT EXISTS risk_weights (
  tenant_id BIGINT UNSIGNED NOT NULL,
  code VARCHAR(64) NOT NULL,
  weight INT NOT NULL,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (tenant_id, code),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB;

INSERT IGNORE INTO risk_weights (tenant_id, code, weight)
SELECT t.id, w.code, w.weight FROM tenants t
CROSS JOIN (
  SELECT 'MOCK_LOCATION' code, 30 weight UNION ALL
  SELECT 'FACE_MISMATCH', 35 UNION ALL
  SELECT 'LIVENESS_FAILURE', 30 UNION ALL
  SELECT 'IMPOSSIBLE_TRAVEL', 25 UNION ALL
  SELECT 'INVALID_CHALLENGE', 30 UNION ALL
  SELECT 'DEVICE_INTEGRITY_FAILURE', 20 UNION ALL
  SELECT 'REPEATED_EVIDENCE', 20 UNION ALL
  SELECT 'DEVICE_SHARING', 25
) w;
