-- ATTENDANCE GUARD — migration 004: explicit PendingCorrection attendance state.
--
-- Terminal records under correction review move to 'PendingCorrection' so the
-- state is visible everywhere (monitoring, reports, history) instead of only
-- as a flag. `prev_state` remembers where to restore on decision.
-- Open sessions (CheckedIn/OnBreak) keep their state + flag so nobody is
-- stranded mid-shift; only terminal states transition.
-- Additive only: new ENUM value + nullable column, existing rows untouched.
USE attendance_guard;

ALTER TABLE attendance MODIFY state ENUM('CheckedIn','OnBreak','CheckedOut','Incomplete','PendingCorrection')
  NOT NULL DEFAULT 'CheckedIn';

SET @has_prev = (SELECT COUNT(*) FROM information_schema.columns
  WHERE table_schema = DATABASE() AND table_name = 'attendance' AND column_name = 'prev_state');
SET @ddl = IF(@has_prev = 0,
  'ALTER TABLE attendance ADD COLUMN prev_state VARCHAR(16) NULL AFTER state',
  'SELECT 1');
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
