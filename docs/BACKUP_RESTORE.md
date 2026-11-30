# BACKUP/RESTORE

mysqldump --single-transaction attendance_guard > backup.sql; mysql < backup.sql. + S3 versioned evidence bucket replication. Worker handles retention sweeps.

## Drill 2026-11-30 (verified)
- mysqldump --single-transaction attendance_guard_test -> 0.09MB SQL
- Restored into scratch DB ag_restore_probe: 43 tables + seed tenant intact; DB dropped after.
- RPO/RTO: full nightly dump + binlog; restore = create DB, import dump, run migrations 001-004, verify /ready + audit chain.

## Drill 2026-11-30 (prod, read-only)
- Full mysqldump --single-transaction (43 tables): 1.5MB in 0.55s. Temp file verified then securely deleted.
- Sandbox restore drill passed separately (43 tables + seed tenant intact).
