# DATABASE AUDIT

- **Engine**: MySQL 8.4 LTS, InnoDB, utf8mb4 (`migrations/001_init.sql` + `002_additions.sql` + `003_datetime_utc.sql`).
- **Tables**: ≥42 (users, employees, devices + public keys + attestations + change requests,
  biometric enroll/verify + liveness challenges, attendance + sessions + breaks + locations +
  evidence + challenges, corrections + approvals, shifts + schedules + rules + holidays,
  branches + departments + geofences, fraud events/scores/investigations, audit_logs,
  notifications, api_keys, refresh/password-reset tokens, login_attempts, security_events,
  tenants + settings + subscriptions + risk_weights).
- **Integrity**: tenant FKs everywhere; `UNIQUE(tenant,employee,work_date,idempotency_key)`;
  refresh/reset token_hash UNIQUE (rotation = delete-on-use); challenge nonces UNIQUE;
  guarded ALTERs (repeatable); additive-only migrations (never DROP).
- **Time**: all timestamps DATETIME, written as UTC (`naive_utc`, second precision for audit
  hashing); WIB rendering is a presentation concern only (Asia/Jakarta default).
- **Concurrency**: `SELECT ... FOR UPDATE` on transitions/challenges; UNIQUE-driven
  dedup with bounded deadlock retry (1213/1205, 3 attempts); 25-way same-key test → 1 row.
- **Repositories** (`crates/db`): one module per aggregate; every query tenant-scoped;
  secrets stored as SHA-256 hex, never raw; audit appended outside the business txn so
  logging can never break attendance (failures logged, not fatal).
- **Gaps**: no read-replica config; pool tuned via `POOL_MAX` (default 20); long-term
  partitioning of audit_logs/attendance_locations is future work (documented, not needed now).
