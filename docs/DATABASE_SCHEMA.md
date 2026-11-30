# DATABASE SCHEMA (summary; DDL is authoritative in migrations/)

- `001_init.sql`: 41 tables — platform_users, tenants(+settings, subscriptions),
  branches, departments, users, employees(+identity), devices(+public keys,
  attestations, change requests), biometrics (enroll/verify + liveness challenges),
  attendance(+sessions, breaks, locations, evidence, challenges), corrections +
  approvals, shifts + schedules + rules + holidays, geofences, fraud (events/scores/
  investigations), audit_logs, notifications, api_keys, refresh tokens,
  login_attempts, security_events.
- `002_additions.sql`: department link, lockout column, audit request_id,
  pending-correction flag, phone OTP columns, password_reset_tokens, risk_weights.
- `003_datetime_utc.sql`: TIMESTAMP→DATETIME (UTC-verbatim storage).
- Key constraints: `uq_att(tenant,employee,work_date,idempotency)`, token_hash UNIQUEs,
  challenge nonce UNIQUEs, tenant-scoped FKs, composite indexes for history/fraud/audit.
- ERD: see `docs/DATABASE_ERD.md`. Apply: `scripts/migrate.{sh,bat}` (ordered, additive).
