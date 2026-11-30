# DATABASE

MySQL 8.4 LTS, InnoDB, utf8mb4. Full DDL: migrations/001_init.sql + 002_additions.sql + 003_datetime_utc.sql + 004_pending_correction.sql (42+ tables). Tenant isolation: tenant_id on all business tables + UNIQUE(tenant_id,...) + FK tenants(id). Attendance anti-double: UNIQUE(tenant_id,employee_id,work_date,idempotency_key) + server txn + state machine. Evidence: S3 object_key + sha256, never BLOB. Refresh rotation: token_hash UNIQUE, delete-on-use. Audit: append-only audit_logs with hash chain (tamper-evident, not tamper-proof).
