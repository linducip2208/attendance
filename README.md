# Attendance Guard — Smart Workforce Attendance & Anti-Fraud Platform

Online-only multi-tenant SaaS: Android (Rust + Slint) + Rust/Axum backend + Next.js dashboard + MySQL 8.4.

## Quick start (local)

```sh
# 1. MySQL 8.4 + database
mysql -u root < migrations/001_init.sql
mysql -u root < migrations/002_additions.sql
mysql -u root < migrations/003_datetime_utc.sql
# or: scripts/migrate.sh (scripts/migrate.bat on Windows)

# 2. Backend (fails fast without DATABASE_URL + JWT_SECRET)
export JWT_SECRET='<32+ random chars>'
export DATABASE_URL='mysql://user:pass@127.0.0.1:3306/attendance_guard'
export BOOTSTRAP_TENANT_SLUG=acme BOOTSTRAP_TENANT_NAME='Acme Corp' \
  BOOTSTRAP_ADMIN_EMAIL='owner@acme.id' BOOTSTRAP_ADMIN_PASSWORD='<12+ chars>'
cargo run -p ag-api            # 127.0.0.1:8080; /health /ready /api/v1/openapi.json

# 3. Dashboard
npm --prefix apps/dashboard install
NEXT_PUBLIC_API=http://127.0.0.1:8080 npm --prefix apps/dashboard run dev

# 4. Tests (MySQL required — integration never skips silently)
cargo test --workspace        # 43 green (unit + API-on-MySQL + schema)
```

## Layout

- `services/api` — Axum API (handlers only; logic lives in crates/*)
- `crates/db` — SQLx repositories, transactions, migrations runner (`ag-db`)
- `crates/{auth,attendance,location,biometric,device,antifraud,audit,common,storage}` — domain logic
- `migrations/` — versioned MySQL DDL (001 base, 002 additions, 003 DATETIME-UTC)
- `apps/dashboard` — Next.js (17 pages, `next build` green)
- `apps/android` — Rust core + Slint UI + JNI bridge contracts
- `docs/` — PRD, architecture, audits, runbooks (start with `docs/PRODUCTION_AUDIT.md`)

## Production rules (enforced)

- MySQL is the source of truth; **no in-memory fallback** (boot fails without DB).
- `tenant_id` always from JWT, never from request bodies (IDOR blocked + tested).
- Server time (UTC) authoritative; WIB rendering at edges only.
- Risk scores advisory; fraud needs human review + appeal path.
- Face/liveness: server-issued one-time nonces; no client boolean trusted.
- Device identity = P-256 ECDSA challenge-response over registered keys.
- See `docs/SECURITY_AUDIT.md` for gates and `docs/FEATURE_MATRIX.md` for status.
