# BACKEND SETUP

1. `cp .env.example .env` and fill `JWT_SECRET` (>=32 chars), `DATABASE_URL`,
   and (first install only) `BOOTSTRAP_TENANT_SLUG/NAME/ADMIN_EMAIL/ADMIN_PASSWORD` (>=12 chars).
2. `mysql -u root < migrations/001_init.sql` (then 002, 003, 004 — or `scripts/migrate.sh`).
3. `cargo run -p ag-api` (binds `127.0.0.1:8080` by default; `BIND` to change).
   The server REFUSES to start without `DATABASE_URL` + `JWT_SECRET`.
4. Log in with the bootstrapped admin account; change its password immediately
   (`POST /api/v1/auth/change-password`); unset BOOTSTRAP_* afterwards.
