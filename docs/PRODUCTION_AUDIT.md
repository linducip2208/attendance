# PRODUCTION AUDIT — 2026-11-30 (post MySQL port)

## Inventory (verified by inspection + builds)

- **Workspace crates (10)**: common, auth, attendance, antifraud, location, biometric,
  device (+real P-256 ECDSA), audit, storage, **db (new: SQLx repositories)**.
- **Services**: `ag-api` (Axum, 45 route registrations / ~50 endpoints with method variants),
  `ag-worker` (skeleton tick).
- **Migrations**: 001 (41 tables), 002 (phone OTP, password resets, risk weights, dept link,
  audit request_id, lockout, pending-correction flag), 003 (TIMESTAMP→DATETIME UTC).
- **Dashboard**: 17 pages, `tsc` clean, `next build` green (19 routes).
- **Android**: Rust core + Slint UI + bridge contracts; `cargo check` green (host).
  No Android SDK/NDK here → APK blocked by environment.
- **Docs**: 35+ files (this pass adds README, ENVIRONMENT_VARIABLES, TESTING_STRATEGY,
  PRODUCTION_AUDIT, DATABASE_AUDIT, API_INVENTORY, ANDROID_AUDIT, SECURITY_AUDIT,
  DATABASE_SCHEMA, RELEASE_CHECKLIST).

## What changed this pass (implementation, not reports)

1. **MySQL is now the source of truth**: all operational handlers read/write via `ag-db`
   (transactions, row locks, tenant-scoped). In-memory stores deleted. Boot fails without
   `DATABASE_URL`/`JWT_SECRET`; `/ready` pings the DB; liveness vs readiness separated.
2. **Demo credentials removed**; env-validated bootstrap (slug reuse + defaults backfill).
3. **Unknown roles rejected** (`Role::parse`, middleware 401) — no silent Employee downgrade.
4. **Employee identity ownership**: HR may target tenant members (audited); others only their
   linked employee; `path :id` never trusted for identity (Phase D + tests).
5. **Real device crypto**: P-256 ECDSA verify over registered keys; challenges bound to
   (tenant, employee, device), one-time, expiring; replay → 422 (tested with generated keys).
6. **Liveness binding**: verify endpoint pre-checks only; check-in consumes the nonce
   atomically (no trusted client booleans).
7. **GPS honesty**: mock forces REJECT even without geofences; ranges validated; distances
   computed server-side against DB geofences (circle + polygon); no-fence → ReviewRequired.
8. **Corrections workflow end-to-end**: request sets pending flag; review approves/rejects,
   writes approval row, clears flag; original event rows never rewritten.
9. **Audit chain fixed**: second-precision hashing (DATETIME has no fractional seconds);
   verify endpoint returns `{valid, events_checked, first_bad_id}`; E2E `valid:true (8 events)`.
10. **Fraud**: tenant-configurable weights from DB, rejected attempts persisted as evidence,
    auto-investigation on ReviewRequired/Rejected, HR-only review with terminal states.
11. **Auth hardening kept**: rotation, reuse detection, lockout (known + unknown emails),
    anti-enumeration, hashed tokens, login_attempts rows, audit rows.

## Known limitations (explicit, not hidden)

- Face matching still gates on a client-provided score (no model wired) — recorded +
  thresholded, never claimed as proof. Real-model integration = BLOCKED_EXTERNAL.
- Play Integrity: attestation endpoint records evidence as `warning` until the Google
  decode key exists (BLOCKED_EXTERNAL).
- Notifications/SMTP/email: rows only; delivery providers BLOCKED_EXTERNAL.
- Selfie evidence: table + validation ready; S3 presigned upload needs bucket creds.
- APK/AAB: needs Android SDK/NDK + device (BLOCKED_BY_ENVIRONMENT here).
- Worker: skeleton tick; retention sweeps + report jobs pending.
