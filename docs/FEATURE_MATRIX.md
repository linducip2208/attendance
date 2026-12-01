# FEATURE MATRIX (post MySQL port — 2026-11-30)

| # | Feature | Status | Evidence |
|---|---|---|---|
| B1 | MySQL source of truth (no in-memory fallback) | VERIFIED | `ag-api` requires `DATABASE_URL`; `/ready` DB ping; 43 tests on MySQL |
| B2 | Migrations 001–004 repeatable | VERIFIED | sandbox apply + `mysql_integration` (90+ stmts, 42 tables, constraints) |
| B3 | Concurrency safety (dedup + row locks + deadlock retry) | VERIFIED | 25-way same-key test → exactly 1 row |
| C1 | Argon2id + JWT + rotation + reuse detection + lockout | VERIFIED | API tests (rotation, replay 401, lockout 429 known+unknown) |
| C2 | No demo creds / no JWT fallback; env-validated bootstrap | VERIFIED | boot exits without secrets; bootstrap reuses seed tenant |
| C3 | Strict roles (unknown rejected) + tenant/branch scoping | VERIFIED | `Role::parse` test; middleware 401; IDOR tests |
| D1 | Employee identity ownership (self vs HR) + identity-change workflow | VERIFIED | `authorize_employee` + 403 tests; request/review + audit old/new |
| D2 | Phone change OTP (hashed, expiring, attempt-capped, one-time) | VERIFIED | wrong/right/replay E2E-tested; SMS delivery BLOCKED_EXTERNAL |
| D3 | Biometric enrollment registry (consent + safe S3-key refs) | VERIFIED | validation + privacy-scoped list tests |
| E1 | Device binding + sharing guard + revocation | VERIFIED | DB constraints + API tests |
| E3 | Session token in AndroidKeyStore (AES/GCM, TEE-bound key) + encrypted file backup, memory authoritative | VERIFIED (emulator) | blob unit tests + on-device `KEYSTORE_OK roundtrip` |
| E2 | P-256 ECDSA challenge-response (registered keys only) | VERIFIED | roundtrip/tamper unit tests + API crypto+replay test |
| F1 | Liveness one-time nonce bound to check-in txn | VERIFIED | consume-in-txn; replay/expired tests |
| F2 | Face model verification | BLOCKED_EXTERNAL | threshold gate + audit only (honest limitation) |
| G1 | State machine (**PendingCorrection** park/restore/block) + idempotency + corrections | VERIFIED | txn + lifecycle tests; original rows never rewritten |
| H1 | Server-side geofence (circle+polygon), mock=REJECT, ranges, **live impossible-travel** | VERIFIED | unit + API tests (risk 25, advisory) |
| I1 | Shifts/schedules/rules/branches/departments CRUD + **assignment + bulk atomic** + late-arrival (shift+grace+WIB, overnight wrap) | VERIFIED | assign/list/bulk/conflict tests + late/on-time/overnight tests + live E2E |
| J1 | Risk engine (DB weights) + evidence + investigations + review | VERIFIED | fraud tests; advisory-only + appeal path |
| K1 | Dashboard 20 pages + CSV export + reports SVG chart (real data) + build green | VERIFIED | `tsc` clean, `next build` green |
| L1 | Android: Rust core + Slint UI + **real GPS check-in E2E** (JNI LocationManager, mock-screened) + history/profile + APK arm64/x86_64 | VERIFIED (emulator) | `CHECKIN_OK id=2797 risk=0` on-device + server row DEV-001 CheckedIn; login E2E; camera/Keystore native pending |
| M1 | API quality: request-ID, CORS, timeouts, JSON 404, **security headers**, OpenAPI 0.7.4 (62/62, zero drift) | VERIFIED | oneshot + contract-drift + headers tests |
| N1 | Audit hash-chain + verify endpoint | VERIFIED | E2E `valid:true (8 events)` on MySQL |
| N2 | Notifications (rows + HR fraud digest) + read + **webhook fan-out** | VERIFIED | CRUD + digest idempotency tests; webhook unit + local-mock + live fire to catcher |
| O1 | **76 tests green**; fmt + clippy clean; Slint compiles + instantiates | VERIFIED | `cargo test --workspace`, gates |
| P1 | Pool config, graceful shutdown, 30s timeouts, **/metrics Prometheus**, **k6 + worker verified live** | IMPLEMENTED | metrics live-verified; k6: 10VU/60s 636 iter 100%; 10VU/40s 170 iter 100% (p95 18ms); **30VU/60s 600 iter 100% checks (p95 71ms, 150x 429 benar)**; worker 2 cycles + backup drill |
| P2 | Check-in rate limiting (30/min/employee, idempotent-safe) | VERIFIED | 31-rapid-fire test trips 429 |
