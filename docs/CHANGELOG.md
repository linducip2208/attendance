# CHANGELOG

## 0.1.0 (2026-11-30)
- Initial monorepo: 10 Rust crates, Axum API, worker, MySQL 40-table schema, dashboard, Android core, 28 tests green, live E2E verified.

## 0.2.0 (2026-11-30, iterasi 2)
- Attendance lifecycle penuh (challenge/check-in/break/check-out + idempotency + 5 API tests baru, total 33 green)
- Employees CRUD, devices enroll/challenge/verify + sharing guard, geofences/shifts/rules/corrections/investigations CRUD, fraud review, reports, live monitoring
- MySQL pool connect opsional (fallback in-memory), systemd unit, dashboard 3 halaman baru, Slint UI Android
- E2E full-flow terverifikasi live dengan DATABASE_URL MySQL.

## 0.3.0 (2026-11-30, iterasi 3)
- Auth hardening: refresh rotation + reuse detection, logout revoke, forgot/reset (anti-enumeration), login rate-limit 5/5min + audit
- OpenAPI 0.3.0 (docs/openapi.json, disajikan di /api/v1/openapi.json)
- Pagination di history/live; MySQL integration test real (sandbox, 39 tests green)
- Dashboard 9 halaman + nav; Android bridge contracts (tested)
- E2E terverifikasi: refresh replay 401, brute-force 429, pagination.

## 0.4.0 (2026-11-30, iterasi 4)
- Request-ID di semua respons + CORS dashboard-only; diuji (unit oneshot + live header check)
- CRUD branches/departments/schedules, notifications POST, /monitoring/branches live
- Dashboard 13 halaman (investigation center + review, corrections, shifts, branches)
- Profil burst k6 (ramp 50->200 VU, idempotency + duplicate + fraud counters)
- E2E: branch/shift/investigation-review/notification OK; 40 tests green.

## 0.5.0 (2026-11-30, iterasi 5)
- Employee PUT/activate/deactivate real + 1 API test (RBAC, cross-tenant block)
- OpenAPI 0.5.0 (38 paths); dashboard 17 halaman, tsc bersih, next build sukses
- E2E: PUT/deactivate/activate/departments/rules OK; 41 tests green.
