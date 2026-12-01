# CHANGELOG

## 0.7.15 (2026-12-01, iterasi 27)
- Worker webhook alerting: digest fraud → POST JSON ke ALERT_WEBHOOK_URL (best-effort, DB tetap kanal utama)
- Live fire: investigasi nyata → notifikasi HR → webhook JSON tiba di catcher (200)
- 76 tests green (worker 3: payload + mock-catcher + graceful-fail); fmt + clippy bersih

## 0.7.14 (2026-12-01, iterasi 26)
- Android Keystore: token sesi AES/GCM (kunci TEE-bound) + backup file terenkripsi; roundtrip OK di perangkat
- Regresi GPS lolos: CHECKIN_OK id=2798 (risk 0) + baris server cocok + bukti screenshot status
- 73 tests green (keystore blob 3); fmt + clippy bersih; APK rebuild + install + grant + geo fix

## 0.7.13 (2026-12-01, iterasi 25)
- Android GPS nyata end-to-end: LocationManager via JNI + PendingIntent trigger + cache poll, screening mock on
- E2E di emulator: CHECKIN_OK id=2797 (risk 0, koordinat geo-fix riil) + baris server cocok (DEV-001 CheckedIn)
- Lokasi tanpa fix = error jujur; tap callback anti-panik (catch_unwind) + marker tap
- 68 tests green (ag-android 7); fmt bersih; APK x86_64 rebuild + install + grant + geo fix terverifikasi

## 0.7.12 (2026-12-01, iterasi 24)
- Observability: GET /metrics (Prometheus text: uptime, version, pool gauges) + test → 33/33 API, 68 total
- Live-verified /metrics di server real; drift script mencakup /metrics sebagai endpoint operasional (62/62 zero)
- 68 tests green; fmt + clippy bersih; dashboard tsc + build green (20 halaman)

## 0.7.11 (2026-11-30, iterasi 23)
- Security headers middleware (nosniff/DENY/no-referrer/permissions/HSTS) + test → 32/32 API, 67 total
- k6 30VU/60s skala penuh: 600 iter, 100% checks (3450/3450), checkin p95 71ms, 150x 429 benar
- Cleanup K6-% tuntas via cmd redirect (remaining=0); skrip clean-k6.sql terdokumentasi
- 67 tests green; fmt + clippy bersih; dashboard tsc + build green (20 halaman)

## 0.7.10 (2026-11-30, iterasi 22)
- Dashboard shifts: bulk assign UI (textarea, all-or-nothing, pakai endpoint /bulk)
- k6 burst diperbaiki jujur: pacing realistis + counter rate_limited_correct; hasil 10VU/40s: 170 iter, 100% checks, p95 18ms, 20x 429 yang benar (limiter bekerja)
- Temuan: tanpa pacing, 10VU/20s hanya 71% checkin (61x 429) — bukti limiter 30/mnt bekerja, bukan bug
- Koreksi H: konflik double-booking memang dicegah (UNIQUE + 409 + test)
- Operasional: server binary via Start-Process (survive antar-panggilan); 1 emulator ekstra dimatikan (hemat ~2.6GB); k6 via Start-Process redirect
- 66 tests (31/31 ag-api re-verified); fmt clean; dashboard tsc + build green (20 halaman)

## 0.7.9 (2026-11-30, iterasi 21)
- Late-arrival overnight shift (22:00-06:00 wrap tengah malam, WIB) + test
- Dashboard phone-change page (/phone, OTP request/verify + audit) — 20 halaman
- Dashboard reports: SVG bar chart by-state dari data riil (tanpa lib eksternal)
- k6 burst parametrik (USERS env, seed -Count) untuk skala menengah 30 VU
- 66 tests green; fmt + clippy bersih; dashboard tsc + build green

## 0.7.8 (2026-11-30, iterasi 20)
- Late arrivals di laporan harian (shift + grace + zona waktu tenant, WIB) + test
- History E2E di emulator terverifikasi penuh: HISTORY_ROWS lines=2 (data riil)
- Android auto-fetch on navigate (perbaikan: fetch tak terpanggil sebelumnya)
- Dashboard shifts: assign form; notifications page sudah live-tested
- 65 tests green; fmt + clippy bersih; dashboard build green

## 0.7.7 (2026-11-30, iterasi 19)
- Attendance detail endpoint (tenant+ownership scoped, 403 vs 404 tepat) + test
- Biometric enrollment registry (consent wajib, S3-key validation) + test
- Check-in rate limit 30/mnt (429, idempoten tak dihitung) + trip test
- Worker fraud-digest → notifikasi HR (idempoten) + live 2 siklus
- Phone OTP E2E (salah/benar/replay), reports, notifications + digest tests
- Dashboard: notifications page, assign-shift UI, settings terhubung API
- Android: history/profile screens + token store; auto-fetch on navigate; HISTORY_ROWS lines=2 E2E
- 64 tests green; fmt + clippy bersih; dashboard build green; OpenAPI 0.7.4 (62/62)

## 0.7.6 (2026-11-30, iterasi 18)
- Android: history + profile screens, token store, bound login fields (was hardcoded empty)
- History E2E on emulator: HISTORY_OK bytes=26 (real API data) + marker-file proof
- Logout-all endpoint + password policy + subscription read + OpenAPI drift 62/62
- 64 tests green; fmt + clippy bersih; dashboard build green

## 0.7.5 (2026-11-30, iterasi 16)
- Absent-today monitoring (karyawan aktif tanpa absensi) + test
- Concurrent double-check-out: 10 konkuren -> tepat 1 sukses, 9 konflik 409 (row lock)
- Approvals bundle endpoint + test (pending corrections terlihat HR)
- Dashboard notifications + identity nav; dead-button audit: semua tombol fungsional
- Backup runbook terverifikasi: full mysqldump prod 1.5MB/0.55s + restore sandbox OK
- Perbaikan encoding docs (UTF-8); 64 tests green; fmt + clippy bersih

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

## 0.6.1 (2026-11-30, iterasi 6)
- Impossible-travel server-side (fix sebelumnya vs UTC) + guard anti double check-in (409, split-session diizinkan pasca-checkout)
- Shift assignment engine + conflict 409 + daftar per karyawan
- Worker retention purge nyata (6 job SQL, exit bila tanpa DB)
- Dashboard search (attendance/employees); OpenAPI 0.6.1 (48 paths)
- E2E: assign/dup/list + double-checkin-block terverifikasi live; 46 tests green.

## 0.7.0 (2026-11-30, iterasi 7)
- Impossible-travel + anti double-check-in + shift bulk atomic + history filters
- Device change-request lifecycle (enroll-new -> request -> HR approve revokes old)
- Worker purge nyata; dashboard search; Slint build.rs compile + instantiation test
- Burst live 20/20 (avg 14.3ms p95 23.8ms); OpenAPI 0.7.0 (51 paths); 49 tests green.

## 0.8.0 (2026-11-30, iterasi 8)
- Identity-change request/review (allow-list fields, audit old/new, role tak tersentuh)
- Status PendingCorrection eksplisit: migrasi 004, parkir terminal records, restore on decision, transisi diblokir
- History filters server-side (?employee/state/from/to) + allow-list anti-SQLi
- k6 burst REAL: 10VU/60s, 636 iterasi, 100% checks, check-in p95 38ms
- OpenAPI 0.7.1 (53 paths); 52 tests green, fmt+clippy bersih.

## 0.8.0 (2026-11-30, iterasi 8 — APK & login E2E)
- APK arm64 + x86_64 TERBANGUN via cargo-apk (NDK 28, JDK 17, Slint android-activity)
- 3 defect build nyata diperbaiki: shim libc __hash_memory, INTERNET permission, cleartext dev
- Emulator: install, launch tanpa crash, Slint render (red-screen + UI mapping), typed input
- LOGIN E2E DARI PERANGKAT: OK user=employee #43 + server 200 + audit row
- Identity-change workflow; PendingCorrection eksplisit (migrasi 004); history filters
- OpenAPI 0.7.1 (53 paths); 52 tests green, fmt + clippy bersih.

## 0.7.2 (2026-11-30, iterasi 9)
- Shift bulk all-or-nothing + device change-request approve/reject + history filters
- Worker: retention purges + fraud digest ke HR (teruji live 2 siklus)
- Phone OTP, reports, notifications, digest: integration tests hijau
- Dashboard identity page + nav (18 pages); OpenAPI 0.7.2 (55 paths); 55 tests green.

## 0.7.3 (2026-11-30, iterasi 10)
- Biometric enrollment registry (consent wajib, S3-key validation) + endpoint
- Check-in rate limit 30/mnt per karyawan (429, duplikat idempoten tak dihitung)
- Backup/restore drill terverifikasi (43 tabel, seed utuh)
- Worker fraud-digest; history filters; shift bulk; 57 tests green.

## 0.7.4 (2026-11-30, iterasi 11 — APK release + tap login)
- Release APK arm64+x86_64 (~12MB, signed), INTERNET permission via Cargo.toml
- Manual touchscreen login di emulator: tap + ketik + tap Login -> server 200
- Debug hook AG_AUTOLOGIN_* (terbukti), marker files, fix script libc++ + apksigner
- 57 tests green; fmt + clippy bersih.

## 0.7.3 (2026-11-30, iterasi 12)
- Attendance detail endpoint (tenant+ownership scoped) + 403 test
- Biometric enrollment registry + consent gate + re-enroll
- Check-in rate limit 30/mnt (idempotency-aware) + trip test
- Worker fraud digest -> HR notifications (live 2 siklus, idempoten)
- Android: bound login fields, history/profile screens, token store, CSV notif page
- 58 tests green; fmt + clippy bersih; dashboard build green.

## 0.7.4 (2026-11-30, iterasi 13)
- Attendance detail endpoint (tenant+ownership scoped) + cross-employee 403 test
- Absent-today monitoring (active employees tanpa record) + test
- Dashboard notifications page (19 halaman); dead-button audit bersih
- Docs: TESTING/DATABASE/PRODUCTION_* disinkronkan; OpenAPI tetap 0.7.2 (58 paths)
- 59 tests green; fmt + clippy bersih.

## 0.7.4 (2026-11-30, iterasi 14)
- Attendance detail endpoint + ownership test
- JSON 404 fallback untuk unknown routes + test
- OpenAPI drift-check script; spec 0.7.3 sinkron 60/60 dengan routes
- Dashboard live smoke: 19/19 halaman HTTP 200 (production build)
- Release APK verified bebas test-hook (no autologin symbols)
- 60 tests green; fmt + clippy bersih.

## 0.7.4 (2026-11-30, iterasi 15)
- Timing-attack mitigation: dummy Argon2ist unverified path
- Password policy (8+, huruf+digit) di create/change/reset
- POST /auth/logout/all (revoke semua refresh milik caller)
- GET /subscription (read-only; billing tetap eksternal) + dashboard terhubung
- OpenAPI 0.7.3 (60 paths, zero drift); 62 tests green

## 0.7.5 (2026-11-30, iterasi 17)
- Android: history + profile screens, token store, wired login fields (was hardcoded empty)
- Dashboard: notifications page, assign-shift form, settings wired to real API
- Approvals bundle + concurrent double-checkout tests; absent-today monitoring
- Contract drift script (62/62 routes); stale docs sweep; 64 tests green

