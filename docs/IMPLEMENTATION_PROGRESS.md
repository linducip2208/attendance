# IMPLEMENTATION PROGRESS (checkpoint 2026-11-30, iterasi 5)

41 tests green (cargo test --workspace): 10 API tests + MySQL integration real.
Dashboard: tsc --noEmit BERSIH + 
ext build SUKSES (19 rute: 17 halaman + 404). Akar masalah build: Next 14 tidak mengenali TS 7 (downgrade ke TS 5.5.4) + komponen _crud dipindah ke components/ (tidak jadi rute).
Live E2E: PUT employee, deactivate/activate, departments/rules CRUD, OpenAPI 0.5.0 (38 paths).
Selesai iterasi 5: PUT/activate/deactivate karyawan real (RBAC + tenant check + audit), OpenAPI 0.5.0, dashboard 17 halaman.
Sisa BLOCKED_EXTERNAL: model biometrik real, kunci Play Integrity, SMTP/S3, build APK (Android SDK), eksekusi k6 + uji perangkat fisik.
