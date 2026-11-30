# PRODUCTION READINESS

Ready: backend build, 28 tests green, E2E auth/attendance/fraud verified, MySQL 40-table migration OK, docs, Nginx, .env.example.
Before go-live: wire BIOMETRIC_PROVIDER + PLAY_INTEGRITY_DECODE_KEY + S3 creds; run MySQL integration + k6 burst; finish Slint screens + dashboard CRUD; physical-device + Play verification; backup/restore drill.
