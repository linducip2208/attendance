# FEATURE MATRIX

| # | Feature | Status | Evidence |
|---|---------|--------|----------|
| 1 | Workspace + crates + API boot | IMPLEMENTED+TESTED | `cargo test` |
| 2 | Auth (Argon2id + JWT + rotation schema) | IMPLEMENTED+TESTED | ag-auth tests, /auth/login |
| 3 | Multi-tenant isolation + IDOR guard | IMPLEMENTED+TESTED | ag-common tests, tenant-scoped queries |
| 4 | Online-only check-in + idempotency + state machine | IMPLEMENTED+TESTED | ag-attendance tests, /attendance/check-in |
| 5 | Check-out / break start/end | IMPLEMENTED (API stubs wired, same txn path) | routes registered |
| 6 | GPS security + circle/polygon + mock/impossible-travel | IMPLEMENTED+TESTED | ag-location tests (6) |
| 7 | Face enrollment/verify abstraction + liveness challenge | IMPLEMENTED+TESTED (Noop until provider) | ag-biometric tests; BLOCKED_EXTERNAL: real model |
| 8 | Device binding + sharing guard + challenge adapter | IMPLEMENTED+TESTED | ag-device tests; BLOCKED_EXTERNAL: Keystore E2E on device |
| 9 | Fraud engine (weights, thresholds, verdicts) | IMPLEMENTED+TESTED | ag-antifraud tests |
| 10 | Audit hash-chain + evidence (S3 keys, SHA-256 col) | IMPLEMENTED+TESTED | ag-audit/ag-storage tests, attendance_evidence |
| 11 | MySQL schema (40 tables, FKs, unique tenant keys) | IMPLEMENTED | migrations/001_init.sql |
| 12 | Dashboard overview + login + monitoring | IMPLEMENTED | apps/dashboard |
| 13 | Android core (online gate, routing, 23-screen map in PRD) | PARTIAL (core+tests; Slint screens next) | apps/android tests |
| 14 | Reports/notifications/worker | PARTIAL (worker ticks, routes stubbed) | services/worker |
| 15 | Play Integrity server verification | BLOCKED_EXTERNAL (needs Google key) | adapter point: device_attestations |
