# TESTING

cargo test --workspace: 28 tests pass (auth 3, attendance 4, antifraud 4, location 6, biometric 2, device 3, audit 1, common 2, android 2, storage 1).
Live E2E verified 2026-11-30: health, login, check-in 201, idempotent duplicate, fraud 422, overview.
MySQL: migrations applied OK (40 tables). Remaining: MySQL-backed integration tests (testcontainers), k6 burst tests, physical-device tests.
