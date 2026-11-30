# TESTING STRATEGY

## Tiers (all must pass)

1. **Domain unit tests** (`cargo test -p ag-{common,auth,attendance,location,biometric,device,audit,storage,android,db}`):
   no I/O, hermetic. State machine, haversine/polygon, risk scoring, P-256 roundtrip/tamper,
   RBAC caps, challenge expiry/replay, splitter correctness.
2. **API integration on real MySQL** (`cargo test -p ag-api`, 9 tests): each test builds an
   isolated tenant in `attendance_guard_apitest`. Covers full check-in→break→checkout,
   fraud rejection + evidence rows, IDOR/cross-employee blocks, P-256 device verify + replay,
   refresh rotation + reuse detection, login lockout (known + unknown accounts), 25-way
   concurrent same-key check-in (exactly 1 row), audit-chain verification.
3. **Schema integration** (`services/api/tests/mysql_integration.rs`): applies 001+002+003 from
   scratch, asserts ≥42 tables, seed tenant, `uq_att`, refresh UNIQUE, 002/003 artifacts.
4. **Dashboard**: `tsc --noEmit` clean + `next build` green (19 routes).

## Hard rules

- Integration tests **FAIL loudly when MySQL is unavailable** (no silent skips).
  `MYSQL_ADMIN_URL` documents the privileged connection.
- Fixtures are unique per run (`uuid` slugs/emails) so reruns and parallel tests never collide.
- Migrations run once per process (`OnceCell`) — parallel DDL deadlocks are a test bug, fixed.
- `cargo fmt --check` and `cargo clippy --workspace --all-targets` must be warning-free (gates).

## Not yet automated here (BLOCKED_EXTERNAL)

- k6 burst profile exists (`infrastructure/k6-burst.js`) — needs a k6 runner.
- Physical-device tests (GPS spoof on/off, Keystore, BiometricPrompt) — needs hardware.
