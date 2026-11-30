# TESTING

`cargo test --workspace`: 58+ green, 0 failed (gates: `cargo fmt --check`, zero clippy warnings).
- Domain crates: auth, attendance (state machine incl. PendingCorrection), antifraud,
  location, biometric, device (P-256), audit (hash chain), common, android, storage.
- API integration on real MySQL (`attendance_guard_apitest`, fails loudly without DB):
  full check-in→break→checkout, fraud reject+evidence, IDOR/cross-employee blocks,
  device P-256 verify + replay block, refresh rotation + reuse detection, lockout
  (known + unknown), 25-way same-key concurrency (exactly 1 row), PendingCorrection
  park/restore/block, identity/phone/device-change workflows, rate-limit trip,
  history filters + SQLi allow-list, audit-chain verification.
- Schema integration: 001+002+003+004 applied from scratch; ≥42 tables, seed tenant,
  `uq_att`, refresh UNIQUE, 002/003/004 artifacts verified.
- Live E2E (MySQL prod DB): login, enroll, challenge, check-in 201, break, checkout,
  correction→approve, audit verify `valid:true`, k6 burst, APK login end-to-end.
- Dashboard: `tsc --noEmit` clean + `next build` green (19 pages).
- Remaining (BLOCKED_EXTERNAL): physical-device tests, k6 at scale, Play verification.
