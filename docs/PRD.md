# ATTENDANCE GUARD — PRD

Smart Workforce Attendance & Anti-Fraud Platform. SaaS multi-tenant, **online-only**,
Android (Rust+Slint) + Rust/Axum backend + Next.js dashboard + MySQL 8.4.

Scope: employee check-in/out, breaks, shifts/rules, GPS+geofence, face+liveness,
device binding (Keystore + challenge-response), fraud engine (advisory risk score +
HR adjudication), monitoring, reports, evidence, audit. Non-goals: payroll, recruiting,
accounting, inventory.

Key guarantees:
- Server UTC is authoritative; client timestamps never accepted.
- tenant_id always from JWT, never from request body (IDOR prevention).
- Photos as S3 objects, never MySQL BLOB.
- Risk score is advisory, never final proof of fraud.
- No fake biometrics: `BiometricProvider` trait; default `NoopProvider` returns
  `NotConfigured` until a real model is integrated (BLOCKED_EXTERNAL).
- Play Integrity verdicts verified server-side (BLOCKED_EXTERNAL until prod key wired).
