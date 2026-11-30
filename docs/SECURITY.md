# SECURITY / THREAT MODEL (summary)

Covered: SQLi (sqlx binds, no string SQL), IDOR (tenant from JWT + enforce_tenant +
per-query tenant scope + tests), JWT misuse (exp+jti, secret from env), refresh reuse
(rotation via token_hash delete-on-use), brute force (login_attempts + rate limit at
proxy), mass assignment (explicit DTOs), race/double-check-in (UNIQUE + txn +
idempotency + state machine + concurrency tests), PII (Argon2id, no secrets in logs,
S3 evidence with access logging, retention + deletion workflow).

Not claimed: 100% anti-fake-GPS, keystore as absolute proof, hash-chain as
tamper-proof. GPS poor-quality -> REVIEW_REQUIRED (HR adjudication). All fraud
outputs carry reasons and require human decision + appeal path.
