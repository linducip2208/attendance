# SECURITY AUDIT (this pass)

## Closed / verified

- **No in-memory production storage**: all operational reads/writes via SQLx; boot fails
  without DB; `/ready` 503 when MySQL unreachable.
- **Secrets**: no hardcoded credentials or JWT fallbacks (boot exits); Argon2id hashing;
  tokens stored as SHA-256; no secrets in logs or audit meta.
- **Tenant isolation**: JWT-derived context only; per-query tenant scoping; 25+ IDOR tests
  (cross-tenant, cross-employee) green.
- **Identity protection**: non-HR bound to linked employee; HR actions audited; phone change
  requires hashed OTP (expiry + attempt cap); unknown roles rejected (no silent downgrade).
- **Auth**: rotation + reuse detection, revocation, lockout (known + unknown), generic errors,
  anti-enumeration, login_attempts rows, request IDs on every response, CORS restricted.
- **Anti-replay**: one-time expiring nonces (liveness/device/attendance/reset/OTP) with
  atomic consume; double-break/reuse tests green.
- **Device**: P-256 ECDSA over registered keys; server-side only; tamper/replay fail closed.
- **Injection**: parameterized queries only (no string SQL); mass assignment impossible
  (explicit DTOs); SQLi attempt surfaces as 401, never error text.
- **Audit**: append-only, hash-chained, request-correlated; verify endpoint green on MySQL.

## Residual risks (accepted + documented)

- Face score is a client claim until a model is integrated (threshold gate + audit only).
- Play verdicts recorded as `warning` until server-side Google verification exists.
- Rate limiting is per-instance in-DB (no distributed counter); sufficient for single-region VPS.
- CORS allow-list is dashboard origins; tighten per deployment.
- `RESET_DEBUG`/`OTP_DEBUG` must stay off in prod (dev/test only, documented).
