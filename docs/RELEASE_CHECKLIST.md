# RELEASE CHECKLIST

- [ ] MySQL 8.4 reachable; `scripts/migrate.sh` applied 001+002+003 cleanly.
- [ ] `JWT_SECRET` (≥32ch, random), `DATABASE_URL` (least-privilege user), `POOL_MAX` set.
- [ ] Nginx + TLS per `infrastructure/nginx.conf`; `ag-api.service` enabled.
- [ ] Bootstrap admin created, then password changed; bootstrap env removed.
- [ ] `RESET_DEBUG`/`OTP_DEBUG` unset (off).
- [ ] `cargo test --workspace` green against a staging DB; `next build` green.
- [ ] `GET /ready` → 200; `GET /audit/verify` → `valid:true` (HR token).
- [ ] k6 burst run recorded; p95 < 800ms target reviewed.
- [ ] Backup job for MySQL + S3 evidence bucket versioning confirmed.
- [ ] On-call runbook: `docs/TROUBLESHOOTING.md` + `docs/BACKUP_RESTORE.md`.
- Blockers carried: biometric model, Play Integrity key, SMTP/SMS provider, APK build.
