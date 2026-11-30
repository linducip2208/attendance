# TROUBLESHOOTING

- 401: token expired -> /auth/refresh. 403 cross-tenant -> check JWT tenant. 422 check-in -> see risk_reasons/location. Duplicate -> same idempotency_key returns original (by design). DB connect fail -> check DATABASE_URL; server runs degraded in-memory.
