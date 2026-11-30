# ARCHITECTURE

```
apps/android (Rust core + Slint UI) ──HTTPS──> Nginx ──> services/api (Axum)
apps/dashboard (Next.js) ──HTTPS──┘                  ├─ crates/{common,auth,attendance,location,biometric,device,antifraud,audit,storage}
                                                     ├─ MySQL 8.4 (migrations/001_init.sql)
                                                     ├─ S3-compatible object storage (evidence selfies)
                                                     └─ services/worker (fraud sweep, expiry, retention)
```

Request pipeline: RequestID -> JWT auth (TenantContext) -> tenant-scope check ->
validation -> state machine/txn -> fraud score -> audit event (hash-chained) ->
signed receipt. Business logic lives in crates/*, never in HTTP handlers.
