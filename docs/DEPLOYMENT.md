# DEPLOYMENT (VPS Linux, no Docker required)

1. apt install mysql-server-8.4 nginx; mysql < migrations/001_init.sql
2. cp .env.example .env (JWT_SECRET, DATABASE_URL, S3_*, PLAY_INTEGRITY_DECODE_KEY)
3. cargo build --release -p ag-api -p ag-worker; install systemd units (see infrastructure/)
4. Nginx: infrastructure/nginx.conf (443, 6m body for selfies via S3 presigned URLs)
5. Dashboard: npm --prefix apps/dashboard install && build && start -p 3000
6. Health: GET /health, /ready. Logs: journald + structured tracing.
