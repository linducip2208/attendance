# ENVIRONMENT VARIABLES

| Name | Required | Default | Notes |
|---|---|---|---|
| `DATABASE_URL` | prod: yes | — | `mysql://user:pass@host:3306/db`. Boot FAILS without it. Least-privilege app user in prod. |
| `JWT_SECRET` | yes | — | ≥32 chars. Boot FAILS without it. Rotate → all sessions re-login. |
| `BIND` | no | `127.0.0.1:8080` | Behind Nginx/HTTPS in prod. |
| `POOL_MAX` | no | `20` | MySQL pool size. Burst sizing: check-in holds 1 conn briefly. |
| `RUST_LOG` | no | `info` | Tracing filter. |
| `BOOTSTRAP_TENANT_SLUG` | first boot | — | Creates tenant (or reuses slug) + first CompanyOwner. |
| `BOOTSTRAP_TENANT_NAME` | with above | — | |
| `BOOTSTRAP_ADMIN_EMAIL` | with above | — | Refused if email taken. |
| `BOOTSTRAP_ADMIN_PASSWORD` | with above | — | ≥12 chars. Never logged. Change after first login. |
| `OTP_DEBUG` | no | off | `=1` returns phone OTP in response (DEV/TEST ONLY). |
| `RESET_DEBUG` | no | off | `=1` returns password-reset token (DEV/TEST ONLY). |
| `MYSQL_ADMIN_URL` | tests | `mysql://root@127.0.0.1:3306/mysql` | Privileged user for sandbox DDL in integration tests. |
| `NEXT_PUBLIC_API` | dashboard | `http://127.0.0.1:8080` | API base URL for the dashboard. |

Never commit `.env` files. No defaults for secrets — ever.
