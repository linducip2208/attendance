# API REFERENCE

Base: /api/v1. Auth: Bearer JWT (tenant from token).

- POST /auth/login, /auth/refresh, /auth/logout, /auth/forgot-password, /auth/reset-password
- GET/POST /employees, GET/PUT /employees/{id}, POST /employees/{id}/activate|deactivate
- POST /devices/enroll|challenge|verify, GET /devices, POST /devices/{id}/revoke, POST /devices/change-request
- POST /attendance/challenge|check-in|check-out|break/start|break/end, GET /attendance/history|/{id}
- POST /verification/location|face|liveness
- GET /fraud/events|investigations, POST /fraud/investigations/{id}/review
- GET /monitoring/overview|live|branches; GET /reports/daily|monthly|employee|attendance
- Geofences/shifts/schedules/rules/approvals/notifications/audit: CRUD under /api/v1 (tenant-scoped).

Verified live: health, login, check-in (incl. idempotent duplicate + 422 fraud reject), overview. See FINAL_AUDIT_REPORT.
