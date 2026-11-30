# API INVENTORY (all backed by MySQL unless noted)

Auth: `POST /auth/login|refresh|logout|forgot-password|reset-password`, `POST /auth/change-password` (authed).
Attendance: `POST /attendance/challenge|check-in|check-out|break/start|break/end`,
`GET /attendance/history` (paginated), `GET|POST /attendance/corrections`,
`POST /attendance/corrections/:id/review` (HR).
Verification: `POST /verification/location` (pure calc), `/face` (threshold gate, model pending),
`/liveness` (pre-check; consume happens in check-in).
Devices: `GET /devices` (HR all / self own), `POST /devices/enroll|challenge|verify|attest`,
`POST /devices/:id/revoke` (HR).
Employees: `GET /employees` (HR paginated / self own), `POST /employees` (HR, creates login+link),
`GET|PUT /employees/:id` (HR or self-view), `POST .../activate|deactivate` (HR),
`POST .../phone/request|/phone/verify` (self or HR, hashed OTP, attempt-capped).
Monitoring: `GET /monitoring/overview|live` (live paginated), `/monitoring/branches`.
Fraud: `GET /fraud/events` (weights + recent), `GET|POST /fraud/investigations`,
`POST /fraud/investigations/:id/review` (HR, terminal states).
Reports: `GET /reports/daily[?date]|monthly[?year&month]|employee[?employee_id&from&to]|attendance`.
Org: `GET|POST /branches|departments|geofences|shifts|schedules|rules`, `GET /approvals` (HR bundle).
Notifications: `GET|POST /notifications`, `POST /notifications/:id/read`.
Audit: `GET /audit/logs`, `GET /audit/verify` (HR, chain check).
Infra: `GET /health` (liveness), `GET /ready` (DB ping), `GET /api/v1/openapi.json`.

Envelope: JSON `{"data"...}` / `{"error"...}`; validation 400, auth 401, forbidden 403,
not-found 404, conflict/duplicate-transition 409, verification failure 422, rate/lockout 429.
Every response carries `x-request-id`. OpenAPI: `docs/openapi.json` v0.6.0 (38+ paths; regenerated notes below).
