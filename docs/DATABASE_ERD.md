# ERD (text)

tenants 1-N users, employees, branches, departments, geofences, shifts, rules
employees 1-1 employee_identity; 1-N employee_devices, biometric_*, attendance
attendance 1-N sessions, locations, evidence, fraud_scores, corrections
device_change_requests / phone_change_requests / identity_change_requests -> approval workflow
fraud_events -> fraud_investigations (open/reviewing/cleared/confirmed)
audit_logs append-only (prev_hash->hash chain).
