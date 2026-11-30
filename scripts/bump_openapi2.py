import json
d = json.load(open("docs/openapi.json"))
d["info"]["version"] = "0.6.0"
p = d["paths"]
ok = {"description": "ok"}
p["/auth/change-password"] = {"post": {"summary": "Authed password change (revokes all refresh)", "responses": {"200": ok}}}
p["/devices/attest"] = {"post": {"summary": "Record attestation evidence (verdict warning until Play verified)", "responses": {"200": ok}}}
p["/devices/{id}/revoke"] = {"post": {"summary": "HR revokes device binding", "responses": {"200": ok}}}
p["/employees/{id}/phone/request"] = {"post": {"summary": "Open phone change + issue hashed OTP", "responses": {"200": ok}}}
p["/employees/phone/verify"] = {"post": {"summary": "Verify OTP and apply phone change", "responses": {"200": ok}}}
p["/attendance/corrections/{id}/review"] = {"post": {"summary": "HR approve/reject correction", "responses": {"200": ok}}}
p["/notifications/{id}/read"] = {"post": {"summary": "Mark own notification read", "responses": {"200": ok}}}
p["/audit/verify"] = {"get": {"summary": "HR verifies audit hash chain", "responses": {"200": ok}}}
p["/monitoring/branches"] = {"get": {"responses": {"200": ok}}, "post": {"responses": {"201": {"description": "created"}}}}
d["info"]["description"] = "Smart Workforce Attendance & Anti-Fraud Platform. MySQL-backed. Auth: Bearer JWT (tenant from token). Server time (UTC) authoritative."
json.dump(d, open("docs/openapi.json", "w"), indent=1)
print("openapi", d["info"]["version"], len(p), "paths")
