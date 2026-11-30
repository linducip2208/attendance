import json
d = json.load(open("docs/openapi.json"))
d["info"]["version"] = "0.7.2"
p = d["paths"]
ok = {"description": "ok"}
p["/attendance/{id}"] = {"get": {"summary": "Attendance detail with sessions, locations, fraud (tenant + ownership scoped)", "responses": {"200": ok, "403": {"description": "cross-employee"}, "404": {"description": "not found"}}}}
p["/biometric/enroll"] = {"post": {"summary": "Enroll face template reference (consent required)", "responses": {"201": {"description": "enrolled"}, "400": {"description": "no consent / bad key"}}}}
p["/biometric/enrollments"] = {"get": {"summary": "Enrollment registry (HR tenant-wide, others own only)", "responses": {"200": ok}}}
json.dump(d, open("docs/openapi.json", "w"), indent=1)
print("openapi", d["info"]["version"], len(p), "paths")
