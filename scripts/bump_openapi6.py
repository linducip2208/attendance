import json
d = json.load(open("docs/openapi.json"))
d["info"]["version"] = "0.7.2"
p = d["paths"]
ok = {"description": "ok"}
p["/reports/employee"] = {"get": {"summary": "Per-employee totals with avg risk", "responses": {"200": ok}}}
p["/reports/attendance"] = {"get": {"summary": "Tenant attendance history alias", "responses": {"200": ok}}}
p["/shifts/assign"] = {"post": {"summary": "HR assigns one shift (conflict-safe)", "responses": {"201": {"description": "created"}, "409": {"description": "already booked"}}}}
json.dump(d, open("docs/openapi.json", "w"), indent=1)
print("openapi", d["info"]["version"], len(p), "paths")
