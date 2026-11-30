import json
d = json.load(open("docs/openapi.json"))
d["info"]["version"] = "0.7.0"
p = d["paths"]
ok = {"description": "ok"}
p["/shifts/assign/bulk"] = {"post": {"summary": "HR bulk shift assignment (all-or-nothing, max 500)", "responses": {"201": {"description": "inserted"}, "409": {"description": "conflict, nothing inserted"}}}}
p["/employees/{id}/shifts"] = {"get": {"summary": "Shift assignments (HR or self)", "responses": {"200": ok}}}
p["/devices/change-request"] = {"post": {"summary": "Open device change (new device must be enrolled)", "responses": {"201": {"description": "pending"}}}}
p["/devices/change-requests/{id}/review"] = {"post": {"summary": "HR approve (revokes old) / reject", "responses": {"200": ok}}}
json.dump(d, open("docs/openapi.json", "w"), indent=1)
print("openapi", d["info"]["version"], len(p), "paths")
