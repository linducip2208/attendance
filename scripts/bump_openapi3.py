import json
d = json.load(open("docs/openapi.json"))
d["info"]["version"] = "0.6.1"
p = d["paths"]
ok = {"description": "ok"}
p["/shifts/assign"] = {"post": {"summary": "HR assigns shift to employee for a work date (conflict-safe)", "responses": {"201": {"description": "created"}, "409": {"description": "already booked"}}}}
p["/employees/{id}/shifts"] = {"get": {"summary": "Shift assignments (HR or self)", "responses": {"200": ok}}}
json.dump(d, open("docs/openapi.json", "w"), indent=1)
print("openapi", d["info"]["version"], len(p), "paths")
