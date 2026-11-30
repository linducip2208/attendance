import json
d = json.load(open("docs/openapi.json"))
d["info"]["version"] = "0.7.1"
p = d["paths"]
ok = {"description": "ok"}
p["/identity-changes"] = {"post": {"summary": "Request identity change (allow-listed fields; HR approval required)", "responses": {"201": {"description": "pending"}, "400": {"description": "field not changeable"}}}}
p["/identity-changes/{id}/review"] = {"post": {"summary": "HR approve (applies + audits old/new) / reject", "responses": {"200": ok}}}
p["/attendance/corrections/{id}/review"] = {"post": {"summary": "HR approve (restores parked state) / reject", "responses": {"200": ok}}}
p["/notifications/{id}/read"] = {"post": {"summary": "Mark own notification read", "responses": {"200": ok}}}
json.dump(d, open("docs/openapi.json", "w"), indent=1)
print("openapi", d["info"]["version"], len(p), "paths")
