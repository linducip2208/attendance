import json
d = json.load(open("docs/openapi.json"))
d["info"]["version"] = "0.5.0"
p = d["paths"]
ok = {"description": "ok"}
p["/employees/{id}"] = {
    "get": {"summary": "Tenant-scoped detail", "responses": {"200": ok}},
    "put": {"summary": "HR update name/phone/status", "responses": {"200": {"description": "updated"}, "403": {"description": "forbidden"}}},
}
p["/employees/{id}/activate"] = {"post": {"responses": {"200": {"description": "activated"}}}}
p["/employees/{id}/deactivate"] = {"post": {"responses": {"200": {"description": "deactivated"}}}}
p["/branches"] = {"get": {"responses": {"200": ok}}, "post": {"responses": {"201": {"description": "created"}}}}
p["/departments"] = {"get": {"responses": {"200": ok}}, "post": {"responses": {"201": {"description": "created"}}}}
p["/schedules"] = {"get": {"responses": {"200": ok}}, "post": {"responses": {"201": {"description": "created"}}}}
p["/monitoring/branches"] = {"get": {"responses": {"200": {"description": "branch list"}}}}
p["/notifications"] = {"get": {"responses": {"200": ok}}, "post": {"responses": {"201": {"description": "created"}}}}
json.dump(d, open("docs/openapi.json", "w"), indent=1)
print("openapi", d["info"]["version"], len(p), "paths")
