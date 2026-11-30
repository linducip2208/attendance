import json
d = json.load(open("docs/openapi.json"))
d["info"]["version"] = "0.7.4"
p = d["paths"]
ok = {"description": "ok"}
p["/auth/logout/all"] = {"post": {"summary": "Revoke all refresh tokens of the caller", "responses": {"200": ok}}}
p["/subscription"] = {"get": {"summary": "Tenant subscription (read-only; billing external)", "responses": {"200": ok, "404": {"description": "no active subscription"}}}}
json.dump(d, open("docs/openapi.json", "w"), indent=1)
print("openapi", d["info"]["version"], len(d["paths"]), "paths")
