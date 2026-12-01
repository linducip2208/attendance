import json, re

src = open("services/api/src/main.rs", encoding="utf-8").read()
routes = set()
for m in re.finditer(r'\.route\(\s*"([^"]+)"', src):
    p = m.group(1)
    if p in ("/health", "/ready", "/metrics", "/api/v1/openapi.json"):
        continue
    p = re.sub(r":\w+", "{id}", p)
    if p.startswith("/api/v1/"):
        p = p[len("/api/v1"):]
    routes.add(p)

spec = json.load(open("docs/openapi.json", encoding="utf-8"))
spec_paths = set(spec["paths"].keys())
print("routes:", len(routes), "spec:", len(spec_paths))
missing = sorted(routes - spec_paths)
extra = sorted(spec_paths - routes)
print("MISSING FROM SPEC:", missing if missing else "none")
print("EXTRA IN SPEC:", extra if extra else "none")
