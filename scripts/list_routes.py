import re
src = open("services/api/src/main.rs", encoding="utf-8").read()
routes = set()
for m in re.finditer(r'\.route\("([^"]+)"', src):
    p = m.group(1)
    if p in ("/health", "/ready", "/metrics", "/api/v1/openapi.json"):
        continue
    p = re.sub(r":\w+", "{id}", p)
    if p.startswith("/api/v1/"):
        p = p[len("/api/v1"):]
    routes.add(p)
for r in sorted(routes):
    print(repr(r))
