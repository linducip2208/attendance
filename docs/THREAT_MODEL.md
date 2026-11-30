# THREAT MODEL

Actors: employee (spoof GPS/face/replay), cross-tenant attacker (IDOR), stolen token, rooted device, insider HR. Controls: server-time authority, challenge nonce+expiry, Keystore challenge-response, tenant-from-JWT, RBAC, audit chain, rate limits, Play Integrity server check. Residual: no 100% anti-spoof claim; HR adjudication mandatory.
