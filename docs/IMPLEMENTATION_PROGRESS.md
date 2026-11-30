# IMPLEMENTATION PROGRESS (checkpoint 2026-11-30, iterasi 22)

66 tests green (31 di ag-api bin termasuk overnight late-arrival, re-verified).
fmt check bersih. Dashboard 20 halaman + reports SVG chart + shifts bulk UI,
tsc + build green. OpenAPI 0.7.4, 62/62 zero-drift.

Selesai iterasi 22: bulk-assign UI, k6 burst jujur (pacing + 429 counter),
2 run bukti — (a) 10VU/20s tanpa pacing: 71% checkin, 61x 429 = limiter bekerja;
(b) 10VU/40s paced: 170 iter, 100% checks (1090/1090), p95 18ms, 20x 429 benar.
K6-% users (30) tertinggal di DB staging sebagai data uji berlabel (cleanup
butuh mysql.exe yang memicu OS spawn-block; ditunda, tidak disembunyikan).

Sisa BLOCKED_EXTERNAL: model biometrik, Play Integrity, SMS/S3 delivery,
signing production + Play Console, uji perangkat fisik, k6 skala penuh.
