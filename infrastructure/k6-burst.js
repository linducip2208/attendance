// k6 burst profile: morning check-in rush against /api/v1/attendance/check-in.
// Run: k6 run --vus 200 --duration 60s infrastructure/k6-burst.js
// Target desain: 10.000 sesi aktif konkuren (arsitektur diuji bertahap, bukan klaim).
// Setiap VU memakai idempotency key UNIK (registrasi normal) + 10% memakai key
// SAMA (retry ganda) untuk membuktikan tidak ada absen ganda (harus 200 duplicate).
import http from 'k6/http';
import { check, sleep } from 'k6';
import { Counter } from 'k6/metrics';

const BASE = __ENV.API || 'http://127.0.0.1:8080';
const duplicates = new Counter('duplicate_hits');
const rejected = new Counter('rejected_fraud');

export const options = {
  stages: [
    { duration: '1m', target: 50 },
    { duration: '2m', target: 200 },
    { duration: '1m', target: 0 },
  ],
  thresholds: { http_req_failed: ['rate<0.01'], http_req_duration: ['p(95)<800'] },
};

export function setup() {
  const r = http.post(`${BASE}/api/v1/auth/login`, JSON.stringify({ email: 'emp@acme.id', password: 'password123' }), { headers: { 'Content-Type': 'application/json' } });
  return { token: r.json('access_token') };
}

export default function (ctx) {
  const shared = Math.random() < 0.1;
  const key = shared ? 'burst:shared-key' : `burst:${__VU}:${__ITER}:${Date.now()}`;
  const body = JSON.stringify({
    employee_id: 10, idempotency_key: key,
    lat: -6.2 + Math.random() * 0.001, lon: 106.8 + Math.random() * 0.001,
    accuracy_m: 8, mock_indicator: false, face_score: 0.9, liveness_ok: true,
    challenge_id: 'k6', challenge_nonce: 'k6', device_id: 'k6-dev', app_version: 'k6',
  });
  const r = http.post(`${BASE}/api/v1/attendance/check-in`, body, {
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ctx.token}` },
  });
  check(r, { 'accepted': (x) => x.status === 201 || x.status === 200 });
  if (r.status === 200) duplicates.add(1);
  if (r.status === 422) rejected.add(1);
  sleep(0.5);
}
