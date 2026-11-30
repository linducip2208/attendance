// k6 burst profile: morning rush through the REAL lifecycle
// (challenge -> check-in -> checkout -> check-in -> checkout) per iteration.
// Prerequisites (run once): create users k6-1..k6-10@acme.id (password K6Strong123!)
// with enrolled devices dev-k6-1..dev-k6-10 (see infrastructure/k6-seed.ps1).
// Run: k6 run --vus 10 --duration 60s infrastructure/k6-burst.js
// Target desain: 10.000 sesi aktif konkuren (arsitektur diuji bertahap, bukan klaim).
import http from 'k6/http';
import { check, sleep } from 'k6';
import { Counter, Trend } from 'k6/metrics';

const BASE = __ENV.API || 'http://127.0.0.1:8080';
const NUSERS = parseInt(__ENV.USERS || '10', 10);
const duplicateHits = new Counter('duplicate_hits');
const rejectedFraud = new Counter('rejected_fraud');
const rateLimited = new Counter('rate_limited_correct');
const checkinTime = new Trend('checkin_latency_ms');

export const options = {
  stages: [
    { duration: '20s', target: 10 },
    { duration: '60s', target: 10 },
    { duration: '10s', target: 0 },
  ],
  thresholds: { http_req_failed: ['rate<0.02'], http_req_duration: ['p(95)<1500'] },
};

function login(idx) {
  const r = http.post(`${BASE}/api/v1/auth/login`,
    JSON.stringify({ email: `k6-${idx}@acme.id`, password: 'K6Strong123!' }),
    { headers: { 'Content-Type': 'application/json' } });
  check(r, { 'login ok': (x) => x.status === 200 });
  return { token: r.json('access_token') };
}

function authed(token) {
  return { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` };
}

function challenge(ctx, emp) {
  const r = http.post(`${BASE}/api/v1/attendance/challenge`, JSON.stringify({ employee_id: emp }),
    { headers: authed(ctx.token) });
  check(r, { 'challenge issued': (x) => x.status === 200 });
  return r.json('nonce');
}

function checkin(ctx, emp, key) {
  const nonce = challenge(ctx, emp);
  const t0 = Date.now();
  const r = http.post(`${BASE}/api/v1/attendance/check-in`, JSON.stringify({
    employee_id: emp, idempotency_key: key,
    lat: -6.2 + Math.random() * 0.001, lon: 106.8 + Math.random() * 0.001,
    accuracy_m: 8, mock_indicator: false, face_score: 0.9,
    challenge_nonce: nonce, device_id: ctx.dev, app_version: 'k6',
  }), { headers: authed(ctx.token) });
  checkinTime.add(Date.now() - t0);
  return r;
}

function checkout(ctx, aid) {
  const r = http.post(`${BASE}/api/v1/attendance/check-out`, JSON.stringify({ attendance_id: aid }),
    { headers: authed(ctx.token) });
  check(r, { 'checkout ok': (x) => x.status === 200 });
}

export default function () {
  const idx = ((__VU - 1) % NUSERS) + 1;
  const ctx = login(idx);
  ctx.dev = `dev-k6-${idx}`;
  // employee id is resolved server-side from the user; pass employee via lookup:
  // the API derives identity from auth, body employee_id optional.
  const emp = null;
  let r = checkin(ctx, emp, `k6:${__VU}:${__ITER}:${Date.now()}`);
  if (r.status === 429) { rateLimited.add(1); sleep(2); return; }
  const ok = check(r, { 'checkin accepted': (x) => x.status === 201 || x.status === 200 });
  if (!ok) { sleep(0.5); return; }
  if (r.status === 200) duplicateHits.add(1);
  const aid = r.json('attendance_id');
  checkout(ctx, aid);
  // second session in the same iteration (proves post-checkout re-entry works under load)
  r = checkin(ctx, emp, `k6b:${__VU}:${__ITER}:${Date.now()}`);
  check(r, { 're-entry accepted': (x) => x.status === 201 });
  if (r.status === 200) duplicateHits.add(1);
  if (r.status === 422) rejectedFraud.add(1);
  if (r.json('attendance_id')) checkout(ctx, r.json('attendance_id'));
  sleep(1.5);
}
