# Burst smoke: 20 employees x full check-in flow, measures end-to-end latency.
# Usage: $env:API="http://127.0.0.1:8080"; ./infrastructure/burst-smoke.ps1
$API = if ($env:API) { $env:API } else { "http://127.0.0.1:8080" }
$owner = Invoke-RestMethod -Uri "$API/api/v1/auth/login" -Method POST -ContentType 'application/json' -Body '{"email":"owner@acme.id","password":"OwnerStrong123!"}'
$H = @{Authorization = "Bearer $($owner.access_token)"}
$lat = @(); $ok = 0
$sw = [System.Diagnostics.Stopwatch]::StartNew()
for ($i = 1; $i -le 20; $i++) {
  $code = "BURST-$i-$((Get-Date).Ticks % 100000)"
  $emp = Invoke-RestMethod -Uri "$API/api/v1/employees" -Method POST -ContentType 'application/json' -Headers $H -Body (@{email="burst$i@acme.id"; password="Burst123!"; employee_code=$code; official_name="Burst $i"} | ConvertTo-Json)
  $elog = Invoke-RestMethod -Uri "$API/api/v1/auth/login" -Method POST -ContentType 'application/json' -Body (@{email="burst$i@acme.id"; password="Burst123!"} | ConvertTo-Json)
  $E = @{Authorization = "Bearer $($elog.access_token)"}
  Invoke-RestMethod -Uri "$API/api/v1/devices/enroll" -Method POST -ContentType 'application/json' -Headers $E -Body (@{device_id="dev-b$i"; public_key="k"} | ConvertTo-Json) | Out-Null
  $ch = Invoke-RestMethod -Uri "$API/api/v1/attendance/challenge" -Method POST -ContentType 'application/json' -Headers $E -Body '{}'
  $t0 = Get-Date
  $ci = Invoke-RestMethod -Uri "$API/api/v1/attendance/check-in" -Method POST -ContentType 'application/json' -Headers $E -Body (@{idempotency_key="burst:$code"; lat=-6.2; lon=106.8; accuracy_m=8; mock_indicator=$false; face_score=0.9; challenge_nonce=$ch.nonce; device_id="dev-b$i"; app_version="burst"} | ConvertTo-Json)
  $ms = ((Get-Date) - $t0).TotalMilliseconds
  $lat += $ms
  if ($ci.attendance_id) { $ok++ }
}
$sw.Stop()
$s = $lat | Sort-Object
$p95 = $s[[int](0.95 * ($s.Count - 1))]
echo "BURST n=20 ok=$ok total_s=$([math]::Round($sw.Elapsed.TotalSeconds,1)) avg_ms=$([math]::Round(($lat | Measure-Object -Average).Average,1)) p95_ms=$([math]::Round($p95,1))"
