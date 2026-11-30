param($Count = 10)
# Seeds k6 load users (idempotent): k6-1..k6-N with enrolled devices.
# Usage: $env:API='http://127.0.0.1:8080'; ./infrastructure/k6-seed.ps1 -Count 30
$API = if ($env:API) { $env:API } else { "http://127.0.0.1:8080" }
$owner = Invoke-RestMethod -Uri "$API/api/v1/auth/login" -Method POST -ContentType 'application/json' -Body '{"email":"owner@acme.id","password":"OwnerStrong123!"}'
$H = @{Authorization = "Bearer $($owner.access_token)"}
for ($i = 1; $i -le $Count; $i++) {
  try {
    $emp = Invoke-RestMethod -Uri "$API/api/v1/employees" -Method POST -ContentType 'application/json' -Headers $H -Body (@{email="k6-$i@acme.id"; password="K6Strong123!"; employee_code="K6-$i"; official_name="K6 User $i"} | ConvertTo-Json)
    $eid = $emp.id
  } catch {
    $list = Invoke-RestMethod -Uri "$API/api/v1/employees" -Headers $H
    $eid = ($list.data | Where-Object { $_.employee_code -eq "K6-$i" }).id
  }
  $elog = Invoke-RestMethod -Uri "$API/api/v1/auth/login" -Method POST -ContentType 'application/json' -Body (@{email="k6-$i@acme.id"; password="K6Strong123!"} | ConvertTo-Json)
  $E = @{Authorization = "Bearer $($elog.access_token)"}
  try { Invoke-RestMethod -Uri "$API/api/v1/devices/enroll" -Method POST -ContentType 'application/json' -Headers $E -Body (@{device_id="dev-k6-$i"; public_key="k6key-$i"} | ConvertTo-Json) | Out-Null } catch {}
  echo "k6 user $i ready (employee $eid)"
}
echo SEED_DONE
