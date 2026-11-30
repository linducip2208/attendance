import { useEffect, useState } from 'react';

const API = process.env.NEXT_PUBLIC_API || 'http://127.0.0.1:8080';
function tok() { return typeof window !== 'undefined' ? localStorage.getItem('ag_token') || '' : ''; }
async function api(path: string, opts: any = {}) {
  const r = await fetch(`${API}${path}`, { ...opts, headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tok()}`, ...(opts.headers || {}) } });
  const j = await r.json();
  if (!r.ok) throw new Error(j.error || JSON.stringify(j));
  return j;
}

export default function Attendance() {
  const [rows, setRows] = useState<any[]>([]);
  const [err, setErr] = useState('');
  const [q, setQ] = useState('');
  useEffect(() => { api('/api/v1/attendance/history').then((j) => setRows(j.data || [])).catch((e) => setErr(e.message)); }, []);
  const shown = rows.filter((r: any) => JSON.stringify(r).toLowerCase().includes(q.toLowerCase()));
  return (
    <main style={{ fontFamily: 'Inter,system-ui', background: '#f8fafc', minHeight: '100vh', padding: 32 }}>
      <a href="/">← Overview</a>
      <h1>Attendance History</h1>
      {err && <p style={{ color: 'red' }}>{err} (login dulu di /)</p>}
      <input value={q} onChange={(e: any) => setQ(e.target.value)} placeholder="Cari…" style={{ padding: 8, width: 300, marginBottom: 12 }} />
      <table style={{ background: '#fff', borderCollapse: 'collapse', width: '100%', maxWidth: 900 }}>
        <thead><tr style={{ textAlign: 'left', borderBottom: '2px solid #e5e7eb' }}><th>ID</th><th>Employee</th><th>State</th><th>Risk</th><th>Time</th></tr></thead>
        <tbody>{shown.map((r: any) => (<tr key={r.id} style={{ borderBottom: '1px solid #eee' }}><td>{String(r.id).slice(0, 8)}…</td><td>{r.employee_id}</td><td>{r.state}</td><td>{r.risk_score}</td><td>{r.at}</td></tr>))}</tbody>
      </table>
      <p style={{ color: '#6b7280' }}>{shown.length}/{rows.length} — pagination server-side (`page`/`per_page`).</p>
      {rows.length === 0 && !err && <p style={{ color: '#6b7280' }}>Belum ada data — lakukan check-in via API/HP.</p>}
    </main>
  );
}
