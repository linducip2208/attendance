import { useEffect, useState } from 'react';
const API = process.env.NEXT_PUBLIC_API || 'http://127.0.0.1:8080';
const page = { fontFamily: 'Inter,system-ui', background: '#f8fafc', minHeight: '100vh', padding: 32 };
function dl(name: string, rows: any[]) {
  const esc = (v: any) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const csv = rows.map((r) => Object.values(r).map(esc).join(',')).join('\n');
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
  a.download = name; a.click();
}
export default function Reports() {
  const [daily, setDaily] = useState<any>(null);
  const [hist, setHist] = useState<any[]>([]);
  useEffect(() => {
    const t = localStorage.getItem('ag_token') || '';
    const h = { Authorization: `Bearer ${t}` };
    fetch(`${API}/api/v1/reports/daily`, { headers: h }).then((r) => r.json()).then(setDaily);
    fetch(`${API}/api/v1/attendance/history?per_page=200`, { headers: h }).then((r) => r.json()).then((j) => setHist(j.data || []));
  }, []);
  const states = daily?.by_state ? Object.entries(daily.by_state as Record<string, number>) : [];
  const maxV = Math.max(1, ...states.map(([, v]) => v as number));
  return (<main style={page}><a href="/">← Overview</a><h1>Reports</h1>
    <h3>Daily</h3>
    {states.length > 0 && (
      <div style={{ background: '#fff', padding: 16, borderRadius: 8, maxWidth: 700, marginBottom: 12 }}>
        <b>By state (real data, today)</b>
        <svg width={640} height={24 + states.length * 30} role="img" aria-label="attendance by state">
          {states.map(([k, v], i) => (
            <g key={k} transform={`translate(0,${i * 30})`}>
              <text x={0} y={16} fontSize={12} fill="#374151">{k}</text>
              <rect x={140} y={4} width={Math.max(2, ((v as number) / maxV) * 380)} height={18} rx={4} fill="#1d4ed8" />
              <text x={530} y={16} fontSize={12} fill="#111827">{String(v)}</text>
            </g>
          ))}
        </svg>
      </div>
    )}
    <pre style={{ background: '#fff', padding: 16, borderRadius: 8, maxWidth: 700 }}>{JSON.stringify(daily, null, 2)}</pre>
    {daily?.late_count > 0 && (
      <div style={{ background: '#fff7ed', border: '1px solid #fdba74', borderRadius: 8, padding: 12, maxWidth: 700, marginBottom: 12 }}>
        <b>Late arrivals today: {daily.late_count}</b>
        <ul>{(daily.late || []).map((l: any, i: number) => (<li key={i}>#{l.employee_id} {l.employee_code || ''} — {l.late_by_min} min late (in {l.checked_in_at}, shift starts {l.shift_start_min} min)</li>))}</ul>
      </div>
    )}
    <button onClick={() => dl(`attendance-${new Date().toISOString().slice(0, 10)}.csv`, hist)} style={{ background: '#1d4ed8', color: '#fff', border: 0, padding: '9px 18px', borderRadius: 8 }}>Export attendance CSV ({hist.length} rows)</button>
    <p style={{ color: '#6b7280' }}>Export respects your tenant scope and role (server-enforced).</p></main>);
}
