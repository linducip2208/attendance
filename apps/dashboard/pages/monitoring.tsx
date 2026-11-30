import { useEffect, useState } from 'react';
const API = process.env.NEXT_PUBLIC_API || 'http://127.0.0.1:8080';
function useApi(path: string) {
  const [data, setData] = useState<any>(null);
  const [err, setErr] = useState('');
  useEffect(() => {
    const t = localStorage.getItem('ag_token') || '';
    fetch(`${API}${path}`, { headers: { Authorization: `Bearer ${t}` } })
      .then(async (r) => { const j = await r.json(); if (!r.ok) throw new Error(j.error || 'failed'); setData(j); })
      .catch((e) => setErr(e.message));
  }, [path]);
  return { data, err };
}
const page = { fontFamily: 'Inter,system-ui', background: '#f8fafc', minHeight: '100vh', padding: 32 };
const tbl: any = { background: '#fff', borderCollapse: 'collapse', width: '100%', maxWidth: 1000 };

export function MonPage() {
  const { data, err } = useApi('/api/v1/monitoring/live?per_page=20');
  return (<main style={page}><a href="/">← Overview</a><h1>Live Attendance Stream</h1>
    {err && <p style={{ color: 'red' }}>{err} (login di /)</p>}
    <table style={tbl}><thead><tr style={{ textAlign: 'left', borderBottom: '2px solid #e5e7eb' }}><th>ID</th><th>Employee</th><th>State</th><th>Risk</th></tr></thead>
    <tbody>{(data?.data || []).map((r: any) => (<tr key={r.id} style={{ borderBottom: '1px solid #eee' }}><td>{String(r.id).slice(0, 8)}…</td><td>{r.employee_id}</td><td>{r.state}</td><td>{r.risk_score}</td></tr>))}</tbody></table>
    <p style={{ color: '#6b7280' }}>Total: {data?.total ?? 0} · page {data?.page ?? 1}</p></main>);
}
export default MonPage;
