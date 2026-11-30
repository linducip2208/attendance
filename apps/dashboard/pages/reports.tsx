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
  return (<main style={page}><a href="/">← Overview</a><h1>Reports</h1>
    <h3>Daily</h3><pre style={{ background: '#fff', padding: 16, borderRadius: 8, maxWidth: 700 }}>{JSON.stringify(daily, null, 2)}</pre>
    <button onClick={() => dl(`attendance-${new Date().toISOString().slice(0, 10)}.csv`, hist)} style={{ background: '#1d4ed8', color: '#fff', border: 0, padding: '9px 18px', borderRadius: 8 }}>Export attendance CSV ({hist.length} rows)</button>
    <p style={{ color: '#6b7280' }}>Export respects your tenant scope and role (server-enforced).</p></main>);
}
