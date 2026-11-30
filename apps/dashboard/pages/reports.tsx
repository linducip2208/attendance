import { useEffect, useState } from 'react';
const API = process.env.NEXT_PUBLIC_API || 'http://127.0.0.1:8080';
const page = { fontFamily: 'Inter,system-ui', background: '#f8fafc', minHeight: '100vh', padding: 32 };
export default function Reports() {
  const [daily, setDaily] = useState<any>(null);
  useEffect(() => {
    const t = localStorage.getItem('ag_token') || '';
    fetch(`${API}/api/v1/reports/daily`, { headers: { Authorization: `Bearer ${t}` } }).then((r) => r.json()).then(setDaily);
  }, []);
  return (<main style={page}><a href="/">← Overview</a><h1>Reports</h1>
    <h3>Daily</h3><pre style={{ background: '#fff', padding: 16, borderRadius: 8, maxWidth: 700 }}>{JSON.stringify(daily, null, 2)}</pre>
    <p style={{ color: '#6b7280' }}>Export CSV/XLSX: via worker + object storage (terjadwal).</p></main>);
}
