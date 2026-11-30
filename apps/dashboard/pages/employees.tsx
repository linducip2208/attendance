import { useEffect, useState } from 'react';
const API = process.env.NEXT_PUBLIC_API || 'http://127.0.0.1:8080';
export default function Employees() {
  const [rows, setRows] = useState<any[]>([]);
  const [err, setErr] = useState('');
  const [q, setQ] = useState('');
  useEffect(() => {
    const t = localStorage.getItem('ag_token') || '';
    fetch(`${API}/api/v1/employees`, { headers: { Authorization: `Bearer ${t}` } }).then(async (r) => {
      const j = await r.json();
      if (!r.ok) throw new Error(j.error || 'failed');
      setRows(j.data || []);
    }).catch((e) => setErr(e.message));
  }, []);
  return (
    <main style={{ fontFamily: 'Inter,system-ui', background: '#f8fafc', minHeight: '100vh', padding: 32 }}>
      <a href="/">← Overview</a>
      <h1>Employee Management</h1>
      {err && <p style={{ color: 'red' }}>{err} (login dulu di /)</p>}
      <input value={q} onChange={(e: any) => setQ(e.target.value)} placeholder="Cari nama/kode…" style={{ padding: 8, width: 300, marginBottom: 12 }} />
      <table style={{ background: '#fff', borderCollapse: 'collapse', width: '100%', maxWidth: 900 }}>
        <thead><tr style={{ textAlign: 'left', borderBottom: '2px solid #e5e7eb' }}><th>ID</th><th>Code</th><th>Name</th><th>Status</th></tr></thead>
        <tbody>{rows.filter((r: any) => `${r.official_name} ${r.employee_code}`.toLowerCase().includes(q.toLowerCase())).map((r: any) => (<tr key={r.id} style={{ borderBottom: '1px solid #eee' }}><td>{r.id}</td><td>{r.employee_code}</td><td>{r.official_name}</td><td>{r.status}</td></tr>))}</tbody>
      </table>
    </main>
  );
}
