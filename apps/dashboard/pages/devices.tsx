import { useEffect, useState } from 'react';
const API = process.env.NEXT_PUBLIC_API || 'http://127.0.0.1:8080';
const page = { fontFamily: 'Inter,system-ui', background: '#f8fafc', minHeight: '100vh', padding: 32 };
export default function Devices() {
  const [rows, setRows] = useState<any[]>([]);
  const [err, setErr] = useState('');
  useEffect(() => {
    const t = localStorage.getItem('ag_token') || '';
    fetch(`${API}/api/v1/devices`, { headers: { Authorization: `Bearer ${t}` } }).then(async (r) => {
      const j = await r.json(); if (!r.ok) throw new Error(j.error || 'failed'); setRows(j.data || []);
    }).catch((e) => setErr(e.message));
  }, []);
  return (<main style={page}><a href="/">← Overview</a><h1>Device Management</h1>
    {err && <p style={{ color: 'red' }}>{err} (login di /)</p>}
    <table style={{ background: '#fff', borderCollapse: 'collapse', width: '100%', maxWidth: 1000 }}>
    <thead><tr style={{ textAlign: 'left', borderBottom: '2px solid #e5e7eb' }}><th>Device</th><th>Employee</th><th>Revoked</th></tr></thead>
    <tbody>{rows.map((d: any, i: number) => (<tr key={i} style={{ borderBottom: '1px solid #eee' }}><td>{d.device_id}</td><td>{d.employee_id}</td><td>{String(d.revoked)}</td></tr>))}</tbody></table>
    {rows.length === 0 && !err && <p style={{ color: '#6b7280' }}>Belum ada device terdaftar.</p>}</main>);
}
