import { useEffect, useState } from 'react';
const API = process.env.NEXT_PUBLIC_API || 'http://127.0.0.1:8080';
const page = { fontFamily: 'Inter,system-ui', background: '#f8fafc', minHeight: '100vh', padding: 32 };
export default function Audit() {
  const [rows, setRows] = useState<any[]>([]);
  useEffect(() => {
    const t = localStorage.getItem('ag_token') || '';
    fetch(`${API}/api/v1/audit/logs`, { headers: { Authorization: `Bearer ${t}` } }).then((r) => r.json()).then((j) => setRows(j.data || []));
  }, []);
  return (<main style={page}><a href="/">← Overview</a><h1>Audit Logs (append-only)</h1>
    <table style={{ background: '#fff', borderCollapse: 'collapse', width: '100%', maxWidth: 1000 }}>
    <thead><tr style={{ textAlign: 'left', borderBottom: '2px solid #e5e7eb' }}><th>Action</th><th>Tenant</th><th>By</th></tr></thead>
    <tbody>{rows.map((a: any, i: number) => (<tr key={i} style={{ borderBottom: '1px solid #eee' }}><td>{a.action}</td><td>{a.tenant}</td><td>{a.by}</td></tr>))}</tbody></table></main>);
}
