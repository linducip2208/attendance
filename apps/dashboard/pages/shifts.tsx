import { useEffect, useState } from 'react';
const API = process.env.NEXT_PUBLIC_API || 'http://127.0.0.1:8080';
const page = { fontFamily: 'Inter,system-ui', background: '#f8fafc', minHeight: '100vh', padding: 32 };
function auth() { return { 'Content-Type': 'application/json', Authorization: `Bearer ${localStorage.getItem('ag_token') || ''}` }; }
function Crud({ title, path, hint }: { title: string; path: string; hint: string }) {
  const [rows, setRows] = useState<any[]>([]);
  const [name, setName] = useState('');
  const [err, setErr] = useState('');
  async function load() {
    const r = await fetch(`${API}/api/v1/${path}`, { headers: auth() });
    const j = await r.json(); if (!r.ok) return setErr(j.error || 'failed');
    setRows(j.data || []);
  }
  useEffect(() => { load(); }, []);
  async function create() {
    const r = await fetch(`${API}/api/v1/${path}`, { method: 'POST', headers: auth(), body: JSON.stringify({ name }) });
    if (!r.ok) return setErr('create needs HR/manager role');
    setName(''); load();
  }
  return (<main style={page}><a href="/">← Overview</a><h1>{title}</h1>
    {err && <p style={{ color: 'red' }}>{err}</p>}
    <p style={{ color: '#6b7280' }}>{hint}</p>
    <div><input value={name} onChange={(e) => setName(e.target.value)} placeholder="Name" style={{ padding: 8, width: 260 }} />
    <button onClick={create} style={{ marginLeft: 8, background: '#1d4ed8', color: '#fff', border: 0, padding: '9px 18px', borderRadius: 8 }}>Create</button></div>
    <ul>{rows.map((r: any) => (<li key={r.id}>#{r.id} {r.name || JSON.stringify(r)}</li>))}</ul></main>);
}
export function Shifts() { return <Crud title="Shifts" path="shifts" hint="Shift definitions feed the rule engine (grace period, overnight)." />; }
export default Shifts;
