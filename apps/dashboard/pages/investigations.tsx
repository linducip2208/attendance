import { useEffect, useState } from 'react';
const API = process.env.NEXT_PUBLIC_API || 'http://127.0.0.1:8080';
const page = { fontFamily: 'Inter,system-ui', background: '#f8fafc', minHeight: '100vh', padding: 32 };
function auth() { return { 'Content-Type': 'application/json', Authorization: `Bearer ${localStorage.getItem('ag_token') || ''}` }; }
export default function Investigations() {
  const [rows, setRows] = useState<any[]>([]);
  const [err, setErr] = useState('');
  const [title, setTitle] = useState('Suspected GPS spoof');
  async function load() {
    const r = await fetch(`${API}/api/v1/fraud/investigations`, { headers: auth() });
    const j = await r.json(); if (!r.ok) return setErr(j.error || 'failed');
    setRows(j.data || []);
  }
  useEffect(() => { load(); }, []);
  async function create() {
    await fetch(`${API}/api/v1/fraud/investigations`, { method: 'POST', headers: auth(), body: JSON.stringify({ title, status: 'open' }) });
    setTitle(''); load();
  }
  async function review(id: number, decision: string) {
    const r = await fetch(`${API}/api/v1/fraud/investigations/${id}/review`, { method: 'POST', headers: auth(), body: JSON.stringify({ decision, note: `decided via dashboard: ${decision}` }) });
    if (!r.ok) setErr('review needs HR/manager role');
    load();
  }
  return (<main style={page}><a href="/">← Overview</a><h1>Investigation Center</h1>
    <p style={{ color: '#6b7280' }}>Risk scores are advisory — every case needs a human decision + appeal path.</p>
    {err && <p style={{ color: 'red' }}>{err}</p>}
    <div><input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Case title" style={{ padding: 8, width: 300 }} />
    <button onClick={create} style={{ marginLeft: 8, background: '#1d4ed8', color: '#fff', border: 0, padding: '9px 18px', borderRadius: 8 }}>Open case</button></div>
    <ul>{rows.map((c: any) => (<li key={c.id}>#{c.id} {c.title} — {c.status} <button onClick={() => review(c.id, 'cleared')}>Clear</button> <button onClick={() => review(c.id, 'confirmed')}>Confirm</button></li>))}</ul></main>);
}
