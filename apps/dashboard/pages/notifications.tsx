import { useEffect, useState } from 'react';
const API = process.env.NEXT_PUBLIC_API || 'http://127.0.0.1:8080';
const page = { fontFamily: 'Inter,system-ui', background: '#f8fafc', minHeight: '100vh', padding: 32 };
function auth() { return { 'Content-Type': 'application/json', Authorization: `Bearer ${localStorage.getItem('ag_token') || ''}` }; }
export default function Notifications() {
  const [rows, setRows] = useState<any[]>([]);
  const [err, setErr] = useState('');
  async function load() {
    const r = await fetch(`${API}/api/v1/notifications`, { headers: auth() });
    const j = await r.json(); if (!r.ok) return setErr(j.error || 'failed');
    setRows(j.data || []);
  }
  useEffect(() => { load(); }, []);
  async function markRead(id: number) {
    await fetch(`${API}/api/v1/notifications/${id}/read`, { method: 'POST', headers: auth() });
    load();
  }
  const unread = rows.filter((n: any) => !n.read_at).length;
  return (<main style={page}><a href="/">← Overview</a><h1>Notifications {unread > 0 && <span style={{ background: '#dc2626', color: '#fff', borderRadius: 12, padding: '2px 10px', fontSize: 14 }}>{unread} new</span>}</h1>
    {err && <p style={{ color: 'red' }}>{err} (login di /)</p>}
    <ul>{rows.map((n: any) => (<li key={n.id} style={{ opacity: n.read_at ? 0.6 : 1 }}>#{n.id} <b>{n.title}</b> — {n.body || ''} {!n.read_at && <button onClick={() => markRead(n.id)}>Mark read</button>}</li>))}</ul>
    {rows.length === 0 && !err && <p style={{ color: '#6b7280' }}>No notifications.</p>}</main>);
}
