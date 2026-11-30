import { useEffect, useState } from 'react';
const API = process.env.NEXT_PUBLIC_API || 'http://127.0.0.1:8080';
const page = { fontFamily: 'Inter,system-ui', background: '#f8fafc', minHeight: '100vh', padding: 32 };
function auth() { return { 'Content-Type': 'application/json', Authorization: `Bearer ${localStorage.getItem('ag_token') || ''}` }; }
export default function Corrections() {
  const [rows, setRows] = useState<any[]>([]);
  const [aid, setAid] = useState('');
  const [reason, setReason] = useState('Forgot to check out');
  async function load() {
    const r = await fetch(`${API}/api/v1/attendance/corrections`, { headers: auth() });
    const j = await r.json(); setRows(j.data || []);
  }
  useEffect(() => { load(); }, []);
  async function create() {
    await fetch(`${API}/api/v1/attendance/corrections`, { method: 'POST', headers: auth(), body: JSON.stringify({ attendance_id: aid, reason }) });
    setAid(''); load();
  }
  return (<main style={page}><a href="/">← Overview</a><h1>Attendance Corrections & Approvals</h1>
    <div><input value={aid} onChange={(e) => setAid(e.target.value)} placeholder="attendance_id" style={{ padding: 8, width: 300 }} />
    <input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="reason" style={{ padding: 8, width: 300, marginLeft: 8 }} />
    <button onClick={create} style={{ marginLeft: 8, background: '#1d4ed8', color: '#fff', border: 0, padding: '9px 18px', borderRadius: 8 }}>Request</button></div>
    <ul>{rows.map((c: any) => (<li key={c.id}>#{c.id} {c.attendance_id} — {c.status}: {c.reason}</li>))}</ul></main>);
}
