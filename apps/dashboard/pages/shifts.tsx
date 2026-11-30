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
    <div><input value={name} onChange={(e: any) => setName(e.target.value)} placeholder="Name" style={{ padding: 8, width: 260 }} />
    <button onClick={create} style={{ marginLeft: 8, background: '#1d4ed8', color: '#fff', border: 0, padding: '9px 18px', borderRadius: 8 }}>Create</button></div>
    <ul>{rows.map((r: any) => (<li key={r.id}>#{r.id} {r.name || JSON.stringify(r)}</li>))}</ul></main>);
}
export default function Shifts() {
  const [empId, setEmpId] = useState('');
  const [shiftId, setShiftId] = useState('');
  const [day, setDay] = useState(new Date().toISOString().slice(0, 10));
  const [msg, setMsg] = useState('');
  async function assign() {
    setMsg('');
    const r = await fetch(`${API}/api/v1/shifts/assign`, { method: 'POST', headers: auth(), body: JSON.stringify({ employee_id: Number(empId), shift_id: Number(shiftId), work_date: day }) });
    const j = await r.json();
    setMsg(r.ok ? `Assigned (id ${j.id})` : `Failed: ${j.error || r.status} (same employee+date twice is blocked)`);
  }
  return (<>
    <Crud title="Shifts" path="shifts" hint="Shift definitions feed the rule engine (grace period, overnight)." />
    <div style={{ ...page, paddingTop: 0 }}>
      <h2>Assign shift to employee</h2>
      {msg && <p>{msg}</p>}
      <div>
        <input value={empId} onChange={(e: any) => setEmpId(e.target.value)} placeholder="Employee ID" style={{ padding: 8, width: 130 }} />
        <input value={shiftId} onChange={(e: any) => setShiftId(e.target.value)} placeholder="Shift ID (# above)" style={{ padding: 8, width: 150, marginLeft: 8 }} />
        <input value={day} onChange={(e: any) => setDay(e.target.value)} placeholder="YYYY-MM-DD" style={{ padding: 8, width: 140, marginLeft: 8 }} />
        <button onClick={assign} style={{ marginLeft: 8, background: '#1d4ed8', color: '#fff', border: 0, padding: '9px 18px', borderRadius: 8 }}>Assign</button>
      </div>
    </div>
  </>);
}
