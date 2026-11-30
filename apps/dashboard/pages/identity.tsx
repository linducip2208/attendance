import { useEffect, useState } from 'react';
const API = process.env.NEXT_PUBLIC_API || 'http://127.0.0.1:8080';
const page = { fontFamily: 'Inter,system-ui', background: '#f8fafc', minHeight: '100vh', padding: 32 };
function auth() { return { 'Content-Type': 'application/json', Authorization: `Bearer ${localStorage.getItem('ag_token') || ''}` }; }
export default function Identity() {
  const [rows, setRows] = useState<any[]>([]);
  const [err, setErr] = useState('');
  async function load() {
    const r = await fetch(`${API}/api/v1/approvals`, { headers: auth() });
    const j = await r.json(); if (!r.ok) return setErr(j.error || 'needs HR/manager role');
    setRows(j.pending_identity_changes || []);
  }
  useEffect(() => { load(); }, []);
  async function review(id: number, approve: boolean) {
    const r = await fetch(`${API}/api/v1/identity-changes/${id}/review`, { method: 'POST', headers: auth(), body: JSON.stringify({ approve, note: `decided via dashboard: ${approve}` }) });
    if (!r.ok) setErr('review failed (HR only, pending only)');
    load();
  }
  return (<main style={page}><a href="/">← Overview</a><h1>Identity Change Review</h1>
    <p style={{ color: '#6b7280' }}>Employees request, HR approves. Approved changes write old+new values to the audit trail. Roles can never change here.</p>
    {err && <p style={{ color: 'red' }}>{err}</p>}
    <ul>{rows.map((c: any) => (<li key={c.id}>#{c.id} emp {c.employee_id}: {c.field_name} → “{c.new_value}” <button onClick={() => review(c.id, true)}>Approve</button> <button onClick={() => review(c.id, false)}>Reject</button></li>))}</ul>
    {rows.length === 0 && !err && <p style={{ color: '#6b7280' }}>No pending identity requests.</p>}</main>);
}
