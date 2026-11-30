import { useEffect, useState } from 'react';
const API = process.env.NEXT_PUBLIC_API || 'http://127.0.0.1:8080';
const page = { fontFamily: 'Inter,system-ui', background: '#f8fafc', minHeight: '100vh', padding: 32 };
export default function Geofences() {
  const [rows, setRows] = useState<any[]>([]);
  const [name, setName] = useState('HQ Jakarta');
  const [err, setErr] = useState('');
  async function load() {
    const t = localStorage.getItem('ag_token') || '';
    const r = await fetch(`${API}/api/v1/geofences`, { headers: { Authorization: `Bearer ${t}` } });
    const j = await r.json(); if (!r.ok) return setErr(j.error || 'failed');
    setRows(j.data || []);
  }
  useEffect(() => { load(); }, []);
  async function create() {
    const t = localStorage.getItem('ag_token') || '';
    const r = await fetch(`${API}/api/v1/geofences`, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${t}` }, body: JSON.stringify({ name, kind: 'circle', center_lat: -6.2, center_lon: 106.8, radius_m: 100 }) });
    if (r.ok) { setName(''); load(); }
  }
  return (<main style={page}><a href="/">← Overview</a><h1>Geofences</h1>
    {err && <p style={{ color: 'red' }}>{err} (login di /)</p>}
    <div><input value={name} onChange={(e) => setName(e.target.value)} placeholder="Nama lokasi" style={{ padding: 8, width: 260 }} />
    <button onClick={create} style={{ marginLeft: 8, background: '#1d4ed8', color: '#fff', border: 0, padding: '9px 18px', borderRadius: 8 }}>Tambah (circle 100m)</button></div>
    <ul>{rows.map((g: any) => (<li key={g.id}>{g.name} — {g.kind} (id {g.id})</li>))}</ul></main>);
}
