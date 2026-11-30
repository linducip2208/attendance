import { useEffect, useState } from 'react';
const API = process.env.NEXT_PUBLIC_API || 'http://127.0.0.1:8080';
const page = { fontFamily: 'Inter,system-ui', background: '#f8fafc', minHeight: '100vh', padding: 32 };
function auth() { return { 'Content-Type': 'application/json', Authorization: `Bearer ${localStorage.getItem('ag_token') || ''}` }; }
export default function Phone() {
  const [me, setMe] = useState<any>(null);
  const [phone, setPhone] = useState('');
  const [code, setCode] = useState('');
  const [reqId, setReqId] = useState<number | null>(null);
  const [msg, setMsg] = useState('');
  useEffect(() => {
    fetch(`${API}/api/v1/employees`, { headers: auth() }).then(async (r) => {
      const j = await r.json(); if (r.ok && j.data && j.data[0]) setMe(j.data[0]);
    });
  }, []);
  async function request() {
    setMsg('');
    const r = await fetch(`${API}/api/v1/employees/${me?.id ?? 0}/phone/request`, { method: 'POST', headers: auth(), body: JSON.stringify({ new_phone: phone }) });
    const j = await r.json();
    if (!r.ok) { setMsg(`Gagal: ${j.error}`); return; }
    setReqId(j.request_id);
    setMsg(j.debug_code ? `OTP (dev): ${j.debug_code}` : 'OTP terkirim via SMS (atau minta kode ke HR pada mode dev). Masukkan kode di bawah.');
  }
  async function verify() {
    if (!reqId) return;
    const r = await fetch(`${API}/api/v1/employees/phone/verify`, { method: 'POST', headers: auth(), body: JSON.stringify({ request_id: reqId, code }) });
    const j = await r.json();
    setMsg(r.ok ? 'Nomor HP berhasil diganti.' : `Gagal: ${j.error}`);
    if (r.ok) { setReqId(null); setCode(''); }
  }
  return (<main style={page}><a href="/">← Overview</a><h1>Ganti Nomor HP</h1>
    <p style={{ color: '#6b7280' }}>Terverifikasi via OTP sekali pakai (kedaluwarsa 10 menit, maks 5x salah). Perubahan tercatat di audit.</p>
    <div><input value={phone} onChange={(e: any) => setPhone(e.target.value)} placeholder="Nomor baru, cth +628123456789" style={{ padding: 8, width: 280 }} />
    <button onClick={request} style={{ marginLeft: 8, background: '#1d4ed8', color: '#fff', border: 0, padding: '9px 18px', borderRadius: 8 }}>Minta OTP</button></div>
    {reqId !== null && (<div style={{ marginTop: 12 }}><input value={code} onChange={(e: any) => setCode(e.target.value)} placeholder="6-digit OTP" style={{ padding: 8, width: 140 }} />
    <button onClick={verify} style={{ marginLeft: 8, background: '#047857', color: '#fff', border: 0, padding: '9px 18px', borderRadius: 8 }}>Verifikasi</button></div>)}
    {msg && <p style={{ color: msg.startsWith('Gagal') ? 'red' : 'green' }}>{msg}</p>}</main>);
}
