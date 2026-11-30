import { useEffect, useState } from 'react';

const API = process.env.NEXT_PUBLIC_API || 'http://127.0.0.1:8080';

function Card({ title, value }: { title: string; value: string }) {
  return (
    <div style={{ background: '#fff', border: '1px solid #e5e7eb', borderRadius: 12, padding: 20, minWidth: 180 }}>
      <div style={{ color: '#6b7280', fontSize: 13 }}>{title}</div>
      <div style={{ color: '#111827', fontSize: 28, fontWeight: 700 }}>{value}</div>
    </div>
  );
}

export default function Home() {
  const [token, setToken] = useState('');
  const [email, setEmail] = useState('owner@acme.id');
  const [data, setData] = useState<any>(null);
  const [err, setErr] = useState('');

  async function login() {
    setErr('');
    const r = await fetch(`${API}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password: 'password123' }),
    });
    const j = await r.json();
    if (!r.ok) return setErr(j.error || 'login failed');
    setToken(j.access_token);
    localStorage.setItem('ag_token', j.access_token);
  }

  async function load() {
    const t = token || localStorage.getItem('ag_token') || '';
    const r = await fetch(`${API}/api/v1/monitoring/overview`, { headers: { Authorization: `Bearer ${t}` } });
    const j = await r.json();
    setData(j);
  }

  useEffect(() => { setToken(localStorage.getItem('ag_token') || ''); }, []);

  return (
    <main style={{ fontFamily: 'Inter,system-ui', background: '#f8fafc', minHeight: '100vh', margin: 0 }}>
      <header style={{ background: '#1d4ed8', color: '#fff', padding: '16px 32px', display: 'flex', justifyContent: 'space-between' }}>
        <b>Attendance Guard — Company Overview</b>
        <span style={{ opacity: 0.8 }}>Online-only SaaS · WIB default</span>
      </header>
      <div style={{ padding: 32, maxWidth: 1000, margin: '0 auto' }}>
        <nav style={{ display: 'flex', gap: 12, marginBottom: 20, flexWrap: 'wrap' }}>
          {['attendance', 'employees', 'monitoring', 'devices', 'branches', 'geofences', 'shifts', 'departments', 'schedules', 'rules', 'investigations', 'corrections', 'identity', 'phone', 'fraud', 'reports', 'notifications', 'audit', 'settings'].map((p) => (
            <a key={p} href={`/${p}`} style={{ background: '#fff', border: '1px solid #e5e7eb', borderRadius: 8, padding: '8px 14px', textDecoration: 'none', color: '#1d4ed8' }}>{p}</a>
          ))}
        </nav>
        {!token ? (
          <div style={{ background: '#fff', padding: 24, borderRadius: 12, border: '1px solid #e5e7eb' }}>
            <h3>Sign in</h3>
            <input value={email} onChange={(e) => setEmail(e.target.value)} style={{ padding: 8, width: 280 }} />
            <button onClick={login} style={{ marginLeft: 8, background: '#1d4ed8', color: '#fff', border: 0, padding: '9px 18px', borderRadius: 8 }}>Login</button>
            {err && <p style={{ color: '#dc2626' }}>{err}</p>}
            <p style={{ color: '#6b7280' }}>Use your provisioned account. First install: set BOOTSTRAP_* in the backend .env, then change the password after login.</p>
          </div>
        ) : (
          <>
            <button onClick={load} style={{ background: '#1d4ed8', color: '#fff', border: 0, padding: '9px 18px', borderRadius: 8 }}>Refresh monitoring</button>
            {data && (
              <div style={{ display: 'flex', gap: 16, marginTop: 20 }}>
                <Card title="Present today" value={String(data.present_today ?? 0)} />
                <Card title="Total records" value={String(data.total_records ?? 0)} />
                <Card title="Suspicious" value={String(data.suspicious ?? 0)} />
              </div>
            )}
          </>
        )}
      </div>
    </main>
  );
}
