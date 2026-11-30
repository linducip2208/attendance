import { useEffect, useState } from 'react';
const API = process.env.NEXT_PUBLIC_API || 'http://127.0.0.1:8080';
const page = { fontFamily: 'Inter,system-ui', background: '#f8fafc', minHeight: '100vh', padding: 32 };
function auth() { return { Authorization: `Bearer ${typeof window !== 'undefined' ? localStorage.getItem('ag_token') || '' : ''}` }; }
export default function Settings() {
  const [spec, setSpec] = useState<any>(null);
  const [sub, setSub] = useState<any>(null);
  const [subErr, setSubErr] = useState('');
  useEffect(() => { fetch(`${API}/api/v1/openapi.json`).then((r) => r.json()).then(setSpec); }, []);
  useEffect(() => {
    fetch(`${API}/api/v1/subscription`, { headers: auth() }).then(async (r) => {
      if (!r.ok) { setSubErr(r.status === 404 ? 'No active subscription for this tenant.' : 'Failed to load subscription.'); return; }
      setSub(await r.json());
    }).catch(() => setSubErr('Login required to view subscription.'));
  }, []);
  return (<main style={page}><a href="/">← Overview</a><h1>Settings & Subscription</h1>
    <h3>GPS accuracy threshold</h3><p>default 50m — via tenant_settings (MySQL).</p>
    <h3>Subscription</h3>
    {sub ? (<p>plan <b>{sub.plan}</b> · seats {sub.seats} · status {sub.status}{sub.current_period_end ? ` · period ends ${sub.current_period_end}` : ''}</p>)
      : (<p style={{ color: '#6b7280' }}>{subErr || 'Loading…'}</p>)}
    <p style={{ color: '#6b7280', fontSize: 13 }}>Billing is handled by an external provider (not integrated).</p>
    <h3>API surface (OpenAPI {spec?.info?.version})</h3>
    <pre style={{ background: '#fff', padding: 16, borderRadius: 8, maxWidth: 700, maxHeight: 400, overflow: 'auto' }}>{spec ? Object.keys(spec.paths).join('\n') : '…'}</pre></main>);
}
