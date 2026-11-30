import { useEffect, useState } from 'react';
const API = process.env.NEXT_PUBLIC_API || 'http://127.0.0.1:8080';
const page = { fontFamily: 'Inter,system-ui', background: '#f8fafc', minHeight: '100vh', padding: 32 };
export default function Settings() {
  const [spec, setSpec] = useState<any>(null);
  useEffect(() => { fetch(`${API}/api/v1/openapi.json`).then((r) => r.json()).then(setSpec); }, []);
  return (<main style={page}><a href="/">← Overview</a><h1>Settings & Subscription</h1>
    <h3>GPS accuracy threshold</h3><p>default 50m — via tenant_settings (MySQL).</p>
    <h3>Subscription</h3><p>plan pro · seats 50 · period via subscriptions table.</p>
    <h3>API surface (OpenAPI {spec?.info?.version})</h3>
    <pre style={{ background: '#fff', padding: 16, borderRadius: 8, maxWidth: 700, maxHeight: 400, overflow: 'auto' }}>{spec ? Object.keys(spec.paths).join('\n') : '…'}</pre></main>);
}
