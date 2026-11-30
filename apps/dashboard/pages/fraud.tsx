import { useEffect, useState } from 'react';
const API = process.env.NEXT_PUBLIC_API || 'http://127.0.0.1:8080';
export default function Fraud() {
  const [cfg, setCfg] = useState<any>(null);
  useEffect(() => {
    const t = localStorage.getItem('ag_token') || '';
    fetch(`${API}/api/v1/fraud/events`, { headers: { Authorization: `Bearer ${t}` } }).then((r) => r.json()).then(setCfg);
  }, []);
  return (
    <main style={{ fontFamily: 'Inter,system-ui', background: '#f8fafc', minHeight: '100vh', padding: 32 }}>
      <a href="/">← Overview</a>
      <h1>Fraud Detection Center</h1>
      <p style={{ color: '#6b7280' }}>Risk scores are advisory — HR decision required. No auto-accusation.</p>
      <pre style={{ background: '#fff', padding: 16, borderRadius: 8, maxWidth: 700 }}>{JSON.stringify(cfg, null, 2)}</pre>
    </main>
  );
}
