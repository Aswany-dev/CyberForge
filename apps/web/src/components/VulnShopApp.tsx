import React, { useState } from 'react';
import { ShoppingBag } from 'lucide-react';
import { useCyberForge } from '../context/CyberForgeContext';
import { api } from '../api';

export const VulnShopApp: React.FC = () => {
  const { data, applyPayload, notify } = useCyberForge();
  const [tab, setTab] = useState<'shop' | 'login' | 'account'>('shop');
  const [query, setQuery] = useState('');
  const [searchRes, setSearchRes] = useState<Record<string, unknown> | null>(null);
  const [username, setUsername] = useState('guest_buyer');
  const [password, setPassword] = useState('shopper123');
  const [loginMsg, setLoginMsg] = useState('');
  const [reviewText, setReviewText] = useState('');
  const [reviewAlert, setReviewAlert] = useState<string | null>(null);
  const [emailInput, setEmailInput] = useState('new-email@vulnshop.sim');
  const [csrfMsg, setCsrfMsg] = useState('');
  const [userLookupId, setUserLookupId] = useState('2');
  const [idorRes, setIdorRes] = useState<string>('');

  if (!data) return null;
  const env = data.state.environments.vulnshop;
  const user = data.state.webAppState.vulnshopUser;
  const products = (searchRes?.products as typeof data.state.databases.vulnshop.products) ?? data.state.databases.vulnshop.products;

  const call = async (action: string, payload: Record<string, string>) => {
    const res = await api.vulnshopAction(action, payload);
    applyPayload(res);
    return res.result;
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%', background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)', borderRadius: 'var(--radius-md)', overflow: 'hidden' }}>
      <div className="row-between" style={{ padding: '8px 12px', background: 'var(--bg-elevated)', borderBottom: '1px solid var(--border-subtle)' }}>
        <div className="row" style={{ gap: 8 }}>
          <ShoppingBag size={15} color="#00d6a3" />
          <span className="mono" style={{ fontSize: '0.78rem' }}>http://app.vulnshop.sim/{tab}</span>
        </div>
        <div className="row" style={{ gap: 6 }}>
          <span className={`badge ${env.xssPatched ? 'badge-accent' : 'badge-warning'}`}>
            XSS {env.xssPatched ? 'Patched' : 'Open'}
          </span>
          <span className={`badge ${env.sqliPatched ? 'badge-accent' : 'badge-warning'}`}>
            SQLi {env.sqliPatched ? 'Patched' : 'Open'}
          </span>
        </div>
      </div>

      <div className="tabs" style={{ padding: '0 10px' }}>
        <button className={`tab-btn ${tab === 'shop' ? 'active' : ''}`} onClick={() => setTab('shop')}>Catalog & Search</button>
        <button className={`tab-btn ${tab === 'login' ? 'active' : ''}`} onClick={() => setTab('login')}>Login</button>
        <button className={`tab-btn ${tab === 'account' ? 'active' : ''}`} onClick={() => setTab('account')}>CSRF & IDOR</button>
      </div>

      <div className="stack" style={{ flex: 1, overflowY: 'auto', padding: 14 }}>
        {tab === 'shop' && (
          <>
            <div className="row">
              <input
                className="input mono"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search products, ' OR '1'='1, or <script>alert(1)</script>"
              />
              <button
                className="btn btn-primary"
                onClick={async () => {
                  const res = await call('search', { query });
                  setSearchRes(res);
                  if (res.sqliTriggered) notify('VulnShop SQLi demonstrated — alert raised in SOC!');
                  if (res.xssTriggered) notify('VulnShop Reflected XSS sandbox simulation triggered!');
                }}
              >
                Search
              </button>
            </div>

            {searchRes && (
              <div className="card-elevated stack" style={{ fontSize: '0.8rem' }}>
                <div>{String(searchRes.message ?? '')}</div>
                <code style={{ color: 'var(--accent-primary)', fontSize: '0.75rem' }}>{String(searchRes.sqlExecuted ?? '')}</code>
                {Boolean(searchRes.xssTriggered) && (
                  <div style={{ padding: '8px 10px', borderRadius: 6, background: 'var(--color-critical-dim)', border: '1px solid rgba(255,83,100,0.4)' }}>
                    <strong>Safe XSS Simulation:</strong> Raw HTML is never executed in CyberForge, but an unencoded page would run: <code className="mono">{query}</code>
                  </div>
                )}
                {Array.isArray(searchRes.usersLeaked) && (
                  <div className="code-block" style={{ fontSize: '0.73rem' }}>
                    Leaked Synthetic Users:{'\n'}
                    {JSON.stringify(searchRes.usersLeaked, null, 2)}
                  </div>
                )}
              </div>
            )}

            <div className="grid-2">
              {products.map((p) => (
                <div key={p.id} className="card-elevated stack" style={{ gap: 6, padding: 12 }}>
                  <div className="row-between">
                    <strong style={{ fontSize: '0.88rem' }}>{p.name}</strong>
                    <span className="mono" style={{ color: 'var(--accent-primary)' }}>${p.price.toFixed(2)}</span>
                  </div>
                  <div style={{ fontSize: '0.77rem', color: 'var(--text-secondary)' }}>{p.description}</div>
                </div>
              ))}
            </div>

            <div className="card-elevated stack" style={{ gap: 8 }}>
              <div style={{ fontWeight: 600, fontSize: '0.85rem' }}>Product Reviews (Stored XSS Demo)</div>
              <div className="row">
                <input className="input" value={reviewText} onChange={(e) => setReviewText(e.target.value)} placeholder="Write a review or test <script>alert(1)</script>" />
                <button
                  className="btn btn-secondary"
                  onClick={async () => {
                    const res = await call('add_review', { productId: '1', comment: reviewText });
                    setReviewAlert((res.sandboxAlert as string) || null);
                    setReviewText('');
                  }}
                >
                  Post
                </button>
              </div>
              {reviewAlert && <div className="badge badge-critical">{reviewAlert}</div>}
              {data.state.databases.vulnshop.reviews.slice(0, 3).map((r) => (
                <div key={r.id} style={{ fontSize: '0.8rem', borderTop: '1px solid var(--border-subtle)', paddingTop: 6 }}>
                  <strong>{r.author}:</strong> <span style={{ color: 'var(--text-secondary)' }}>{r.comment}</span>
                  {r.containsXss && <span className="badge badge-warning" style={{ marginLeft: 6 }}>XSS Flag</span>}
                </div>
              ))}
            </div>
          </>
        )}

        {tab === 'login' && (
          <div className="stack">
            <p style={{ fontSize: '0.82rem' }}>
              {user ? `Signed in as ${user.username} (${user.role})` : 'Demo shopper: guest_buyer / shopper123'}
            </p>
            <input className="input" value={username} onChange={(e) => setUsername(e.target.value)} placeholder="Username" />
            <input className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="Password" />
            <div className="row">
              <button className="btn btn-primary" onClick={async () => { const r = await call('login', { username, password }); setLoginMsg(String(r.message ?? '')); }}>
                Sign In
              </button>
              {user && <button className="btn" onClick={() => void call('logout', {})}>Sign Out</button>}
            </div>
            {loginMsg && <div className="card-elevated" style={{ fontSize: '0.82rem' }}>{loginMsg}</div>}
          </div>
        )}

        {tab === 'account' && (
          <div className="stack">
            <div className="card-elevated stack">
              <div style={{ fontWeight: 600, fontSize: '0.86rem' }}>Email Update (CSRF Demo)</div>
              <input className="input" value={emailInput} onChange={(e) => setEmailInput(e.target.value)} />
              <button
                className="btn btn-secondary"
                onClick={async () => {
                  const res = await call('update_email', { email: emailInput });
                  setCsrfMsg(String(res.message ?? ''));
                }}
              >
                Submit Without CSRF Token
              </button>
              {csrfMsg && <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>{csrfMsg}</div>}
            </div>

            <div className="card-elevated stack">
              <div style={{ fontWeight: 600, fontSize: '0.86rem' }}>User Profile API (IDOR Demo)</div>
              <div className="row">
                <input className="input mono" value={userLookupId} onChange={(e) => setUserLookupId(e.target.value)} />
                <button
                  className="btn btn-secondary"
                  onClick={async () => {
                    const res = await call('lookup_user', { id: userLookupId });
                    setIdorRes(`HTTP ${res.status}\n${res.body}`);
                  }}
                >
                  GET /api/users/{userLookupId}
                </button>
              </div>
              {idorRes && <div className="code-block" style={{ fontSize: '0.75rem' }}>{idorRes}</div>}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
