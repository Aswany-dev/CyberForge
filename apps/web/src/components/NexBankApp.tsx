import React, { useState } from 'react';
import { Building2, Lock, Unlock } from 'lucide-react';
import { useCyberForge } from '../context/CyberForgeContext';
import { api } from '../api';

export const NexBankApp: React.FC = () => {
  const { data, applyPayload, notify } = useCyberForge();
  const [tab, setTab] = useState<'portal' | 'transactions' | 'api' | 'staff' | 'headers'>('transactions');
  const [email, setEmail] = useState('nadia.mansour@nexbank.sim');
  const [password, setPassword] = useState('nexbank123');
  const [txQuery, setTxQuery] = useState('');
  const [accountId, setAccountId] = useState('1002');
  const [roleHeader, setRoleHeader] = useState('admin');
  const [txResult, setTxResult] = useState<Record<string, unknown> | null>(null);
  const [apiResult, setApiResult] = useState<Record<string, unknown> | null>(null);
  const [staffResult, setStaffResult] = useState<Record<string, unknown> | null>(null);
  const [authMsg, setAuthMsg] = useState('');

  if (!data) return null;
  const env = data.state.environments.nexbank;
  const user = data.state.webAppState.nexbankUser;
  const latestTraffic = data.state.capturedTraffic.find((t) => t.envId === 'nexbank');

  const call = async (action: string, payload: Record<string, string>) => {
    const res = await api.nexbankAction(action, payload);
    applyPayload(res);
    return res.result;
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%', background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)', borderRadius: 'var(--radius-md)', overflow: 'hidden' }}>
      {/* Simulated Browser Chrome */}
      <div className="row-between" style={{ padding: '8px 12px', background: 'var(--bg-elevated)', borderBottom: '1px solid var(--border-subtle)' }}>
        <div className="row" style={{ gap: 8 }}>
          <Building2 size={15} color="#4388ff" />
          <span className="mono" style={{ fontSize: '0.78rem', color: 'var(--text-primary)' }}>
            http://web.nexbank.sim/{tab}
          </span>
        </div>
        <div className="row" style={{ gap: 6 }}>
          <span className={`badge ${env.sqliPatched ? 'badge-accent' : 'badge-warning'}`}>
            {env.sqliPatched ? <Lock size={10} /> : <Unlock size={10} />}
            {env.sqliPatched ? 'SQLi Patched' : 'SQLi Open'}
          </span>
          <span className="badge badge-info">{env.difficulty}</span>
        </div>
      </div>

      <div className="tabs" style={{ padding: '0 8px', gap: 2 }}>
        <button className={`tab-btn ${tab === 'transactions' ? 'active' : ''}`} style={{ padding: '8px 10px', fontSize: '0.8rem' }} onClick={() => setTab('transactions')}>Transactions</button>
        <button className={`tab-btn ${tab === 'portal' ? 'active' : ''}`} style={{ padding: '8px 10px', fontSize: '0.8rem' }} onClick={() => setTab('portal')}>Login</button>
        <button className={`tab-btn ${tab === 'api' ? 'active' : ''}`} style={{ padding: '8px 10px', fontSize: '0.8rem' }} onClick={() => setTab('api')}>API</button>
        <button className={`tab-btn ${tab === 'staff' ? 'active' : ''}`} style={{ padding: '8px 10px', fontSize: '0.8rem' }} onClick={() => setTab('staff')}>Staff Portal</button>
        <button className={`tab-btn ${tab === 'headers' ? 'active' : ''}`} style={{ padding: '8px 10px', fontSize: '0.8rem' }} onClick={() => setTab('headers')}>Headers</button>
      </div>

      <div className="stack" style={{ flex: 1, overflowY: 'auto', padding: 14 }}>
        <div className="row-between card-elevated" style={{ padding: '10px 12px' }}>
          <div>
            <div style={{ fontWeight: 700, fontSize: '0.96rem' }}>NexBank Virtual Banking (Synthetic Training)</div>
            <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
              {user ? `Signed in: ${user.name} (${user.accountNumber})` : 'Public browsing mode — synthetic data only'}
            </div>
          </div>
          {user && (
            <button className="btn btn-sm" onClick={() => void call('logout', {})}>Sign out</button>
          )}
        </div>

        {tab === 'transactions' && (
          <div className="stack">
            <p style={{ fontSize: '0.82rem' }}>
              Search synthetic transactions. Try a normal merchant like <code>Coffee</code>, or test SQL injection logic with{' '}
              <code>&apos; OR &apos;1&apos;=&apos;1</code>.
            </p>
            <div className="row">
              <input
                className="input mono"
                value={txQuery}
                onChange={(e) => setTxQuery(e.target.value)}
                placeholder="Search merchant or test SQL payload..."
              />
              <button
                className="btn btn-primary"
                onClick={async () => {
                  const res = await call('search_transactions', { query: txQuery });
                  setTxResult(res);
                  if (res.sqliTriggered) notify('Simulated SQLi succeeded — CRITICAL alert raised in SOC!');
                }}
              >
                Search
              </button>
            </div>
            {txResult && (
              <div className="stack">
                <div className="code-block" style={{ fontSize: '0.76rem' }}>
                  SQL: {String(txResult.sqlExecuted ?? '')}
                </div>
                <div
                  className="card-elevated"
                  style={{
                    borderColor: txResult.sqliTriggered
                      ? 'rgba(255,83,100,0.5)'
                      : txResult.blockedByPatch
                      ? 'rgba(0,214,163,0.45)'
                      : undefined,
                    fontSize: '0.82rem',
                  }}
                >
                  {String(txResult.message ?? '')}
                </div>
                <div className="table-wrap">
                  <table className="table">
                    <thead>
                      <tr><th>Account</th><th>Merchant</th><th>Amount</th><th>Status</th></tr>
                    </thead>
                    <tbody>
                      {((txResult.rows as { id: string; accountNumber: string; merchant: string; amount: number; status: string }[]) ?? []).map((r) => (
                        <tr key={r.id}>
                          <td className="mono">{r.accountNumber}</td>
                          <td>{r.merchant}</td>
                          <td className="mono">${r.amount.toFixed(2)}</td>
                          <td><span className="badge badge-muted">{r.status}</span></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        )}

        {tab === 'portal' && (
          <div className="stack">
            <p style={{ fontSize: '0.82rem' }}>Demo customer: <code>nadia.mansour@nexbank.sim</code> / <code>nexbank123</code> (MFA: {env.mfaEnabled ? 'ON' : 'OFF'}).</p>
            <input className="input" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="Email" />
            <input className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="Password" />
            <button
              className="btn btn-primary"
              onClick={async () => {
                const r = await call('login', { email, password });
                setAuthMsg(String(r.message ?? ''));
              }}
            >
              Sign In to NexBank
            </button>
            {authMsg && <div className="card-elevated" style={{ fontSize: '0.83rem' }}>{authMsg}</div>}
          </div>
        )}

        {tab === 'api' && (
          <div className="stack">
            <div className="row">
              <input className="input mono" value={accountId} onChange={(e) => setAccountId(e.target.value)} placeholder="Account ID (1001–1004)" />
              <button className="btn btn-secondary" onClick={async () => setApiResult(await call('lookup_account', { id: accountId }))}>
                GET /api/v1/accounts/{accountId}
              </button>
            </div>
            <button className="btn" onClick={async () => setApiResult(await call('debug_endpoint', {}))}>
              Probe GET /api/dev/debug
            </button>
            {apiResult && (
              <div className="code-block" style={{ fontSize: '0.76rem' }}>
                HTTP {String(apiResult.status)} • Flags: {((apiResult.flags as string[]) ?? []).join(', ') || 'none'}
                {'\n\n'}
                {String(apiResult.body ?? '')}
              </div>
            )}
          </div>
        )}

        {tab === 'staff' && (
          <div className="stack">
            <p style={{ fontSize: '0.82rem' }}>
              Test weak client-side RBAC on <code>portal.nexbank.sim</code>. Toggle header value to observe how server-side authorization prevents spoofing.
            </p>
            <div className="row">
              <select className="select" value={roleHeader} onChange={(e) => setRoleHeader(e.target.value)}>
                <option value="customer">X-Simulated-Role: customer</option>
                <option value="admin">X-Simulated-Role: admin</option>
              </select>
              <button className="btn btn-secondary" onClick={async () => setStaffResult(await call('portal_view', { role: roleHeader }))}>
                Request Portal
              </button>
            </div>
            {staffResult && (
              <div className="card-elevated stack" style={{ fontSize: '0.82rem' }}>
                <div>{String(staffResult.warning ?? '')}</div>
                {((staffResult.employees as { name: string; role: string; hashAlgo: string; mfaEnabled: boolean }[]) ?? []).map((emp) => (
                  <div key={emp.name} className="row-between">
                    <span>{emp.name} ({emp.role})</span>
                    <span className="badge badge-warning">{emp.hashAlgo} | MFA: {emp.mfaEnabled ? 'ON' : 'OFF'}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {tab === 'headers' && (
          <div className="stack">
            <div className="grid-2" style={{ fontSize: '0.8rem' }}>
              {Object.entries(env.securityHeaders).map(([k, v]) => (
                <div key={k} className="row-between card-elevated" style={{ padding: '8px 10px' }}>
                  <span className="mono">{k}</span>
                  <span className={`badge ${v ? 'badge-accent' : 'badge-critical'}`}>{v ? 'Present' : 'Missing'}</span>
                </div>
              ))}
            </div>
            {latestTraffic ? (
              <div className="code-block" style={{ fontSize: '0.75rem' }}>
                Latest Captured: {latestTraffic.method} {latestTraffic.url} ({latestTraffic.status}){'\n'}
                {Object.entries(latestTraffic.responseHeaders).map(([k, v]) => `${k}: ${v}`).join('\n')}
              </div>
            ) : (
              <p style={{ fontSize: '0.8rem' }}>Perform any request in NexBank or run curl in Kali Terminal to inspect live HTTP headers.</p>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
