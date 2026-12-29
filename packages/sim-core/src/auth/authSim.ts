import { SimulationState } from '../types.js';
import { emitSocEvent, pushAttackStage } from '../events/eventEngine.js';
import { discoverVulnerability } from '../vulnerabilities/vulnEngine.js';
import { looksLikeSqli } from '../database/sqlSim.js';

export function simulateNexBankLogin(
  state: SimulationState,
  email: string,
  password: string,
  sourceIp = '10.88.0.5'
): { ok: boolean; user?: SimulationState['webAppState']['nexbankUser']; message: string; mfaPrompt?: boolean } {
  const env = state.environments.nexbank;
  const cleanEmail = email.trim().toLowerCase();

  // Synthetic training credentials
  const validMap: Record<string, string> = {
    'nadia.mansour@nexbank.sim': 'nexbank123',
    'tariq.hassan@nexbank.sim': 'welcome1',
    'elena.vance@nexbank.sim': 'letmein',
    'omar.khalil@nexbank.sim': 'K9#vQ2!mLp8$tR4z',
  };

  if (looksLikeSqli(cleanEmail) && !env.sqliPatched) {
    discoverVulnerability(state, 'nb-v-sqli');
    const c = state.databases.nexbank.customers[0];
    state.webAppState.nexbankUser = {
      id: c.id,
      name: c.name,
      email: c.email,
      role: c.role,
      accountNumber: c.accountNumber,
    };
    emitSocEvent(state, {
      envId: 'nexbank',
      sourceIp,
      destIp: '10.88.0.25',
      destPort: 8443,
      protocol: 'HTTP/AUTH',
      hostId: 'nb-auth',
      category: 'auth',
      eventType: 'SQL_INJECTION_SUCCESS',
      severity: 'critical',
      summary: 'NexBank login bypassed via simulated SQL injection',
      rawLog: `auth_bypass user_input="${cleanEmail}" matched_account=${c.accountNumber}`,
      suspicious: true,
    });
    return {
      ok: true,
      user: state.webAppState.nexbankUser,
      message: `Simulated SQLi authentication bypass logged you into synthetic account ${c.accountNumber} (${c.name}). Patch SQLi to block this!`,
    };
  }

  const matched = state.databases.nexbank.customers.find((c) => c.email.toLowerCase() === cleanEmail);
  if (matched && validMap[cleanEmail] === password) {
    state.webAppState.nexbankUser = {
      id: matched.id,
      name: matched.name,
      email: matched.email,
      role: matched.role,
      accountNumber: matched.accountNumber,
    };
    emitSocEvent(state, {
      envId: 'nexbank',
      sourceIp,
      destIp: '10.88.0.25',
      destPort: 8443,
      protocol: 'HTTPS',
      hostId: 'nb-auth',
      category: 'auth',
      eventType: 'AUTH_SUCCESS',
      severity: 'info',
      summary: `NexBank synthetic login succeeded for ${matched.email}`,
      rawLog: `auth_ok account=${matched.accountNumber} mfa=${env.mfaEnabled || matched.mfaEnabled}`,
      suspicious: false,
    });
    return {
      ok: true,
      user: state.webAppState.nexbankUser,
      mfaPrompt: env.mfaEnabled || matched.mfaEnabled,
      message:
        env.mfaEnabled || matched.mfaEnabled
          ? `Signed in as ${matched.name} (MFA verification enforced).`
          : `Signed in as ${matched.name}. Warning: MFA is currently disabled for this synthetic account.`,
    };
  }

  emitSocEvent(state, {
    envId: 'nexbank',
    sourceIp,
    destIp: '10.88.0.25',
    destPort: 8443,
    protocol: 'HTTPS',
    hostId: 'nb-auth',
    category: 'auth',
    eventType: 'AUTH_FAILURE',
    severity: 'medium',
    summary: `Failed NexBank login for ${cleanEmail || '(empty)'}`,
    rawLog: `auth_fail email="${cleanEmail}" src=${sourceIp}`,
    suspicious: true,
  });
  return {
    ok: false,
    message: 'Invalid synthetic credentials. Try demo account nadia.mansour@nexbank.sim / nexbank123.',
  };
}

export function simulateVulnShopLogin(
  state: SimulationState,
  username: string,
  password: string,
  sourceIp = '10.55.0.5'
): { ok: boolean; user?: SimulationState['webAppState']['vulnshopUser']; message: string } {
  const env = state.environments.vulnshop;
  if (looksLikeSqli(username) && !env.sqliPatched) {
    discoverVulnerability(state, 'vs-v-sqli');
    const admin = state.databases.vulnshop.users[2];
    state.webAppState.vulnshopUser = {
      id: admin.id,
      username: admin.username,
      email: admin.email,
      role: admin.role,
    };
    emitSocEvent(state, {
      envId: 'vulnshop',
      sourceIp,
      destIp: '10.55.0.10',
      destPort: 80,
      protocol: 'HTTP/AUTH',
      hostId: 'vs-app',
      category: 'auth',
      eventType: 'SQL_INJECTION_SUCCESS',
      severity: 'critical',
      summary: 'VulnShop admin login bypassed via SQL injection',
      rawLog: `vulnshop_sqli_login user="${username}" bypassed_to=admin_store`,
      suspicious: true,
    });
    pushAttackStage(
      state,
      'vulnshop',
      'auth_db',
      'Login Bypass via SQLi',
      `username=${username}`,
      'app.vulnshop.sim',
      'Injected tautology forced SQL login query to return the first/admin user row.',
      'Critical SQL_INJECTION_SUCCESS event logged.',
      'Use prepared statements and compare salted password hashes server-side.',
      'critical'
    );
    return {
      ok: true,
      user: state.webAppState.vulnshopUser,
      message: 'SQLi login bypass succeeded — authenticated as synthetic admin_store!',
    };
  }

  const creds: Record<string, string> = {
    guest_buyer: 'shopper123',
    'sara.mod': 'modpass2025',
    admin_store: 'admin123',
  };
  const found = state.databases.vulnshop.users.find((u) => u.username === username.trim());
  if (found && creds[found.username] === password) {
    state.webAppState.vulnshopUser = {
      id: found.id,
      username: found.username,
      email: found.email,
      role: found.role,
    };
    return { ok: true, user: state.webAppState.vulnshopUser, message: `Signed in as ${found.username} (${found.role}).` };
  }

  emitSocEvent(state, {
    envId: 'vulnshop',
    sourceIp,
    destIp: '10.55.0.10',
    destPort: 80,
    protocol: 'HTTP',
    hostId: 'vs-app',
    category: 'auth',
    eventType: 'AUTH_FAILURE',
    severity: 'medium',
    summary: `Failed VulnShop login for ${username || '(empty)'}`,
    rawLog: `vulnshop_auth_fail user="${username}" src=${sourceIp}`,
    suspicious: true,
  });
  return { ok: false, message: 'Invalid credentials. Demo shopper: guest_buyer / shopper123.' };
}
