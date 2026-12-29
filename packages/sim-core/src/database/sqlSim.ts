import { SimulationState, SyntheticCustomer, SyntheticProduct, SyntheticReview, SyntheticShopUser, SyntheticTransaction } from '../types.js';
import { md5Hex, sha256Hex } from '../utils/hash.js';
import { emitSocEvent, pushAttackStage } from '../events/eventEngine.js';
import { discoverVulnerability } from '../vulnerabilities/vulnEngine.js';

export function createSeedDatabases(): SimulationState['databases'] {
  const customers: SyntheticCustomer[] = [
    {
      id: '1001',
      name: 'Nadia Mansour',
      email: 'nadia.mansour@nexbank.sim',
      accountNumber: 'SYN-NB-1001',
      tier: 'Premier',
      balance: 24850.4,
      passwordHash: md5Hex('nexbank123'),
      hashAlgo: 'MD5',
      mfaEnabled: false,
      role: 'customer',
      lastLogin: '2026-12-28T07:55:00.000Z',
    },
    {
      id: '1002',
      name: 'Tariq Hassan',
      email: 'tariq.hassan@nexbank.sim',
      accountNumber: 'SYN-NB-1002',
      tier: 'Business',
      balance: 118420.0,
      passwordHash: md5Hex('welcome1'),
      hashAlgo: 'MD5',
      mfaEnabled: false,
      role: 'customer',
      lastLogin: '2026-12-27T19:22:00.000Z',
    },
    {
      id: '1003',
      name: 'Elena Vance',
      email: 'elena.vance@nexbank.sim',
      accountNumber: 'SYN-NB-1003',
      tier: 'Standard',
      balance: 6412.75,
      passwordHash: md5Hex('letmein'),
      hashAlgo: 'MD5',
      mfaEnabled: false,
      role: 'employee',
      lastLogin: '2026-12-28T08:10:00.000Z',
    },
    {
      id: '1004',
      name: 'Omar Khalil',
      email: 'omar.khalil@nexbank.sim',
      accountNumber: 'SYN-NB-1004',
      tier: 'Premier',
      balance: 54900.15,
      passwordHash: sha256Hex('K9#vQ2!mLp8$tR4z'),
      hashAlgo: 'SHA256',
      mfaEnabled: true,
      role: 'admin',
      lastLogin: '2026-12-28T08:01:00.000Z',
    },
  ];

  const transactions: SyntheticTransaction[] = [
    { id: 'tx-501', accountNumber: 'SYN-NB-1001', merchant: 'Cairo Coffee Roasters (Sim)', category: 'Dining', amount: 18.5, direction: 'debit', status: 'completed', date: '2026-12-27', reference: 'REF-88410' },
    { id: 'tx-502', accountNumber: 'SYN-NB-1001', merchant: 'Meridian Payroll Deposit (Sim)', category: 'Income', amount: 4200.0, direction: 'credit', status: 'completed', date: '2026-12-25', reference: 'REF-88312' },
    { id: 'tx-503', accountNumber: 'SYN-NB-1001', merchant: 'CloudLab Hosting (Sim)', category: 'Software', amount: 49.0, direction: 'debit', status: 'completed', date: '2026-12-22', reference: 'REF-88205' },
    { id: 'tx-504', accountNumber: 'SYN-NB-1002', merchant: 'Atlas Logistics Wire (Sim)', category: 'Commercial', amount: 14500.0, direction: 'debit', status: 'flagged', date: '2026-12-28', reference: 'REF-88901' },
    { id: 'tx-505', accountNumber: 'SYN-NB-1002', merchant: 'Horizon Trade Settlement (Sim)', category: 'Income', amount: 28000.0, direction: 'credit', status: 'completed', date: '2026-12-24', reference: 'REF-88299' },
    { id: 'tx-506', accountNumber: 'SYN-NB-1003', merchant: 'Metro Rail Pass (Sim)', category: 'Transit', amount: 65.0, direction: 'debit', status: 'completed', date: '2026-12-26', reference: 'REF-88355' },
    { id: 'tx-507', accountNumber: 'SYN-NB-1004', merchant: 'CyberForge Security Audit Retainer (Sim)', category: 'Compliance', amount: 9200.0, direction: 'debit', status: 'pending', date: '2026-12-28', reference: 'REF-88950' },
  ];

  const auditLogs = [
    { id: 'aud-1', timestamp: '2026-12-28T07:55:00.000Z', actor: 'nadia.mansour', action: 'LOGIN', detail: 'Authenticated via password (MFA not enabled)' },
    { id: 'aud-2', timestamp: '2026-12-28T08:05:12.000Z', actor: 'api-gateway', action: 'DEV_ROUTE_ACTIVE', detail: '/api/dev/debug responded 200 OK (misconfiguration)' },
    { id: 'aud-3', timestamp: '2026-12-28T08:08:40.000Z', actor: 'tx-service', action: 'FLAGGED_TX', detail: 'TX tx-504 marked for routine compliance review' },
  ];

  const users: SyntheticShopUser[] = [
    { id: 1, username: 'guest_buyer', email: 'buyer@vulnshop.sim', role: 'shopper', passwordHash: md5Hex('shopper123'), membership: 'Standard' },
    { id: 2, username: 'sara.mod', email: 'sara.mod@vulnshop.sim', role: 'moderator', passwordHash: md5Hex('modpass2025'), membership: 'Staff' },
    { id: 3, username: 'admin_store', email: 'admin@vulnshop.sim', role: 'admin', passwordHash: md5Hex('admin123'), membership: 'Administrator' },
  ];

  const products: SyntheticProduct[] = [
    { id: 1, sku: 'CF-101', name: 'Encrypted USB Key (Sim)', category: 'Hardware', price: 49.99, stock: 24, description: 'Fictional hardware security token for FIDO2 education.' },
    { id: 2, sku: 'CF-102', name: 'Hardened Field Jacket', category: 'Apparel', price: 119.0, stock: 12, description: 'Utility jacket with RF-shielded pocket demonstration.' },
    { id: 3, sku: 'CF-103', name: 'Packet Analysis Handbook', category: 'Books', price: 38.5, stock: 45, description: 'Structured reference on TCP/IP headers and Wireshark filters.' },
    { id: 4, sku: 'CF-104', name: 'HomeLab Firewall Appliance', category: 'Networking', price: 199.0, stock: 7, description: 'Simulated compact gateway supporting VLAN segmentation.' },
  ];

  const reviews: SyntheticReview[] = [
    { id: 1, productId: 1, author: 'guest_buyer', rating: 5, comment: 'Great training demo for learning MFA concepts.', createdAt: '2026-12-20T12:00:00.000Z' },
    { id: 2, productId: 3, author: 'sara.mod', rating: 4, comment: 'Clear TCP handshake diagrams.', createdAt: '2026-12-22T15:30:00.000Z' },
  ];

  const orders = [
    { id: 'ORD-701', userId: 1, item: 'Packet Analysis Handbook', total: 38.5, status: 'Shipped' },
    { id: 'ORD-702', userId: 2, item: 'Encrypted USB Key (Sim)', total: 49.99, status: 'Processing' },
  ];

  const employees = [
    { id: 1, name: 'Alice Morgan', dept: 'Finance', role: 'Analyst', email: 'alice.morgan@meridian.sim', cleared: true },
    { id: 2, name: 'Bob Chen', dept: 'Engineering', role: 'Developer', email: 'bob.chen@meridian.sim', cleared: true },
    { id: 3, name: 'Priya Nair', dept: 'Security', role: 'SOC Lead', email: 'priya.nair@meridian.sim', cleared: true },
    { id: 4, name: 'David Ross', dept: 'IT Ops', role: 'Backup Admin', email: 'david.ross@meridian.sim', cleared: false },
  ];

  const assets = [
    { id: 'AST-01', host: 'web01.meridian.sim', owner: 'Engineering', classification: 'Internal' },
    { id: 'AST-02', host: 'files01.meridian.sim', owner: 'IT Ops', classification: 'Confidential' },
    { id: 'AST-03', host: 'db01.meridian.sim', owner: 'Data Team', classification: 'Restricted' },
  ];

  return {
    nexbank: { customers, transactions, auditLogs },
    vulnshop: { users, products, reviews, orders },
    corporate: { employees, assets },
  };
}

export function looksLikeSqli(input: string): boolean {
  const s = input.toLowerCase();
  return (
    /('\s*or\s*'?\d*'?\s*=\s*'?\d*)/.test(s) ||
    /(\bor\b\s+1\s*=\s*1)/.test(s) ||
    /union\s+select/.test(s) ||
    /--\s*$/.test(s) ||
    /;\s*drop\s+table/.test(s) ||
    /'\s*or\s*true/.test(s) ||
    (s.includes("'") && (s.includes(' or ') || s.includes('select ')))
  );
}

export function queryNexBankTransactions(
  state: SimulationState,
  searchQuery: string,
  accountNumber: string,
  sourceIp = '10.88.0.5'
): {
  rows: SyntheticTransaction[];
  sqlExecuted: string;
  sqliTriggered: boolean;
  blockedByPatch: boolean;
  message: string;
} {
  const env = state.environments.nexbank;
  const q = searchQuery.trim();
  const isSqli = looksLikeSqli(q);

  if (isSqli && !env.sqliPatched) {
    const sqlExecuted = `SELECT * FROM transactions WHERE account = '${accountNumber}' AND merchant LIKE '%${q}%'`;
    state.webAppState.lastSqlQuery = sqlExecuted;
    discoverVulnerability(state, 'nb-v-sqli');
    emitSocEvent(state, {
      envId: 'nexbank',
      sourceIp,
      destIp: '10.88.0.35',
      destPort: 5432,
      protocol: 'HTTP/SQL',
      hostId: 'nb-web',
      category: 'database',
      eventType: 'SQL_INJECTION_SUCCESS',
      severity: 'critical',
      summary: `SQL injection leaked all ${state.databases.nexbank.transactions.length} synthetic transactions`,
      rawLog: `sqli_alert host=web.nexbank.sim query="${sqlExecuted}" rows_returned=${state.databases.nexbank.transactions.length}`,
      suspicious: true,
    });
    pushAttackStage(
      state,
      'nexbank',
      'auth_db',
      'SQL Injection Data Exposure (Synthetic)',
      `Search: ${q}`,
      'db-tx.nexbank.sim',
      'Raw string interpolation allowed the injected OR/UNION logic to alter the SQL WHERE clause.',
      `CRITICAL SQL_INJECTION_SUCCESS logged in SIEM; ${state.databases.nexbank.transactions.length} synthetic rows returned.`,
      'Replace string concatenation with parameterized queries (prepared statements) and least-privilege DB users.',
      'critical'
    );
    return {
      rows: state.databases.nexbank.transactions,
      sqlExecuted,
      sqliTriggered: true,
      blockedByPatch: false,
      message: 'Simulated SQL injection succeeded: cross-account synthetic transactions returned because input was not parameterized.',
    };
  }

  if (isSqli && env.sqliPatched) {
    const sqlExecuted = 'SELECT * FROM transactions WHERE account = $1 AND merchant ILIKE $2  -- params: [$1="' + accountNumber + '", $2="%' + q + '%"]';
    state.webAppState.lastSqlQuery = sqlExecuted;
    emitSocEvent(state, {
      envId: 'nexbank',
      sourceIp,
      destIp: '10.88.0.10',
      destPort: 443,
      protocol: 'HTTP/SQL',
      hostId: 'nb-web',
      category: 'database',
      eventType: 'SQL_INJECTION_ATTEMPT',
      severity: 'medium',
      summary: 'SQL injection payload safely neutralized by parameterized query',
      rawLog: `sqli_blocked host=web.nexbank.sim payload="${q}" control=prepared_statement`,
      suspicious: true,
    });
    pushAttackStage(
      state,
      'nexbank',
      'soc_detection',
      'SQL Injection Neutralized',
      `Search: ${q}`,
      'web.nexbank.sim',
      'Prepared statements bound the input as literal text, preventing query alteration.',
      'Attempt logged in SIEM with zero cross-account data returned.',
      'Parameterized queries plus SIEM alerting provide defense in depth.',
      'medium',
      true
    );
    return {
      rows: [],
      sqlExecuted,
      sqliTriggered: false,
      blockedByPatch: true,
      message: 'Blocked safely! Parameterized queries treated your input as literal search text with zero data exposure.',
    };
  }

  const sqlExecuted = env.sqliPatched
    ? `SELECT * FROM transactions WHERE account = $1 AND merchant ILIKE $2  -- safe`
    : `SELECT * FROM transactions WHERE account = '${accountNumber}' AND merchant LIKE '%${q}%'`;
  state.webAppState.lastSqlQuery = sqlExecuted;

  const rows = state.databases.nexbank.transactions.filter(
    (t) =>
      t.accountNumber === accountNumber &&
      (!q || t.merchant.toLowerCase().includes(q.toLowerCase()) || t.category.toLowerCase().includes(q.toLowerCase()))
  );
  return { rows, sqlExecuted, sqliTriggered: false, blockedByPatch: false, message: `Returned ${rows.length} synthetic record(s).` };
}

export function searchVulnShopProducts(
  state: SimulationState,
  query: string,
  sourceIp = '10.55.0.5'
): {
  products: SyntheticProduct[];
  usersLeaked?: SyntheticShopUser[];
  sqlExecuted: string;
  sqliTriggered: boolean;
  xssTriggered: boolean;
  blockedByPatch: boolean;
  message: string;
} {
  const env = state.environments.vulnshop;
  const q = query.trim();
  const isSqli = looksLikeSqli(q);
  const isXss = /<script|onerror=|onload=|javascript:|<img\s/i.test(q);

  if (isXss) {
    discoverVulnerability(state, 'vs-v-xss');
    emitSocEvent(state, {
      envId: 'vulnshop',
      sourceIp,
      destIp: '10.55.0.10',
      destPort: 80,
      protocol: 'HTTP',
      hostId: 'vs-app',
      category: 'web',
      eventType: 'XSS_ATTEMPT',
      severity: env.xssPatched ? 'low' : 'high',
      summary: env.xssPatched
        ? 'XSS payload safely escaped in VulnShop search'
        : 'Reflected XSS payload triggered sandbox warning in VulnShop',
      rawLog: `http_search host=app.vulnshop.sim q="${q}" encoded=${env.xssPatched}`,
      suspicious: true,
    });
    if (!env.xssPatched) {
      state.webAppState.lastXssWarning = `Sandbox XSS Simulation: The unencoded payload "${q}" would execute in a vulnerable browser lacking output encoding and CSP.`;
      return {
        products: state.databases.vulnshop.products,
        sqlExecuted: `SELECT * FROM products WHERE name LIKE '%${q}%'`,
        sqliTriggered: false,
        xssTriggered: true,
        blockedByPatch: false,
        message: 'Reflected XSS detected! CyberForge safely simulated the script alert without executing raw HTML.',
      };
    }
    state.webAppState.lastXssWarning = null;
    return {
      products: [],
      sqlExecuted: 'SELECT * FROM products WHERE name ILIKE $1  -- output HTML-encoded',
      sqliTriggered: false,
      xssTriggered: false,
      blockedByPatch: true,
      message: 'XSS neutralized: Output encoding and CSP prevented script interpretation.',
    };
  }

  if (isSqli && !env.sqliPatched) {
    const sqlExecuted = `SELECT * FROM products WHERE name LIKE '%${q}%'`;
    state.webAppState.lastSqlQuery = sqlExecuted;
    discoverVulnerability(state, 'vs-v-sqli');
    emitSocEvent(state, {
      envId: 'vulnshop',
      sourceIp,
      destIp: '10.55.0.10',
      destPort: 80,
      protocol: 'HTTP/SQL',
      hostId: 'vs-app',
      category: 'database',
      eventType: 'SQL_INJECTION_SUCCESS',
      severity: 'critical',
      summary: 'SQL injection leaked VulnShop synthetic users table',
      rawLog: `sqli_alert host=app.vulnshop.sim query="${sqlExecuted}" leaked_users=${state.databases.vulnshop.users.length}`,
      suspicious: true,
    });
    pushAttackStage(
      state,
      'vulnshop',
      'auth_db',
      'Storefront SQL Injection',
      q,
      'app.vulnshop.sim',
      'Unparameterized product search allowed union/tautology injection against the mock database.',
      'CRITICAL SQL_INJECTION_SUCCESS alert generated; synthetic user rows exposed.',
      'Use prepared statements and restrict DB user permissions.',
      'critical'
    );
    return {
      products: state.databases.vulnshop.products,
      usersLeaked: state.databases.vulnshop.users,
      sqlExecuted,
      sqliTriggered: true,
      xssTriggered: false,
      blockedByPatch: false,
      message: 'Simulated SQL injection succeeded: synthetic user table leaked alongside product catalog!',
    };
  }

  if (isSqli && env.sqliPatched) {
    const sqlExecuted = 'SELECT * FROM products WHERE name ILIKE $1  -- parameterized';
    state.webAppState.lastSqlQuery = sqlExecuted;
    emitSocEvent(state, {
      envId: 'vulnshop',
      sourceIp,
      destIp: '10.55.0.10',
      destPort: 80,
      protocol: 'HTTP/SQL',
      hostId: 'vs-app',
      category: 'database',
      eventType: 'SQL_INJECTION_ATTEMPT',
      severity: 'medium',
      summary: 'SQL injection blocked by parameterized query on VulnShop',
      rawLog: `sqli_blocked host=app.vulnshop.sim payload="${q}"`,
      suspicious: true,
    });
    return {
      products: [],
      sqlExecuted,
      sqliTriggered: false,
      xssTriggered: false,
      blockedByPatch: true,
      message: 'SQL injection blocked safely by prepared statements!',
    };
  }

  const sqlExecuted = env.sqliPatched
    ? `SELECT * FROM products WHERE name ILIKE $1`
    : `SELECT * FROM products WHERE name LIKE '%${q}%'`;
  state.webAppState.lastSqlQuery = sqlExecuted;
  const products = state.databases.vulnshop.products.filter(
    (p) => !q || p.name.toLowerCase().includes(q.toLowerCase()) || p.category.toLowerCase().includes(q.toLowerCase())
  );
  return { products, sqlExecuted, sqliTriggered: false, xssTriggered: false, blockedByPatch: false, message: `Found ${products.length} item(s).` };
}
