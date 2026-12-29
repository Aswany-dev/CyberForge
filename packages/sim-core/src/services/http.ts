import { CapturedTrafficEntry, EnvironmentId, SimulationState } from '../types.js';
import { isoNow, makeId } from '../utils/common.js';
import { emitSocEvent, pushAttackStage } from '../events/eventEngine.js';
import { findHostAcrossEnvs, markHostDiscovered } from '../network/topology.js';
import { discoverVulnerability } from '../vulnerabilities/vulnEngine.js';
import { looksLikeSqli } from '../database/sqlSim.js';

export interface SimHttpResponse {
  status: number;
  statusText: string;
  headers: Record<string, string>;
  body: string;
  flags: string[];
  envId: EnvironmentId;
  hostId: string;
}

function buildSecurityHeaders(env: SimulationState['environments'][EnvironmentId]): {
  headers: Record<string, string>;
  missingFlags: string[];
} {
  const headers: Record<string, string> = {};
  const missingFlags: string[] = [];

  if (env.securityHeaders.csp) {
    headers['Content-Security-Policy'] = "default-src 'self'; frame-ancestors 'none'";
  } else {
    missingFlags.push('Missing CSP');
  }
  if (env.securityHeaders.hsts) {
    headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains';
  } else {
    missingFlags.push('Missing HSTS');
  }
  if (env.securityHeaders.xFrameOptions) {
    headers['X-Frame-Options'] = 'DENY';
  } else {
    missingFlags.push('Missing X-Frame-Options');
  }
  if (env.securityHeaders.xContentTypeOptions) {
    headers['X-Content-Type-Options'] = 'nosniff';
  } else {
    missingFlags.push('Missing XCTO');
  }
  if (env.securityHeaders.referrerPolicy) {
    headers['Referrer-Policy'] = 'strict-origin-when-cross-origin';
  }
  return { headers, missingFlags };
}

export function simulateHttpRequest(
  state: SimulationState,
  opts: {
    method: string;
    url: string;
    sourceIp?: string;
    requestHeaders?: Record<string, string>;
    requestBody?: string;
    recordTraffic?: boolean;
  }
): SimHttpResponse {
  const normalizedUrl = opts.url.startsWith('http') ? opts.url : `http://${opts.url}`;
  const withoutProto = normalizedUrl.replace(/^https?:\/\//i, '');
  const hostPort = withoutProto.split('/')[0];
  const hostOnly = hostPort.split(':')[0];
  const pathAndQuery = '/' + (withoutProto.split('/').slice(1).join('/') || '');
  const [rawPath, rawQuery = ''] = pathAndQuery.split('?');
  const path = rawPath || '/';
  const match = findHostAcrossEnvs(state, hostOnly);

  if (!match) {
    return {
      status: 404,
      statusText: 'Host Not Found',
      headers: { Server: 'CyberForge-Sim' },
      body: `No simulated HTTP server found for ${hostOnly}.`,
      flags: [],
      envId: state.activeEnvId,
      hostId: 'unknown',
    };
  }

  const { env, host } = match;
  markHostDiscovered(state, env.id, host.id);
  const srcIp = opts.sourceIp ?? env.attackerIp;
  const { headers: secHeaders, missingFlags } = buildSecurityHeaders(env);
  const baseHeaders: Record<string, string> = {
    Server: host.services.find((s) => s.port === 80 || s.port === 443 || s.port === 8000 || s.port === 8080)?.version ?? 'nginx/sim',
    'Content-Type': 'application/json; charset=utf-8',
    'Set-Cookie': env.csrfPatched
      ? 'cf_session=SYN_TOK_91a; HttpOnly; Secure; SameSite=Strict'
      : 'cf_session=SYN_TOK_91a; Path=/',
    ...secHeaders,
  };

  if (missingFlags.length > 0 && (env.id === 'nexbank' || env.id === 'vulnshop' || env.id === 'corporate')) {
    const hdrVuln = state.vulnerabilities.find((v) => v.envId === env.id && v.remediationActionId === 'enable_security_headers');
    if (hdrVuln) discoverVulnerability(state, hdrVuln.id);
  }

  let status = 200;
  let statusText = 'OK';
  let body = '';
  const flags: string[] = [...missingFlags];

  // Dev / backup exposed paths
  if (path.startsWith('/api/dev/debug') || path.startsWith('/debug')) {
    if (!env.devEndpointDisabled) {
      flags.push('Dev Endpoint');
      discoverVulnerability(state, 'nb-v-dev');
      emitSocEvent(state, {
        envId: env.id,
        sourceIp: srcIp,
        destIp: host.ip,
        destPort: 8000,
        protocol: 'HTTP',
        hostId: host.id,
        category: 'web',
        eventType: 'DEV_ENDPOINT_ACCESS',
        severity: 'high',
        summary: `Exposed debug endpoint accessed on ${host.fqdn}`,
        rawLog: `GET ${path} 200 src=${srcIp} exposure=internal_metadata`,
        suspicious: true,
      });
      body = JSON.stringify(
        {
          warning: 'EXPOSED_DEBUG_ENDPOINT (Simulated)',
          service: 'NexAPI v1.4',
          environment: 'staging-in-prod',
          internalHosts: ['db-cust.nexbank.sim:3306', 'db-tx.nexbank.sim:5432', 'auth.nexbank.sim:8443'],
          flags: { sqliParameterized: env.sqliPatched, idorAuthCheck: env.idorPatched, mfaEnforced: env.mfaEnabled },
        },
        null,
        2
      );
    } else {
      status = 403;
      statusText = 'Forbidden';
      body = JSON.stringify({ error: 'Debug endpoint disabled in hardened build.' }, null, 2);
    }
  } else if (path.startsWith('/admin-backup')) {
    if (!env.devEndpointDisabled) {
      flags.push('Backup Exposure');
      const v = state.vulnerabilities.find((x) => x.envId === env.id && x.id.endsWith('-backup'));
      if (v) discoverVulnerability(state, v.id);
      emitSocEvent(state, {
        envId: env.id,
        sourceIp: srcIp,
        destIp: host.ip,
        destPort: 80,
        protocol: 'HTTP',
        hostId: host.id,
        category: 'web',
        eventType: 'DEV_ENDPOINT_ACCESS',
        severity: 'high',
        summary: `Exposed backup path /admin-backup accessed on ${host.fqdn}`,
        rawLog: `GET ${path} 200 src=${srcIp} file=config.bak`,
        suspicious: true,
      });
      baseHeaders['Content-Type'] = 'text/plain; charset=utf-8';
      body = 'Index of /admin-backup/\n- config.bak (synthetic template)\n- schema_notes.sql.bak\n- deploy_checklist.txt\n';
    } else {
      status = 403;
      statusText = 'Forbidden';
      body = '403 Forbidden — Backup path removed and access restricted.\n';
    }
  } else if (path.match(/^\/api\/v1\/accounts\/(\d+)/)) {
    const id = path.match(/^\/api\/v1\/accounts\/(\d+)/)![1];
    const cust = state.databases.nexbank.customers.find((c) => c.id === id);
    if (!env.idorPatched) {
      flags.push('IDOR');
      discoverVulnerability(state, 'nb-v-idor');
      emitSocEvent(state, {
        envId: 'nexbank',
        sourceIp: srcIp,
        destIp: host.ip,
        destPort: 8000,
        protocol: 'HTTP',
        hostId: host.id,
        category: 'web',
        eventType: 'IDOR_ACCESS',
        severity: 'high',
        summary: `Unverified object lookup on /api/v1/accounts/${id}`,
        rawLog: `idor_probe src=${srcIp} path=${path} owner_check=false`,
        suspicious: true,
      });
      pushAttackStage(
        state,
        'nexbank',
        'vulnerability',
        'IDOR Account Enumeration',
        `GET ${path}`,
        host.fqdn,
        'API trusted caller-supplied account ID without checking authenticated session ownership.',
        'HIGH IDOR_ACCESS alert logged in NexSIEM.',
        'Verify record.ownerId === session.userId on every endpoint and prefer opaque UUIDs.',
        'high'
      );
      body = cust
        ? JSON.stringify({ id: cust.id, name: cust.name, email: cust.email, accountNumber: cust.accountNumber, tier: cust.tier, balance: cust.balance, note: 'SYNTHETIC TRAINING RECORD — IDOR EXPOSED' }, null, 2)
        : JSON.stringify({ error: 'Account not found' });
      if (!cust) {
        status = 404;
        statusText = 'Not Found';
      }
    } else {
      const current = state.webAppState.nexbankUser;
      if (!current || current.id !== id) {
        status = 403;
        statusText = 'Forbidden';
        body = JSON.stringify({ error: '403 Forbidden: Object-level authorization denied access to another customer account.' }, null, 2);
      } else {
        body = JSON.stringify({ id: cust?.id, name: cust?.name, accountNumber: cust?.accountNumber, balance: cust?.balance, authCheck: 'verified' }, null, 2);
      }
    }
  } else if (path.match(/^\/api\/users\/(\d+)/)) {
    const id = Number(path.match(/^\/api\/users\/(\d+)/)![1]);
    const user = state.databases.vulnshop.users.find((u) => u.id === id);
    if (!env.idorPatched) {
      flags.push('IDOR');
      discoverVulnerability(state, 'vs-v-idor');
      emitSocEvent(state, {
        envId: 'vulnshop',
        sourceIp: srcIp,
        destIp: host.ip,
        destPort: 80,
        protocol: 'HTTP',
        hostId: host.id,
        category: 'web',
        eventType: 'IDOR_ACCESS',
        severity: 'high',
        summary: `VulnShop IDOR lookup on /api/users/${id}`,
        rawLog: `GET ${path} 200 src=${srcIp} missing_authz=true`,
        suspicious: true,
      });
      body = user ? JSON.stringify({ ...user, note: 'SYNTHETIC RECORD — Missing ownership check' }, null, 2) : '{"error":"Not found"}';
      if (!user) {
        status = 404;
        statusText = 'Not Found';
      }
    } else {
      status = 403;
      statusText = 'Forbidden';
      body = JSON.stringify({ error: 'Forbidden — IDOR protection active.' }, null, 2);
    }
  } else if (path.startsWith('/api/transactions') || path.startsWith('/search')) {
    const decodedQuery = decodeURIComponent(rawQuery.replace(/\+/g, ' '));
    if (looksLikeSqli(decodedQuery)) {
      if (!env.sqliPatched) {
        flags.push('SQLi');
        const vId = env.id === 'nexbank' ? 'nb-v-sqli' : 'vs-v-sqli';
        discoverVulnerability(state, vId);
        emitSocEvent(state, {
          envId: env.id,
          sourceIp: srcIp,
          destIp: host.ip,
          destPort: 80,
          protocol: 'HTTP/SQL',
          hostId: host.id,
          category: 'database',
          eventType: 'SQL_INJECTION_SUCCESS',
          severity: 'critical',
          summary: `SQLi probe succeeded via HTTP ${path} on ${host.fqdn}`,
          rawLog: `GET ${path}?${rawQuery} 200 sqli=true`,
          suspicious: true,
        });
        body = JSON.stringify(
          env.id === 'nexbank'
            ? { vulnerable: true, leakedSyntheticRows: state.databases.nexbank.transactions }
            : { vulnerable: true, leakedSyntheticUsers: state.databases.vulnshop.users },
          null,
          2
        );
      } else {
        flags.push('SQLi Blocked');
        body = JSON.stringify({ vulnerable: false, message: 'Parameterized query neutralized SQL syntax.' }, null, 2);
      }
    } else {
      body = JSON.stringify(
        env.id === 'nexbank'
          ? { transactions: state.databases.nexbank.transactions.slice(0, 3) }
          : { products: state.databases.vulnshop.products },
        null,
        2
      );
    }
  } else if (path === '/robots.txt') {
    baseHeaders['Content-Type'] = 'text/plain';
    body = 'User-agent: *\nDisallow: /admin-backup/\nDisallow: /api/dev/debug\n';
  } else {
    baseHeaders['Content-Type'] = 'text/html; charset=utf-8';
    body = `<!doctype html><html><head><title>${host.fqdn}</title></head><body><h1>${env.name}</h1><p>Host: ${host.fqdn} (${host.ip}) — CyberForge Simulated Web Service</p></body></html>`;
  }

  if (opts.recordTraffic !== false) {
    const entry: CapturedTrafficEntry = {
      id: makeId('pkt'),
      envId: env.id,
      timestamp: isoNow(),
      method: opts.method.toUpperCase(),
      url: normalizedUrl,
      host: host.fqdn,
      path,
      query: rawQuery,
      status,
      sourceIp: srcIp,
      requestHeaders: {
        Host: host.fqdn,
        'User-Agent': 'CyberForge-SimClient/1.0',
        Accept: '*/*',
        ...(opts.requestHeaders ?? {}),
      },
      responseHeaders: baseHeaders,
      requestBody: opts.requestBody,
      responsePreview: body.slice(0, 400),
      flags,
    };
    state.capturedTraffic.unshift(entry);
    if (state.capturedTraffic.length > 100) state.capturedTraffic.length = 100;
  }

  return { status, statusText, headers: baseHeaders, body, flags, envId: env.id, hostId: host.id };
}
