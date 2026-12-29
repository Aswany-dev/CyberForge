import { SimProcess, VfsNode } from '../types.js';
import { md5Hex, sha1Hex, sha256Hex } from '../utils/hash.js';
import { ensureDirRecursive } from './vfs.js';
import { CYBERFORGE_VERSION } from '../version.js';

function fileNode(
  path: string,
  content: string,
  opts?: Partial<Omit<VfsNode, 'path' | 'type' | 'content' | 'size'>>
): VfsNode {
  const name = path.split('/').pop() ?? '';
  const ts = opts?.modifiedAt ?? '2026-12-28T08:15:00.000Z';
  return {
    path,
    type: 'file',
    permissions: opts?.permissions ?? '0644',
    owner: opts?.owner ?? 'kali',
    group: opts?.group ?? 'kali',
    content,
    size: content.length,
    createdAt: opts?.createdAt ?? '2026-12-20T09:00:00.000Z',
    modifiedAt: ts,
    accessedAt: opts?.accessedAt ?? ts,
    hidden: opts?.hidden ?? name.startsWith('.'),
    forensicTag: opts?.forensicTag,
  };
}

export function createSeedVfs(): Record<string, VfsNode> {
  const vfs: Record<string, VfsNode> = {};
  const dirs = [
    '/',
    '/home/kali',
    '/home/kali/notes',
    '/home/kali/labs',
    '/home/kali/wordlists',
    '/home/kali/reports',
    '/home/kali/evidence',
    '/etc',
    '/var/log',
    '/var/log/forensics',
    '/tmp',
    '/opt/cyberforge',
    '/usr/share/wordlists',
  ];
  for (const d of dirs) ensureDirRecursive(vfs, d, d.startsWith('/home/kali') ? 'kali' : 'root');

  const files: VfsNode[] = [
    fileNode(
      '/home/kali/README.txt',
      [
        '==========================================================',
        ' CyberForge Kali Workstation (Isolated Simulation Sandbox)',
        ' Tagline: Learn. Explore. Simulate. Secure.',
        '==========================================================',
        '',
        'Notice: Every target IP, domain (.sim), credential, and database',
        'record inside this environment is 100% synthetic.',
        '',
        'Active virtual ranges:',
        '  corporate : 10.42.0.0/24   (Meridian Tech Corp)',
        '  nexbank   : 10.88.0.0/24   (NexBank Virtual Banking)',
        '  homenet   : 192.168.100.0/24 (Personal Device Lab)',
        '  vulnshop  : 10.55.0.0/24   (VulnShop Web App Lab)',
        '',
        'Start exploring with: nmap -sn 10.42.0.0/24',
        'View all labs: ls ~/labs',
        'Type "help" or "man nmap" for contextual guidance.',
      ].join('\n')
    ),
    fileNode(
      '/home/kali/notes/scope.txt',
      [
        'Authorized Assessment Scope (Simulated)',
        '----------------------------------------',
        '- Meridian Tech Corp: 10.42.0.0/24 (*.meridian.sim)',
        '- NexBank Virtual Banking: 10.88.0.0/24 (*.nexbank.sim)',
        '- HomeNet Wireless Lab: 192.168.100.0/24 (*.sim)',
        '- VulnShop Web Lab: 10.55.0.0/24 (*.vulnshop.sim)',
        '',
        'Out of scope: All public IPs and external domains.',
        'The CyberForge Isolation Guard enforces this boundary.',
      ].join('\n')
    ),
    fileNode(
      '/home/kali/labs/nexbank_scope.txt',
      [
        'NexBank Security Assessment Brief',
        'Client: NexBank (Fictional Training Institution)',
        'Subnet: 10.88.0.0/24',
        'Primary Targets:',
        '  10.88.0.10  web.nexbank.sim     (Public banking site)',
        '  10.88.0.15  portal.nexbank.sim  (Employee portal)',
        '  10.88.0.20  api.nexbank.sim     (Internal JSON API)',
        '  10.88.0.25  auth.nexbank.sim    (Authentication service)',
        '  10.88.0.30  db-cust.nexbank.sim (Customer database)',
        '  10.88.0.35  db-tx.nexbank.sim   (Transaction database)',
        '  10.88.0.40  siem.nexbank.sim    (Security monitoring)',
      ].join('\n')
    ),
    fileNode(
      '/home/kali/labs/corp_hashes.txt',
      [
        `# Meridian Tech Corp — Legacy Synthetic Password Audit Dump`,
        `svc_backup:${md5Hex('backup2024')}`,
        `j.carter:${md5Hex('Summer2025!')}`,
        `m.lin:${md5Hex('password123')}`,
        `helpdesk:${sha1Hex('meridian1')}`,
        `dev_stage:${md5Hex('qwerty123')}`,
        `a.patel:$2b$12$SYNT.7K9mPq2xV8nR4cW1eStrongSaltedExampleHash`,
      ].join('\n'),
      { forensicTag: 'password-audit' }
    ),
    fileNode(
      '/home/kali/labs/nexbank_hashes.txt',
      [
        `# NexBank Synthetic Customer Hash Sample`,
        `nadia.mansour:${md5Hex('nexbank123')}`,
        `tariq.hassan:${md5Hex('welcome1')}`,
        `elena.vance:${md5Hex('letmein')}`,
        `omar.khalil:${sha256Hex('K9#vQ2!mLp8$tR4z')}`,
      ].join('\n'),
      { forensicTag: 'password-audit' }
    ),
    fileNode(
      '/home/kali/wordlists/common.txt',
      [
        'password',
        'password123',
        '123456',
        'admin',
        'admin123',
        'qwerty123',
        'welcome1',
        'letmein',
        'backup2024',
        'Summer2025!',
        'meridian1',
        'nexbank123',
        'cyberforge',
        'root',
        'changeme',
        'spring2026',
        'dragon',
        'football',
      ].join('\n')
    ),
    fileNode(
      '/home/kali/wordlists/dirs.txt',
      [
        'admin',
        'admin-backup',
        'api',
        'api/dev/debug',
        'api/v1/accounts',
        'backup',
        'config',
        'dashboard',
        'debug',
        'docs',
        'employee',
        'health',
        'login',
        'portal',
        'robots.txt',
        'server-status',
        'uploads',
        '.env',
        '.git',
      ].join('\n')
    ),
    fileNode(
      '/home/kali/labs/packet_sample.log',
      [
        '08:11:02.104211 IP 10.42.0.30.51422 > 10.42.0.25.5432: Flags [S], seq 100231, win 64240, length 0',
        '08:11:02.105004 IP 10.42.0.25.5432 > 10.42.0.30.51422: Flags [S.], seq 992102, ack 100232, length 0',
        '08:11:04.220190 IP 10.42.0.5.44812 > 10.42.0.15.80: HTTP GET /admin-backup/config.bak',
        '08:11:04.224810 IP 10.42.0.15.80 > 10.42.0.5.44812: HTTP/1.1 200 OK (length 842)',
        '08:12:19.004120 IP 10.42.0.30.40918 > 10.42.0.20.21: FTP USER anonymous',
        '08:12:19.018412 IP 10.42.0.20.21 > 10.42.0.30.40918: 230 Anonymous access granted',
        '08:14:01.918200 IP 10.42.0.30.59201 > 10.42.0.15.22: SSH-2.0-OpenSSH_8.2p1 Failed password for admin',
      ].join('\n')
    ),
    fileNode(
      '/home/kali/labs/.secret_hint.txt',
      'Hidden dotfile check succeeded! Use "ls -la" to inspect hidden files during recon and forensics.\n',
      { hidden: true }
    ),
    fileNode('/usr/share/wordlists/rockyou-mini.txt', '123456\npassword\npassword123\nadmin123\nqwerty123\nwelcome1\nletmein\nbackup2024\nSummer2025!\nmeridian1\nnexbank123\n'),
    fileNode(
      '/etc/hosts',
      [
        '127.0.0.1       localhost kali.cyberforge.sim',
        '10.42.0.1       rtr-core.meridian.sim',
        '10.42.0.15      web01.meridian.sim',
        '10.42.0.20      files01.meridian.sim',
        '10.42.0.25      db01.meridian.sim',
        '10.42.0.30      ws-alice.meridian.sim',
        '10.88.0.10      web.nexbank.sim',
        '10.88.0.15      portal.nexbank.sim',
        '10.88.0.20      api.nexbank.sim',
        '10.55.0.10      app.vulnshop.sim',
      ].join('\n'),
      { owner: 'root', group: 'root' }
    ),
    fileNode(
      '/etc/passwd',
      [
        'root:x:0:0:root:/root:/bin/bash',
        'daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin',
        'www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin',
        'postgres:x:114:120:PostgreSQL administrator:/var/lib/postgresql:/bin/bash',
        'kali:x:1000:1000:CyberForge Analyst:/home/kali:/bin/bash',
        'svc_backup:x:1001:1001:Legacy Backup Agent:/opt/backup:/bin/bash',
      ].join('\n'),
      { owner: 'root', group: 'root' }
    ),
    fileNode(
      '/var/log/syslog',
      [
        'Dec 28 08:00:01 kali systemd[1]: Started CyberForge Isolated Simulation Kernel.',
        'Dec 28 08:01:14 kali NetworkManager[412]: eth0 assigned virtual IP 10.42.0.5/24',
        'Dec 28 08:02:00 kali cron[518]: (root) CMD (synthetic-log-rotate --quiet)',
        'Dec 28 08:14:32 ws-alice svc-updater-tmp[2844]: WARNING outbound beacon simulated to 10.42.0.20:21',
        'Dec 28 08:15:10 ws-alice sudo[2901]: alice : TTY=pts/1 ; COMMAND=/bin/cat /etc/shadow',
      ].join('\n'),
      { owner: 'root', group: 'adm' }
    ),
    fileNode(
      '/var/log/auth.log',
      [
        'Dec 28 08:09:11 web01 sshd[1821]: Failed password for invalid user admin from 10.42.0.30 port 49112 ssh2',
        'Dec 28 08:09:14 web01 sshd[1821]: Failed password for invalid user admin from 10.42.0.30 port 49113 ssh2',
        'Dec 28 08:09:17 web01 sshd[1821]: Failed password for invalid user root from 10.42.0.30 port 49114 ssh2',
        'Dec 28 08:09:20 web01 sshd[1821]: Failed password for svc_backup from 10.42.0.30 port 49115 ssh2',
        'Dec 28 08:09:24 web01 sshd[1825]: Accepted password for svc_backup from 10.42.0.30 port 49120 ssh2',
        'Dec 28 08:11:40 db01 postgres[902]: FATAL: password authentication failed for user "postgres"',
        'Dec 28 08:12:04 db01 postgres[908]: connection authorized: user=readonly database=meridian_corp',
      ].join('\n'),
      { owner: 'root', group: 'adm', permissions: '0640' }
    ),
    fileNode(
      '/var/log/forensics/ws_alice_cron.txt',
      [
        '# /etc/cron.d/sys_cache_sync (Captured Forensic Copy)',
        '*/15 * * * * root /tmp/.sync_agent --archive /home/alice/projects --dest ftp://10.42.0.20/drop',
        '# Suspicious: non-standard hidden binary in /tmp executing every 15 minutes',
      ].join('\n'),
      { owner: 'root', group: 'root', modifiedAt: '2026-12-28T08:10:44.000Z', forensicTag: 'persistence-sim' }
    ),
    fileNode(
      '/tmp/.cache_export.tar',
      'SYNTHETIC_ARCHIVE_HEADER::employees_q4.csv::projects_roadmap.pdf::sha256_marker=cf-ws-alice-001',
      { owner: 'alice', group: 'alice', hidden: true, modifiedAt: '2026-12-28T08:13:20.000Z', forensicTag: 'staging' }
    ),
    fileNode(
      '/opt/cyberforge/banner.txt',
      `CyberForge Isolated Range Engine v${CYBERFORGE_VERSION} — Strictly Synthetic Training Sandbox\n`,
      { owner: 'root', group: 'root' }
    ),
  ];

  for (const f of files) {
    vfs[f.path] = f;
  }
  return vfs;
}

export function createSeedProcesses(): SimProcess[] {
  return [
    { pid: 1, user: 'root', cpu: 0.1, mem: 0.4, tty: '?', stat: 'Ss', start: '08:00', command: '/sbin/init --sim-sandbox' },
    { pid: 412, user: 'root', cpu: 0.2, mem: 0.7, tty: '?', stat: 'Ssl', start: '08:01', command: '/usr/sbin/NetworkManager --virtual' },
    { pid: 518, user: 'root', cpu: 0.0, mem: 0.2, tty: '?', stat: 'Ss', start: '08:02', command: '/usr/sbin/cron -f' },
    { pid: 690, user: 'postgres', cpu: 0.6, mem: 2.1, tty: '?', stat: 'Ss', start: '08:02', command: 'postgres: simulated cluster 16/main' },
    { pid: 742, user: 'www-data', cpu: 0.4, mem: 1.5, tty: '?', stat: 'S', start: '08:03', command: 'nginx: worker process (cyberforge-sim)' },
    { pid: 1024, user: 'kali', cpu: 1.2, mem: 1.8, tty: 'pts/0', stat: 'Ss', start: '08:05', command: '/bin/zsh -l (isolated)' },
    { pid: 1188, user: 'kali', cpu: 0.3, mem: 0.9, tty: 'pts/0', stat: 'S', start: '08:06', command: 'cyberforge-agent --range-monitor' },
    { pid: 2844, user: 'alice', cpu: 3.8, mem: 1.1, tty: '?', stat: 'Rl', start: '08:14', command: '/tmp/.sync_agent --watch /home/alice/projects', suspicious: true },
  ];
}
