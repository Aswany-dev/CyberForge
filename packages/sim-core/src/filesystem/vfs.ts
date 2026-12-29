import { VfsNode } from '../types.js';
import { isoNow } from '../utils/common.js';

export function normalizePath(path: string, cwd = '/home/kali'): string {
  let raw = path.trim();
  if (!raw || raw === '~') return '/home/kali';
  if (raw.startsWith('~/')) raw = '/home/kali/' + raw.slice(2);
  const base = raw.startsWith('/') ? raw : `${cwd}/${raw}`;
  const parts = base.split('/');
  const resolved: string[] = [];
  for (const part of parts) {
    if (!part || part === '.') continue;
    if (part === '..') {
      resolved.pop();
    } else {
      resolved.push(part);
    }
  }
  return '/' + resolved.join('/');
}

export function parentDir(path: string): string {
  const norm = normalizePath(path, '/');
  if (norm === '/') return '/';
  const idx = norm.lastIndexOf('/');
  return idx <= 0 ? '/' : norm.slice(0, idx);
}

export function baseName(path: string): string {
  const norm = normalizePath(path, '/');
  if (norm === '/') return '/';
  const idx = norm.lastIndexOf('/');
  return norm.slice(idx + 1);
}

export function listDir(vfs: Record<string, VfsNode>, dirPath: string, includeHidden = false): VfsNode[] {
  const norm = normalizePath(dirPath, '/');
  const prefix = norm === '/' ? '/' : norm + '/';
  const results: VfsNode[] = [];
  for (const node of Object.values(vfs)) {
    if (node.path === norm) continue;
    if (!node.path.startsWith(prefix)) continue;
    const rest = node.path.slice(prefix.length);
    if (rest.includes('/')) continue;
    const name = rest;
    if (!includeHidden && (name.startsWith('.') || node.hidden)) continue;
    results.push(node);
  }
  return results.sort((a, b) => a.path.localeCompare(b.path));
}

export function makeDir(vfs: Record<string, VfsNode>, path: string, owner = 'kali'): { ok: boolean; error?: string } {
  const norm = normalizePath(path, '/');
  if (vfs[norm]) return { ok: false, error: `mkdir: cannot create directory '${path}': File exists` };
  const parent = parentDir(norm);
  if (!vfs[parent] || vfs[parent].type !== 'dir') {
    return { ok: false, error: `mkdir: cannot create directory '${path}': No such file or directory` };
  }
  const now = isoNow();
  vfs[norm] = {
    path: norm,
    type: 'dir',
    permissions: '0755',
    owner,
    group: owner,
    size: 4096,
    createdAt: now,
    modifiedAt: now,
    accessedAt: now,
  };
  return { ok: true };
}

export function ensureDirRecursive(vfs: Record<string, VfsNode>, path: string, owner = 'kali'): void {
  const norm = normalizePath(path, '/');
  const parts = norm.split('/').filter(Boolean);
  let cur = '';
  const now = isoNow();
  for (const p of parts) {
    cur += '/' + p;
    if (!vfs[cur]) {
      vfs[cur] = {
        path: cur,
        type: 'dir',
        permissions: '0755',
        owner,
        group: owner,
        size: 4096,
        createdAt: now,
        modifiedAt: now,
        accessedAt: now,
      };
    }
  }
}

export function writeFile(
  vfs: Record<string, VfsNode>,
  path: string,
  content: string,
  options?: { append?: boolean; owner?: string; permissions?: string }
): { ok: boolean; error?: string } {
  const norm = normalizePath(path, '/');
  const existing = vfs[norm];
  if (existing && existing.type === 'dir') {
    return { ok: false, error: `${path}: Is a directory` };
  }
  const parent = parentDir(norm);
  if (!vfs[parent] || vfs[parent].type !== 'dir') {
    return { ok: false, error: `${path}: No such file or directory` };
  }
  const now = isoNow();
  if (existing) {
    const next = options?.append ? (existing.content ?? '') + content : content;
    existing.content = next;
    existing.size = next.length;
    existing.modifiedAt = now;
    existing.accessedAt = now;
  } else {
    vfs[norm] = {
      path: norm,
      type: 'file',
      permissions: options?.permissions ?? '0644',
      owner: options?.owner ?? 'kali',
      group: options?.owner ?? 'kali',
      content,
      size: content.length,
      createdAt: now,
      modifiedAt: now,
      accessedAt: now,
      hidden: baseName(norm).startsWith('.'),
    };
  }
  return { ok: true };
}

export function formatPermissions(node: VfsNode): string {
  const oct = node.permissions.padStart(4, '0').slice(-3);
  const map = ['---', '--x', '-w-', '-wx', 'r--', 'r-x', 'rw-', 'rwx'];
  const prefix = node.type === 'dir' ? 'd' : '-';
  return prefix + oct.split('').map((d) => map[Number(d)] ?? '---').join('');
}

export function applyChmod(currentOctal: string, mode: string): string | null {
  if (/^[0-7]{3,4}$/.test(mode)) {
    return mode.padStart(4, '0');
  }
  const cur = currentOctal.padStart(4, '0').slice(-3);
  let u = Number(cur[0]);
  let g = Number(cur[1]);
  let o = Number(cur[2]);

  const m = mode.match(/^([ugoa]*)([+\-=])([rwx]+)$/);
  if (!m) return null;
  const who = m[1] || 'a';
  const op = m[2];
  let bits = 0;
  if (m[3].includes('r')) bits |= 4;
  if (m[3].includes('w')) bits |= 2;
  if (m[3].includes('x')) bits |= 1;

  const update = (val: number) => {
    if (op === '+') return val | bits;
    if (op === '-') return val & ~bits;
    return bits;
  };
  if (who.includes('u') || who.includes('a')) u = update(u);
  if (who.includes('g') || who.includes('a')) g = update(g);
  if (who.includes('o') || who.includes('a')) o = update(o);

  return `0${u}${g}${o}`;
}

export function findNodes(
  vfs: Record<string, VfsNode>,
  rootPath: string,
  opts: { namePattern?: string; type?: 'f' | 'd' }
): string[] {
  const norm = normalizePath(rootPath, '/');
  const prefix = norm === '/' ? '/' : norm + '/';
  let regex: RegExp | null = null;
  if (opts.namePattern) {
    const escaped = opts.namePattern
      .replace(/[.+^${}()|[\]\\]/g, '\\$&')
      .replace(/\*/g, '.*')
      .replace(/\?/g, '.');
    regex = new RegExp(`^${escaped}$`, 'i');
  }

  return Object.values(vfs)
    .filter((n) => n.path === norm || n.path.startsWith(prefix))
    .filter((n) => {
      if (opts.type === 'f' && n.type !== 'file') return false;
      if (opts.type === 'd' && n.type !== 'dir') return false;
      if (regex && !regex.test(baseName(n.path))) return false;
      return true;
    })
    .map((n) => n.path)
    .sort();
}
