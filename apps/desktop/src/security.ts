export const ALLOWED_IPC_CHANNELS = [
  'desktop:get-info',
  'desktop:retry-startup',
  'desktop:quit',
  'desktop:toggle-fullscreen',
] as const;

export type AllowedIpcChannel = (typeof ALLOWED_IPC_CHANNELS)[number];

export function isAllowedIpcChannel(channel: string): channel is AllowedIpcChannel {
  return (ALLOWED_IPC_CHANNELS as readonly string[]).includes(channel);
}

export function buildDesktopCsp(): string {
  return [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "font-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join('; ');
}

export function isAllowedNavigationUrl(rawUrl: string, backendPort: number | null): boolean {
  if (!backendPort || backendPort <= 0) return false;
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === 'http:' && parsed.hostname === '127.0.0.1' && Number(parsed.port) === backendPort;
  } catch {
    return false;
  }
}

export function isAllowedRequestUrl(
  rawUrl: string,
  backendPort: number | null,
  allowDevTools = false
): boolean {
  if (!rawUrl) return false;
  if (rawUrl.startsWith('data:') || rawUrl.startsWith('blob:')) return true;
  if (rawUrl.startsWith('file://')) return true;
  if (allowDevTools && (rawUrl.startsWith('devtools://') || rawUrl.startsWith('chrome-devtools://'))) {
    return true;
  }
  if (!backendPort || backendPort <= 0) return false;
  try {
    const parsed = new URL(rawUrl);
    return (
      parsed.protocol === 'http:' &&
      parsed.hostname === '127.0.0.1' &&
      Number(parsed.port) === backendPort
    );
  } catch {
    return false;
  }
}
