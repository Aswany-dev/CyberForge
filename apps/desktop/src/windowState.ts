import fs from 'node:fs';
import path from 'node:path';

export interface WindowState {
  width: number;
  height: number;
  x?: number;
  y?: number;
  isMaximized: boolean;
}

export interface DisplayWorkArea {
  x: number;
  y: number;
  width: number;
  height: number;
}

export const DEFAULT_WINDOW_WIDTH = 1440;
export const DEFAULT_WINDOW_HEIGHT = 900;
export const MIN_WINDOW_WIDTH = 1024;
export const MIN_WINDOW_HEIGHT = 680;

export function sanitizeWindowState(
  raw: Partial<WindowState> | null | undefined,
  workAreas: DisplayWorkArea[]
): WindowState {
  const primary = workAreas[0] ?? { x: 0, y: 0, width: DEFAULT_WINDOW_WIDTH, height: DEFAULT_WINDOW_HEIGHT };
  const clampedDefaultW = Math.min(DEFAULT_WINDOW_WIDTH, Math.max(MIN_WINDOW_WIDTH, primary.width));
  const clampedDefaultH = Math.min(DEFAULT_WINDOW_HEIGHT, Math.max(MIN_WINDOW_HEIGHT, primary.height));

  const width =
    typeof raw?.width === 'number' && Number.isFinite(raw.width)
      ? Math.max(MIN_WINDOW_WIDTH, Math.min(Math.round(raw.width), primary.width))
      : clampedDefaultW;
  const height =
    typeof raw?.height === 'number' && Number.isFinite(raw.height)
      ? Math.max(MIN_WINDOW_HEIGHT, Math.min(Math.round(raw.height), primary.height))
      : clampedDefaultH;
  const isMaximized = Boolean(raw?.isMaximized);

  if (typeof raw?.x === 'number' && typeof raw?.y === 'number' && Number.isFinite(raw.x) && Number.isFinite(raw.y)) {
    const visible = workAreas.some(
      (area) =>
        raw.x! + 100 >= area.x &&
        raw.x! < area.x + area.width - 80 &&
        raw.y! + 40 >= area.y &&
        raw.y! < area.y + area.height - 60
    );
    if (visible) {
      return { width, height, x: Math.round(raw.x), y: Math.round(raw.y), isMaximized };
    }
  }

  return { width, height, isMaximized };
}

export function loadWindowState(filePath: string, workAreas: DisplayWorkArea[]): WindowState {
  try {
    if (!fs.existsSync(filePath)) return sanitizeWindowState(null, workAreas);
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8')) as Partial<WindowState>;
    return sanitizeWindowState(parsed, workAreas);
  } catch {
    return sanitizeWindowState(null, workAreas);
  }
}

export function saveWindowState(filePath: string, state: WindowState): void {
  try {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    fs.writeFileSync(filePath, JSON.stringify(state, null, 2), 'utf8');
  } catch {
    // Non-fatal preference save failure
  }
}
