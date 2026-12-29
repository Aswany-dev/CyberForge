let counter = 1;

export function makeId(prefix: string): string {
  counter += 1;
  return `${prefix}-${Date.now().toString(36)}-${counter.toString(36)}`;
}

export function isoNow(): string {
  return new Date().toISOString();
}

export function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

export function evaluatePasswordStrength(password: string): {
  score: number;
  label: 'Weak' | 'Fair' | 'Strong' | 'Very Strong';
  entropyBits: number;
  issues: string[];
  checks: {
    length: boolean;
    upper: boolean;
    lower: boolean;
    digits: boolean;
    symbols: boolean;
    noCommon: boolean;
  };
} {
  const lower = /[a-z]/.test(password);
  const upper = /[A-Z]/.test(password);
  const digits = /[0-9]/.test(password);
  const symbols = /[^A-Za-z0-9]/.test(password);
  const length = password.length >= 12;
  const commonList = ['password', 'admin', '123456', 'qwerty', 'welcome', 'letmein', 'nexbank', 'summer', 'winter', 'spring', 'meridian'];
  const noCommon = !commonList.some((w) => password.toLowerCase().includes(w));

  let charset = 0;
  if (lower) charset += 26;
  if (upper) charset += 26;
  if (digits) charset += 10;
  if (symbols) charset += 32;
  const entropyBits = password.length > 0 && charset > 0 ? Math.round(password.length * Math.log2(charset)) : 0;

  const issues: string[] = [];
  if (!length) issues.push('Shorter than 12 characters');
  if (!upper) issues.push('Missing uppercase letters');
  if (!lower) issues.push('Missing lowercase letters');
  if (!digits) issues.push('Missing numeric digits');
  if (!symbols) issues.push('Missing special symbols');
  if (!noCommon) issues.push('Contains a common dictionary word or organization name');

  let score = 0;
  if (password.length >= 8) score += 15;
  if (length) score += 20;
  if (password.length >= 16) score += 10;
  if (upper) score += 12;
  if (lower) score += 8;
  if (digits) score += 12;
  if (symbols) score += 13;
  if (noCommon) score += 10;
  score = Math.min(100, score);

  const label = score >= 85 ? 'Very Strong' : score >= 65 ? 'Strong' : score >= 40 ? 'Fair' : 'Weak';
  return {
    score,
    label,
    entropyBits,
    issues,
    checks: { length, upper, lower, digits, symbols, noCommon },
  };
}
