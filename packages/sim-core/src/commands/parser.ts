export interface ParsedPipelineStage {
  command: string;
  args: string[];
  raw: string;
}

export interface ParsedCommandLine {
  stages: ParsedPipelineStage[];
  redirectOut?: { path: string; append: boolean };
  raw: string;
}

export function tokenizeShell(input: string): string[] {
  const tokens: string[] = [];
  let current = '';
  let quote: "'" | '"' | null = null;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === '\\' && i + 1 < input.length) {
      current += input[++i];
      continue;
    }
    if (ch === '|' || ch === '>') {
      if (current) {
        tokens.push(current);
        current = '';
      }
      if (ch === '>' && input[i + 1] === '>') {
        tokens.push('>>');
        i++;
      } else {
        tokens.push(ch);
      }
      continue;
    }
    if (/\s/.test(ch)) {
      if (current) {
        tokens.push(current);
        current = '';
      }
      continue;
    }
    current += ch;
  }
  if (current) tokens.push(current);
  return tokens;
}

export function parseCommandLine(input: string): ParsedCommandLine {
  const raw = input.trim();
  const tokens = tokenizeShell(raw);
  const stages: ParsedPipelineStage[] = [];
  let redirectOut: ParsedCommandLine['redirectOut'];

  let currentTokens: string[] = [];
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (tok === '|') {
      if (currentTokens.length > 0) {
        stages.push({
          command: currentTokens[0],
          args: currentTokens.slice(1),
          raw: currentTokens.join(' '),
        });
        currentTokens = [];
      }
    } else if (tok === '>' || tok === '>>') {
      const target = tokens[i + 1];
      if (target) {
        redirectOut = { path: target, append: tok === '>>' };
        i++;
      }
    } else {
      currentTokens.push(tok);
    }
  }
  if (currentTokens.length > 0) {
    stages.push({
      command: currentTokens[0],
      args: currentTokens.slice(1),
      raw: currentTokens.join(' '),
    });
  }

  return { stages, redirectOut, raw };
}

export function hasFlag(args: string[], flag: string): boolean {
  if (flag.startsWith('--')) return args.includes(flag);
  const letter = flag.replace(/^-/, '');
  return args.some((a) => /^-[a-zA-Z]+$/.test(a) && a.includes(letter));
}

export function getFlagValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx !== -1 && idx + 1 < args.length) return args[idx + 1];
  const prefix = flag + '=';
  const eq = args.find((a) => a.startsWith(prefix));
  if (eq) return eq.slice(prefix.length);
  return undefined;
}
