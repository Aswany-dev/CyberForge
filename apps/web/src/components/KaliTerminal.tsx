import React, { useEffect, useRef, useState } from 'react';
import { Copy, Plus, Trash2, X } from 'lucide-react';
import { useCyberForge } from '../context/CyberForgeContext';
import { api } from '../api';

interface KaliTerminalProps {
  initialSessionId?: string;
  compact?: boolean;
  suggestedCommand?: string;
  onCommandExecuted?: (cmd: string, exitCode: number) => void;
}

export const KaliTerminal: React.FC<KaliTerminalProps> = ({
  initialSessionId,
  compact = false,
  suggestedCommand,
  onCommandExecuted,
}) => {
  const { data, applyPayload, notify } = useCyberForge();
  const [selectedSessionId, setSelectedSessionId] = useState<string>(initialSessionId ?? '');
  const [input, setInput] = useState('');
  const [histIdx, setHistIdx] = useState<number>(-1);
  const [suggestions, setSuggestions] = useState<string[]>([]);
  const [syntaxHint, setSyntaxHint] = useState<string>('');
  const [running, setRunning] = useState(false);
  const endRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  const sessions = data ? Object.values(data.state.terminalSessions) : [];
  const activeSession =
    (selectedSessionId && data?.state.terminalSessions[selectedSessionId]) ||
    (data?.state.activeSessionId && data?.state.terminalSessions[data.state.activeSessionId]) ||
    sessions[0];

  useEffect(() => {
    if (!selectedSessionId && activeSession) {
      setSelectedSessionId(activeSession.id);
    }
  }, [activeSession, selectedSessionId]);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [activeSession?.entries.length]);

  useEffect(() => {
    if (!activeSession || !input.trim()) {
      setSuggestions([]);
      setSyntaxHint('');
      return;
    }
    const timer = setTimeout(() => {
      void api.autocomplete(activeSession.id, input).then((res) => {
        if (data?.state.settings.assistanceMode !== 'independent') {
          setSyntaxHint(res.validation.hint ?? '');
        } else {
          setSyntaxHint('');
        }
      }).catch(() => {});
    }, 120);
    return () => clearTimeout(timer);
  }, [input, activeSession?.id, data?.state.settings.assistanceMode]);

  const execute = async (raw?: string) => {
    if (!activeSession || running) return;
    const cmd = (raw ?? input).trim();
    if (!cmd) return;
    setRunning(true);
    setSuggestions([]);
    try {
      const res = await api.execCommand(activeSession.id, cmd);
      applyPayload(res);
      setInput('');
      setHistIdx(-1);
      onCommandExecuted?.(cmd, res.result.exitCode);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Command execution failed');
    } finally {
      setRunning(false);
      inputRef.current?.focus();
    }
  };

  const handleKeyDown = async (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (!activeSession) return;
    if (e.key === 'Enter') {
      e.preventDefault();
      await execute();
      return;
    }
    if (e.key === 'Tab') {
      e.preventDefault();
      const res = await api.autocomplete(activeSession.id, input);
      if (res.suggestions.length === 1) {
        const parts = input.split(/\s+/);
        parts[parts.length - 1] = res.suggestions[0];
        setInput(parts.join(' ') + (res.suggestions[0].endsWith('/') ? '' : ' '));
        setSuggestions([]);
      } else {
        setSuggestions(res.suggestions);
      }
      return;
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      const hist = activeSession.history;
      if (hist.length === 0) return;
      const nextIdx = histIdx < 0 ? hist.length - 1 : Math.max(0, histIdx - 1);
      setHistIdx(nextIdx);
      setInput(hist[nextIdx]);
      return;
    }
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      const hist = activeSession.history;
      if (histIdx < 0) return;
      const nextIdx = histIdx + 1;
      if (nextIdx >= hist.length) {
        setHistIdx(-1);
        setInput('');
      } else {
        setHistIdx(nextIdx);
        setInput(hist[nextIdx]);
      }
      return;
    }
    if (e.ctrlKey && e.key.toLowerCase() === 'l') {
      e.preventDefault();
      await execute('clear');
    }
  };

  const addTab = async () => {
    const res = await api.createSession();
    setSelectedSessionId(res.session.id);
    if (data) applyPayload({ ...data, state: res.state });
  };

  const closeTab = async (id: string) => {
    try {
      const res = await api.deleteSession(id);
      if (data) applyPayload({ ...data, state: res.state });
      if (selectedSessionId === id) {
        setSelectedSessionId(Object.keys(res.state.terminalSessions)[0] ?? '');
      }
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Cannot close last session');
    }
  };

  const copyLast = () => {
    const last = activeSession?.entries[activeSession.entries.length - 1];
    if (last?.output) {
      void navigator.clipboard?.writeText(last.output);
      notify('Copied latest output to clipboard.');
    }
  };

  if (!activeSession || !data) {
    return <div className="terminal-shell" style={{ padding: 16 }}>Loading terminal session...</div>;
  }

  const promptPrefix = activeSession.msf.active
    ? `msf6 (${activeSession.msf.module ?? 'sim'}) >`
    : `${activeSession.user}@kali:${activeSession.cwd === '/home/kali' ? '~' : activeSession.cwd}$`;

  return (
    <div className="terminal-shell" onClick={() => inputRef.current?.focus()}>
      <div className="terminal-tabs">
        <div className="row" style={{ gap: 4, overflowX: 'auto' }}>
          {sessions.map((s) => (
            <button
              key={s.id}
              type="button"
              className={`terminal-tab ${s.id === activeSession.id ? 'active' : ''}`}
              onClick={(e) => {
                e.stopPropagation();
                setSelectedSessionId(s.id);
              }}
            >
              <span>{s.title}</span>
              {sessions.length > 1 && (
                <X
                  size={11}
                  onClick={(e) => {
                    e.stopPropagation();
                    void closeTab(s.id);
                  }}
                />
              )}
            </button>
          ))}
          {!compact && (
            <button type="button" className="terminal-tab" onClick={() => void addTab()} title="New terminal tab">
              <Plus size={12} />
            </button>
          )}
        </div>
        <div className="row" style={{ gap: 4 }}>
          <span style={{ fontSize: '0.68rem', color: '#00d6a3', opacity: 0.85 }}>
            {data.state.environments[data.state.activeEnvId].subnet}
          </span>
          <button type="button" className="icon-btn" style={{ width: 24, height: 24 }} onClick={copyLast} title="Copy last output">
            <Copy size={12} />
          </button>
          <button type="button" className="icon-btn" style={{ width: 24, height: 24 }} onClick={() => void execute('clear')} title="Clear (Ctrl+L)">
            <Trash2 size={12} />
          </button>
        </div>
      </div>

      <div className="terminal-output">
        {activeSession.entries.map((ent, idx) => (
          <div key={ent.id} style={{ marginBottom: 10 }}>
            {ent.command && (
              <div style={{ color: '#00d6a3' }}>
                <span style={{ color: '#4388ff' }}>{activeSession.user}@kali</span>:
                <span style={{ color: '#9ab0ca' }}>{ent.cwd === '/home/kali' ? '~' : ent.cwd}</span>$ {' '}
                <span style={{ color: '#eaf0f8', fontWeight: 500 }}>{ent.command}</span>
              </div>
            )}
            {ent.output && (
              <div
                style={{
                  color: ent.isIsolationBlock ? '#ffb547' : ent.isError ? '#ff7b88' : '#d2deee',
                  marginTop: ent.command ? 3 : 0,
                  borderLeft: ent.isIsolationBlock ? '2px solid #ffb547' : undefined,
                  paddingLeft: ent.isIsolationBlock ? 10 : undefined,
                }}
              >
                {data.state.settings.showLineNumbers
                  ? ent.output.split('\n').map((line, li) => `${String(li + 1).padStart(3)} | ${line}`).join('\n')
                  : ent.output}
              </div>
            )}
            {idx === activeSession.entries.length - 1 && ent.hint && data.state.settings.assistanceMode !== 'independent' && (
              <div style={{ color: '#8996a8', fontSize: '0.82em', marginTop: 4 }}>Hint: {ent.hint}</div>
            )}
          </div>
        ))}
        <div ref={endRef} />
      </div>

      {(syntaxHint || (suggestedCommand && data.state.settings.assistanceMode === 'guided')) && (
        <div
          className="row-between"
          style={{
            padding: '5px 12px',
            background: '#0d1522',
            borderTop: '1px solid rgba(137,150,168,0.12)',
            fontSize: '0.73rem',
            color: '#8996a8',
            fontFamily: 'var(--font-sans)',
          }}
        >
          <span className="truncate">{syntaxHint || `Guided suggestion: ${suggestedCommand}`}</span>
          {suggestedCommand && (
            <button
              type="button"
              className="btn btn-sm"
              style={{ padding: '2px 8px', fontSize: '0.7rem' }}
              onClick={(e) => {
                e.stopPropagation();
                setInput(suggestedCommand);
                inputRef.current?.focus();
              }}
            >
              Use Example
            </button>
          )}
        </div>
      )}

      <div className="terminal-prompt-line">
        {suggestions.length > 0 && (
          <div className="terminal-suggest-box">
            {suggestions.map((s) => (
              <button
                key={s}
                type="button"
                className="btn btn-sm"
                style={{ padding: '2px 8px', fontSize: '0.74rem' }}
                onClick={(e) => {
                  e.stopPropagation();
                  const parts = input.split(/\s+/);
                  parts[parts.length - 1] = s;
                  setInput(parts.join(' ') + (s.endsWith('/') ? '' : ' '));
                  setSuggestions([]);
                  inputRef.current?.focus();
                }}
              >
                {s}
              </button>
            ))}
          </div>
        )}
        <span style={{ color: '#00d6a3', fontWeight: 600, whiteSpace: 'nowrap', fontSize: '0.92em' }}>
          {promptPrefix}
        </span>
        <input
          ref={inputRef}
          aria-label="Kali terminal input"
          className="terminal-input"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => void handleKeyDown(e)}
          placeholder={running ? 'Running...' : 'Type a command (e.g. nmap -sn 10.42.0.0/24)...'}
          autoComplete="off"
          spellCheck={false}
        />
      </div>
    </div>
  );
};
