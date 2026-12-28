import { useCallback, useEffect, useRef, useState } from 'react';
import {
  approveOwner,
  fetchAgents,
  fetchGraph,
  fetchLog,
  revokeKey,
  sendStop,
  submitTask,
} from './api';
import type { AgentsResponse, GraphResponse, LogEntry } from './types';
import { AgentsView } from './components/AgentsView';
import { AttackLabView } from './components/AttackLabView';
import { AuditLogView } from './components/AuditLogView';
import { ShieldIcon, StopOctagonIcon, TouchstoneLogo } from './components/Icons';
import { LiveTaskView } from './components/LiveTaskView';
import { StatusBadge } from './components/StatusBadge';
import { TrustGraphView } from './components/TrustGraphView';
import { WhyDrawer } from './components/WhyDrawer';

type Tab = 'task' | 'agents' | 'trust' | 'log' | 'attacks';

export function App() {
  const [tab, setTab] = useState<Tab>('task');
  // Operator token lives strictly in memory — never localStorage, sessionStorage, or URL.
  const [token, setToken] = useState('');
  const [confirmStopAll, setConfirmStopAll] = useState(false);
  const [agentsData, setAgentsData] = useState<AgentsResponse | null>(null);
  const [graphData, setGraphData] = useState<GraphResponse | null>(null);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [sseState, setSseState] = useState<'connecting' | 'live' | 'reconnecting'>('connecting');
  const [sseError, setSseError] = useState<string>('');
  const [feedback, setFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [why, setWhy] = useState<{ open: boolean; skill?: string; taskId?: string; agentId?: string }>({ open: false });
  const closeWhy = useCallback(() => setWhy({ open: false }), []);
  const refreshTimer = useRef<number | null>(null);
  const hasConnectedOnce = useRef(false);

  const refresh = useCallback(async () => {
    try {
      const [a, g, l] = await Promise.all([fetchAgents(), fetchGraph(), fetchLog()]);
      setAgentsData(a);
      setGraphData(g);
      setLogs(l.entries);
      setSseError('');
    } catch (e) {
      setSseError(e instanceof Error ? e.message : 'Failed to reach hub');
    }
  }, []);

  // Debounce burst SSE updates so 20 msg/s never triggers 20 parallel full refreshes.
  const scheduleRefresh = useCallback(() => {
    if (refreshTimer.current !== null) return;
    refreshTimer.current = window.setTimeout(() => {
      refreshTimer.current = null;
      void refresh();
    }, 150);
  }, [refresh]);

  useEffect(() => {
    void refresh();
    const es = new EventSource('/events');
    es.addEventListener('ready', () => {
      setSseState('live');
      if (hasConnectedOnce.current) {
        scheduleRefresh();
      } else {
        hasConnectedOnce.current = true;
      }
    });
    es.addEventListener('log', () => {
      setSseState('live');
      scheduleRefresh();
    });
    es.onerror = () => setSseState('reconnecting');
    return () => {
      es.close();
      if (refreshTimer.current !== null) {
        window.clearTimeout(refreshTimer.current);
      }
    };
  }, [refresh, scheduleRefresh]);

  useEffect(() => {
    if (!confirmStopAll) return;
    const t = window.setTimeout(() => setConfirmStopAll(false), 4000);
    return () => window.clearTimeout(t);
  }, [confirmStopAll]);

  const runAction = async (label: string, fn: () => Promise<void>) => {
    setFeedback(null);
    try {
      await fn();
      setFeedback({ kind: 'ok', text: label });
      await refresh();
    } catch (e) {
      setFeedback({ kind: 'err', text: e instanceof Error ? e.message : 'Action failed' });
    }
  };

  const stopAll = graphData?.stop_all || agentsData?.stop_all || false;
  const owners = agentsData?.owners ?? [];
  const agents = agentsData?.agents ?? [];
  const tasks = graphData?.tasks ?? [];

  const tabs: { id: Tab; label: string }[] = [
    { id: 'task', label: 'Live Task' },
    { id: 'agents', label: `Agents (${agents.length})` },
    { id: 'trust', label: 'Trust Graph' },
    { id: 'log', label: `Audit Log (${logs.length})` },
    { id: 'attacks', label: 'Attack Lab' },
  ];

  const onTabKeyDown = (e: React.KeyboardEvent, idx: number) => {
    if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
    e.preventDefault();
    const delta = e.key === 'ArrowRight' ? 1 : -1;
    const next = tabs[(idx + delta + tabs.length) % tabs.length];
    setTab(next.id);
    document.getElementById(`console-tab-${next.id}`)?.focus();
  };

  return (
    <div className="min-h-screen flex flex-col bg-[var(--surface-canvas)] text-[var(--ink-primary)]">
      <header className="sm:sticky top-0 z-40 border-b border-[var(--border-soft)] bg-[var(--surface-panel)]">
        <div className="mx-auto max-w-7xl px-4 sm:px-6 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <TouchstoneLogo className="w-7 h-7 shrink-0" />
            <div>
              <div className="font-display text-xl leading-none tracking-tight">Kasauti</div>
              <div className="text-[11px] uppercase tracking-widest text-[var(--ink-muted)] mt-0.5">
                Agent Touchstone · Localhost Console
              </div>
            </div>
            <StatusBadge
              state={stopAll ? 'stop_all' : sseState === 'live' ? 'active' : 'pending'}
              label={stopAll ? 'STOPPED ALL' : sseState === 'live' ? 'LIVE SSE' : sseState.toUpperCase()}
            />
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div className="flex items-center gap-1 rounded-lg border border-[var(--border-strong)] bg-[var(--surface-canvas)] pl-2.5 pr-1">
              <ShieldIcon className="w-4 h-4 text-[var(--ink-muted)] shrink-0" />
              <label htmlFor="operator-token-input" className="sr-only">Operator token</label>
              <input
                id="operator-token-input"
                type="password"
                value={token}
                onChange={(e) => {
                  setToken(e.target.value);
                  setConfirmStopAll(false);
                }}
                placeholder="Operator token (memory only)"
                autoComplete="off"
                className="h-[44px] w-44 sm:w-52 bg-transparent text-xs font-mono-num text-[var(--ink-primary)] placeholder:text-[var(--ink-muted)] focus:outline-none"
              />
              {token && (
                <button
                  type="button"
                  onClick={() => {
                    setToken('');
                    setConfirmStopAll(false);
                  }}
                  aria-label="Clear operator token"
                  className="touch-target px-2 text-xs font-medium text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]"
                >
                  Clear
                </button>
              )}
            </div>

            <button
              type="button"
              onClick={() => {
                if (!confirmStopAll) {
                  setConfirmStopAll(true);
                  return;
                }
                setConfirmStopAll(false);
                void runAction('STOP ALL executed; further messages refused.', () =>
                  sendStop('all', '', 'operator pressed STOP ALL', token),
                );
              }}
              disabled={!token.trim() || stopAll}
              title={token.trim() ? 'Halt every agent and task immediately (click twice to confirm)' : 'Enter operator token first'}
              className="touch-target stop-btn inline-flex items-center gap-2 rounded-lg px-4 text-sm font-semibold tracking-wide disabled:opacity-60 disabled:cursor-not-allowed ui-fade"
            >
              <StopOctagonIcon className="w-4 h-4" />
              <span>{confirmStopAll ? 'Confirm STOP ALL?' : 'STOP ALL'}</span>
            </button>
          </div>
        </div>

        <nav className="mx-auto max-w-7xl px-4 sm:px-6 flex items-center gap-1 overflow-x-auto" role="tablist" aria-label="Console views">
          {tabs.map((t, idx) => {
            const active = tab === t.id;
            return (
              <button
                key={t.id}
                id={`console-tab-${t.id}`}
                type="button"
                role="tab"
                tabIndex={active ? 0 : -1}
                aria-selected={active}
                aria-controls={`console-panel-${t.id}`}
                onClick={() => {
                  setTab(t.id);
                  window.scrollTo({ top: 0 });
                }}
                onKeyDown={(e) => onTabKeyDown(e, idx)}
                className="touch-target shrink-0 px-4 text-sm font-medium border-b-2 whitespace-nowrap ui-fade"
                style={{
                  borderColor: active ? 'var(--accent)' : 'transparent',
                  color: active ? 'var(--ink-primary)' : 'var(--ink-secondary)',
                }}
              >
                {t.label}
              </button>
            );
          })}
        </nav>
      </header>

      <main className="mx-auto w-full max-w-7xl flex-1 px-4 sm:px-6 py-7 space-y-5">
        {sseError && (
          <div
            role="status"
            className="rounded-lg px-4 py-2 text-xs border flex items-center justify-between gap-4"
            style={{
              backgroundColor: 'var(--state-warn-bg)',
              borderColor: 'var(--state-warn-border)',
              color: 'var(--state-warn-ink)',
            }}
          >
            <span className="break-words">Background sync warning: {sseError}</span>
            <button type="button" onClick={() => void refresh()} className="touch-target px-2 text-xs font-semibold underline shrink-0">
              Retry
            </button>
          </div>
        )}

        {feedback && (
          <div
            role={feedback.kind === 'err' ? 'alert' : 'status'}
            className="rounded-lg px-4 py-3 text-sm border flex items-center justify-between gap-4"
            style={{
              backgroundColor: feedback.kind === 'err' ? 'var(--state-fail-bg)' : 'var(--state-pass-bg)',
              borderColor: feedback.kind === 'err' ? 'var(--state-fail-border)' : 'var(--state-pass-border)',
              color: feedback.kind === 'err' ? 'var(--state-fail-ink)' : 'var(--state-pass-ink)',
            }}
          >
            <span className="break-words">{feedback.text}</span>
            <button type="button" onClick={() => setFeedback(null)} className="touch-target px-2 text-xs font-semibold underline shrink-0">
              Dismiss
            </button>
          </div>
        )}

        <div id={`console-panel-${tab}`} role="tabpanel" aria-labelledby={`console-tab-${tab}`}>
          {tab === 'task' && (
            <LiveTaskView
              tasks={tasks}
              owners={owners}
              agents={agents}
              hasToken={Boolean(token.trim())}
              onSubmitTask={(csv) =>
                runAction('Task submitted to hub.', async () => {
                  await submitTask(csv, token);
                })
              }
              onStopTask={(taskId) =>
                runAction(`Stopped task ${taskId}.`, () =>
                  sendStop('task', taskId, 'operator stopped task from console', token),
                )
              }
              onOpenWhy={(opts) => setWhy({ open: true, ...opts })}
            />
          )}

          {tab === 'agents' && (
            <AgentsView
              owners={owners}
              agents={agents}
              hasToken={Boolean(token.trim())}
              onApproveOwner={(id) =>
                runAction(`Approved owner ${id}.`, () => approveOwner(id, token))
              }
              onStopAgent={(id) =>
                runAction(`Stopped agent ${id}.`, () =>
                  sendStop('agent', id, 'operator stopped agent from console', token),
                )
              }
              onRevokeKey={(keyId) =>
                runAction(`Revoked key ${keyId}.`, () => revokeKey(keyId, token))
              }
              onOpenWhy={(opts) => setWhy({ open: true, ...opts })}
            />
          )}

          {tab === 'trust' && (
            <TrustGraphView
              owners={owners}
              agents={agents}
              logs={logs}
              creditedEdges={graphData?.credited_edges ?? []}
              attemptedEdges={graphData?.attempted_edges ?? []}
              rings={graphData?.rings ?? []}
              reviews={graphData?.reviews ?? []}
            />
          )}

          {tab === 'log' && <AuditLogView logs={logs} />}

          {tab === 'attacks' && <AttackLabView />}
        </div>
      </main>

      <footer className="border-t border-[var(--border-soft)] py-4 px-4 sm:px-6 text-xs text-[var(--ink-muted)]">
        <div className="mx-auto max-w-7xl flex flex-wrap justify-between gap-2">
          <span className="font-mono-num">
            Hub key: {agentsData?.hub_key_id || '—'} · Audit log entries: {logs.length}
          </span>
          <span>Listen: 127.0.0.1 only · Token stays in browser memory · Offline build embedded in Go binary</span>
        </div>
      </footer>

      <WhyDrawer
        open={why.open}
        skill={why.skill}
        taskId={why.taskId}
        agentId={why.agentId}
        agents={agents}
        logs={logs}
        onClose={closeWhy}
      />
    </div>
  );
}
