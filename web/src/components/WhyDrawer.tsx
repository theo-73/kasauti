import { useEffect, useMemo, useState } from 'react';
import { fetchDiscover, shortId } from '../api';
import type { Agent, Candidate, LogEntry } from '../types';
import { CloseIcon } from './Icons';
import { StatusBadge } from './StatusBadge';

interface WhyDrawerProps {
  open: boolean;
  skill?: string;
  taskId?: string;
  agentId?: string;
  agents: Agent[];
  logs: LogEntry[];
  onClose: () => void;
}

function logDataField(entry: LogEntry, field: string): unknown {
  if (!entry.data || typeof entry.data !== 'object') return undefined;
  return (entry.data as Record<string, unknown>)[field];
}

export function WhyDrawer({ open, skill, taskId, agentId, agents, logs, onClose }: WhyDrawerProps) {
  const [activeSkill, setActiveSkill] = useState(skill || 'analyse');
  const [mode, setMode] = useState<'snapshot' | 'live'>('snapshot');
  const [liveCandidates, setLiveCandidates] = useState<Candidate[]>([]);
  const [err, setErr] = useState('');

  useEffect(() => {
    if (skill) setActiveSkill(skill);
    setMode(taskId ? 'snapshot' : 'live');
  }, [skill, taskId, open]);

  // Save/restore focus, move focus to close button, trap Tab, and handle Escape.
  useEffect(() => {
    if (!open) return;
    const prev = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const drawer = document.getElementById('why-drawer-panel');
    const closeBtn = document.getElementById('why-drawer-close');
    closeBtn?.focus();

    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
        return;
      }
      if (e.key === 'Tab' && drawer) {
        const focusables = drawer.querySelectorAll<HTMLElement>(
          'button:not([disabled]), select:not([disabled]), input:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])',
        );
        if (focusables.length === 0) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('keydown', onKey);
      prev?.focus();
    };
  }, [open, onClose]);

  const snapshot = useMemo(() => {
    if (!taskId) return null;
    for (let i = logs.length - 1; i >= 0; i--) {
      const l = logs[i];
      if (l.action === 'discover' && logDataField(l, 'task_id') === taskId && logDataField(l, 'step') === activeSkill) {
        const rawCands = logDataField(l, 'candidates');
        if (Array.isArray(rawCands)) {
          return { seq: l.seq, candidates: rawCands as Candidate[] };
        }
      }
    }
    return null;
  }, [logs, taskId, activeSkill]);

  useEffect(() => {
    if (!open || (mode === 'snapshot' && snapshot)) return;
    let cancelled = false;
    setErr('');
    fetchDiscover(activeSkill, taskId)
      .then((res) => {
        if (!cancelled) setLiveCandidates(res.candidates);
      })
      .catch((e: Error) => {
        if (!cancelled) setErr(e.message);
      });
    return () => {
      cancelled = true;
    };
  }, [open, mode, snapshot, activeSkill, taskId]);

  if (!open) return null;

  const showingSnapshot = mode === 'snapshot' && snapshot !== null;
  const candidates = showingSnapshot ? snapshot.candidates : liveCandidates;

  const focusedAgent = agents.find((a) => a.agent_id === agentId);
  const events = focusedAgent?.score.events ?? [];
  const linkedSeqs = new Set(events.map((ev) => ev.log_seq));
  const relatedLogs = logs
    .filter((l) => linkedSeqs.has(l.seq) || (taskId && logDataField(l, 'task_id') === taskId))
    .slice(-20)
    .reverse();

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end"
      style={{ backgroundColor: 'color-mix(in oklch, var(--surface-inverse) 32%, transparent)' }}
      role="dialog"
      aria-modal="true"
      aria-label="Why this agent and score evidence"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        id="why-drawer-panel"
        className="w-full max-w-xl bg-[var(--surface-panel)] h-full overflow-y-auto border-l border-[var(--border-strong)] p-6 space-y-6"
      >
        <div className="flex items-start justify-between gap-4 border-b border-[var(--border-soft)] pb-4">
          <div>
            <h2 className="font-display text-xl text-[var(--ink-primary)]">Why This Agent</h2>
            <p className="mt-1 text-xs text-[var(--ink-secondary)]">
              Discovery order: eligible first → exact effective score → fewer tasks → earlier registration.
            </p>
          </div>
          <button
            id="why-drawer-close"
            type="button"
            onClick={onClose}
            aria-label="Close Why drawer"
            className="touch-target inline-flex items-center justify-center rounded-lg border border-[var(--border-strong)] text-[var(--ink-primary)] hover:bg-[var(--surface-subtle)]"
          >
            <CloseIcon />
          </button>
        </div>

        <section className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--ink-muted)]">
              {showingSnapshot ? `Logged selection snapshot (log #${snapshot.seq})` : 'Current live ranking'}
            </h3>
            <div className="flex items-center gap-2">
              {snapshot && (
                <button
                  type="button"
                  onClick={() => setMode((m) => (m === 'snapshot' ? 'live' : 'snapshot'))}
                  className="touch-target rounded-md border border-[var(--border-strong)] bg-[var(--surface-canvas)] px-3 text-xs font-medium text-[var(--ink-primary)] hover:bg-[var(--surface-subtle)]"
                >
                  {mode === 'snapshot' ? 'Show live ranking' : 'Show logged snapshot'}
                </button>
              )}
              <select
                aria-label="Filter discovery by skill"
                value={activeSkill}
                onChange={(e) => setActiveSkill(e.target.value)}
                className="touch-target h-[44px] py-0 rounded-md border border-[var(--border-strong)] bg-[var(--surface-canvas)] px-2.5 text-xs"
              >
                <option value="clean">clean</option>
                <option value="analyse">analyse</option>
                <option value="report">report</option>
              </select>
            </div>
          </div>
          {err && <p className="text-xs text-[var(--state-fail-ink)]">{err}</p>}
          <div className="overflow-x-auto border-t border-b border-[var(--border-soft)]">
            <table className="w-full text-left text-xs">
              <thead className="text-[var(--ink-muted)] uppercase border-b border-[var(--border-soft)]">
                <tr>
                  <th className="py-2 pr-2 font-medium">Agent</th>
                  <th className="py-2 pr-2 font-medium">Score</th>
                  <th className="py-2 pr-2 font-medium">Tasks</th>
                  <th className="py-2 font-medium">Status / Reason</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-soft)]">
                {candidates.map((c) => (
                  <tr key={c.agent_id}>
                    <td className="py-2.5 pr-2">
                      <div className="font-medium text-[var(--ink-primary)]">{c.name}</div>
                      <div className="font-mono-num text-[var(--ink-muted)]">{shortId(c.agent_id)}</div>
                    </td>
                    <td className="py-2.5 pr-2 font-mono-num">
                      {c.score.toFixed(2)}
                      <div className="text-[var(--ink-muted)]">raw {c.raw_score.toFixed(2)}</div>
                    </td>
                    <td className="py-2.5 pr-2 font-mono-num">{c.task_count} (reg #{c.reg_seq})</td>
                    <td className="py-2.5">
                      <StatusBadge
                        state={c.selected ? 'selected' : c.eligible ? 'eligible' : 'blocked'}
                        label={c.selected ? 'WINNER' : c.eligible ? 'ELIGIBLE' : c.exclude_reason || 'EXCLUDED'}
                      />
                    </td>
                  </tr>
                ))}
                {candidates.length === 0 && (
                  <tr>
                    <td colSpan={4} className="py-4 text-center text-[var(--ink-muted)]">No candidates registered.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>

        {focusedAgent && (
          <section className="space-y-3">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--ink-muted)]">
              Score History — {focusedAgent.name} ({focusedAgent.score.effective_score.toFixed(2)})
            </h3>
            {events.length === 0 ? (
              <p className="text-xs text-[var(--ink-secondary)]">No verdicts recorded yet; new agents start at 0.50.</p>
            ) : (
              <ul className="divide-y divide-[var(--border-soft)] border-t border-b border-[var(--border-soft)]">
                {[...events].reverse().map((ev, idx) => (
                  <li key={`${ev.log_seq}-${idx}`} className="py-2.5 text-xs space-y-0.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-[var(--ink-primary)]">
                        {ev.kind}
                        {ev.task_id ? ` · ${ev.task_id}` : ''}
                        {ev.step ? `/${ev.step}` : ''}
                      </span>
                      <span className="font-mono-num text-[var(--ink-primary)]">
                        {ev.before.toFixed(2)} → {ev.after.toFixed(2)} (log #{ev.log_seq})
                      </span>
                    </div>
                    <p className="text-[var(--ink-secondary)] break-words">{ev.reason}</p>
                  </li>
                ))}
              </ul>
            )}
          </section>
        )}

        <section className="space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--ink-muted)]">
            Linked Hash-Chained Log Entries
          </h3>
          {relatedLogs.length === 0 ? (
            <p className="text-xs text-[var(--ink-secondary)]">No linked entries yet.</p>
          ) : (
            <ul className="divide-y divide-[var(--border-soft)] border-t border-b border-[var(--border-soft)]">
              {relatedLogs.map((l) => (
                <li key={l.seq} className="py-2 text-xs space-y-0.5">
                  <div className="flex justify-between gap-2">
                    <span className="font-mono-num font-semibold">#{l.seq} {l.action}</span>
                    <span className="font-mono-num text-[var(--ink-muted)]">{shortId(l.hash)}</span>
                  </div>
                  <p className="text-[var(--ink-secondary)] break-words">{l.reason}</p>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </div>
  );
}
