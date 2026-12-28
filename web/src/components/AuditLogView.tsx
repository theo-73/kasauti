import { useMemo, useState } from 'react';
import { shortId } from '../api';
import type { LogEntry } from '../types';

interface AuditLogViewProps {
  logs: LogEntry[];
}

const VERIFY_CMD = 'go run ./cmd/hub -verify-log kasauti.jsonl';

function extractTaskId(entry: LogEntry): string {
  if (!entry.data || typeof entry.data !== 'object') return '';
  const v = (entry.data as Record<string, unknown>).task_id;
  return typeof v === 'string' ? v : '';
}

export function AuditLogView({ logs }: AuditLogViewProps) {
  const [query, setQuery] = useState('');
  const [actionFilter, setActionFilter] = useState('ALL');
  const [copyMsg, setCopyMsg] = useState('');

  const actions = useMemo(() => {
    const s = new Set<string>();
    for (const l of logs) s.add(l.action);
    return Array.from(s).sort();
  }, [logs]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return logs
      .filter((l) => {
        if (actionFilter !== 'ALL' && l.action !== actionFilter) return false;
        if (!q) return true;
        return (
          String(l.seq).includes(q) ||
          l.action.toLowerCase().includes(q) ||
          l.actor.toLowerCase().includes(q) ||
          l.reason.toLowerCase().includes(q) ||
          l.hash.toLowerCase().includes(q) ||
          extractTaskId(l).toLowerCase().includes(q)
        );
      })
      .slice()
      .reverse();
  }, [logs, query, actionFilter]);

  const copyText = async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopyMsg(`Copied ${label}`);
    } catch {
      setCopyMsg('Copy failed — select manually');
    }
    window.setTimeout(() => setCopyMsg(''), 2500);
  };

  return (
    <div className="space-y-6">
      <div className="border-b border-[var(--border-soft)] pb-4 flex flex-wrap items-end justify-between gap-4">
        <div>
          <h2 className="font-display text-2xl tracking-tight text-[var(--ink-primary)]">Audit Log & Hash Chain</h2>
          <p className="mt-1 text-sm text-[var(--ink-secondary)]">
            Append-only SHA-256 hash-chained JSONL log. Every state mutation links <code className="font-mono-num text-xs">prev_hash → hash</code>.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <code className="rounded-lg bg-[var(--surface-subtle)] border border-[var(--border-soft)] px-3 py-2 text-xs font-mono-num text-[var(--ink-primary)]">
            {VERIFY_CMD}
          </code>
          <button
            type="button"
            onClick={() => void copyText(VERIFY_CMD, 'verify command')}
            className="touch-target rounded-lg border border-[var(--border-strong)] bg-[var(--surface-panel)] px-3 text-xs font-medium text-[var(--ink-primary)] hover:bg-[var(--surface-subtle)]"
          >
            Copy
          </button>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <div className="flex-1 min-w-[200px]">
          <label htmlFor="audit-filter-input" className="block text-xs font-medium text-[var(--ink-muted)] mb-1">
            Filter (seq, action, actor, task_id, reason, hash)
          </label>
          <input
            id="audit-filter-input"
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="e.g. step_verify_fail or task_1"
            className="h-[44px] w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface-panel)] px-3 text-sm text-[var(--ink-primary)] placeholder:text-[var(--ink-muted)]"
          />
        </div>
        <div>
          <label htmlFor="audit-action-select" className="block text-xs font-medium text-[var(--ink-muted)] mb-1">
            Action
          </label>
          <select
            id="audit-action-select"
            value={actionFilter}
            onChange={(e) => setActionFilter(e.target.value)}
            className="h-[44px] py-0 leading-[44px] rounded-lg border border-[var(--border-strong)] bg-[var(--surface-panel)] px-3 text-sm font-mono-num text-[var(--ink-primary)]"
          >
            <option value="ALL">ALL ({logs.length})</option>
            {actions.map((a) => (
              <option key={a} value={a}>{a}</option>
            ))}
          </select>
        </div>
        {copyMsg && (
          <span role="status" className="text-xs font-medium text-[var(--ink-secondary)] self-end pb-3">
            {copyMsg}
          </span>
        )}
      </div>

      <p className="text-xs font-mono-num text-[var(--ink-muted)]">
        Showing {filtered.length} of {logs.length} entries (newest first)
      </p>

      {filtered.length === 0 ? (
        <p className="text-sm text-[var(--ink-secondary)] py-6 text-center border-t border-b border-[var(--border-soft)]">
          No audit log entries match the current filter.
        </p>
      ) : (
        <div className="divide-y divide-[var(--border-soft)] border-t border-b border-[var(--border-soft)]">
          {filtered.map((entry) => {
            const taskId = extractTaskId(entry);
            return (
              <article key={entry.seq} className="py-3 space-y-1.5 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono-num font-semibold text-[var(--ink-primary)]">#{entry.seq}</span>
                    <span className="rounded bg-[var(--surface-subtle)] border border-[var(--border-soft)] px-2 py-0.5 font-mono-num font-medium text-[var(--ink-primary)]">
                      {entry.action}
                    </span>
                    <span className="font-mono-num text-[var(--ink-secondary)]">actor: {shortId(entry.actor)}</span>
                    {taskId && <span className="font-mono-num text-[var(--ink-muted)]">task: {taskId}</span>}
                  </div>
                  <span className="font-mono-num text-[var(--ink-muted)]">{entry.time}</span>
                </div>

                <p className="text-[var(--ink-primary)] break-words">{entry.reason}</p>

                <div className="flex flex-wrap items-center justify-between gap-2 font-mono-num text-[11px] text-[var(--ink-muted)]">
                  <span>
                    chain: {shortId(entry.prev_hash)} → {shortId(entry.hash)}
                  </span>
                  <button
                    type="button"
                    onClick={() => void copyText(entry.hash, `hash #${entry.seq}`)}
                    className="touch-target px-2 text-xs font-medium text-[var(--ink-secondary)] underline underline-offset-2 hover:text-[var(--ink-primary)]"
                  >
                    Copy hash
                  </button>
                </div>

                {entry.data !== undefined && (
                  <details className="text-[11px] text-[var(--ink-secondary)]">
                    <summary className="cursor-pointer min-h-[44px] inline-flex items-center font-medium hover:text-[var(--ink-primary)]">
                      Inspect JSON payload
                    </summary>
                    <pre className="mt-1 max-h-72 overflow-y-auto overflow-x-auto rounded-lg border border-[var(--border-soft)] bg-[var(--surface-subtle)] p-3 font-mono-num text-[11px] text-[var(--ink-primary)] whitespace-pre-wrap break-all">
                      {JSON.stringify(entry.data, null, 2)}
                    </pre>
                  </details>
                )}
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
