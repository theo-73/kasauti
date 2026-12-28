import { useState } from 'react';
import { RECORDED_ATTACKS, type AttackRecord } from '../attackData';
import { StatusBadge } from './StatusBadge';

export function AttackLabView() {
  const [selectedId, setSelectedId] = useState<AttackRecord['id']>('impersonation');
  const [copyStatus, setCopyStatus] = useState<'idle' | 'ok' | 'fail'>('idle');

  const attack = RECORDED_ATTACKS.find((a) => a.id === selectedId) ?? RECORDED_ATTACKS[0];

  const copyCommand = async () => {
    try {
      await navigator.clipboard.writeText(attack.command);
      setCopyStatus('ok');
      setTimeout(() => setCopyStatus('idle'), 1500);
    } catch {
      setCopyStatus('fail');
      setTimeout(() => setCopyStatus('idle'), 2500);
    }
  };

  const onTabKeyDown = (e: React.KeyboardEvent, idx: number) => {
    if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
    e.preventDefault();
    const delta = e.key === 'ArrowRight' ? 1 : -1;
    const next = RECORDED_ATTACKS[(idx + delta + RECORDED_ATTACKS.length) % RECORDED_ATTACKS.length];
    setSelectedId(next.id);
    document.getElementById(`attack-tab-${next.id}`)?.focus();
  };

  return (
    <div className="space-y-6">
      <div className="border-b border-[var(--border-soft)] pb-4">
        <h2 className="font-display text-2xl tracking-tight text-[var(--ink-primary)]">Attack Lab</h2>
        <p className="mt-1 text-sm text-[var(--ink-secondary)]">
          Recorded outputs from clean-state CLI runs. Reproduce each attack locally—the hub exposes no subprocess endpoint.
        </p>
      </div>

      <div className="flex flex-wrap gap-2" role="tablist" aria-label="Attack scenarios">
        {RECORDED_ATTACKS.map((a, idx) => {
          const active = a.id === attack.id;
          return (
            <button
              key={a.id}
              id={`attack-tab-${a.id}`}
              type="button"
              role="tab"
              tabIndex={active ? 0 : -1}
              aria-selected={active}
              aria-controls={`attack-panel-${a.id}`}
              onClick={() => setSelectedId(a.id)}
              onKeyDown={(e) => onTabKeyDown(e, idx)}
              className="touch-target rounded-lg px-4 text-sm font-medium border ui-fade"
              style={{
                backgroundColor: active ? 'var(--surface-inverse)' : 'var(--surface-panel)',
                color: active ? 'var(--ink-inverse)' : 'var(--ink-primary)',
                borderColor: active ? 'var(--surface-inverse)' : 'var(--border-strong)',
              }}
            >
              {a.title}
            </button>
          );
        })}
      </div>

      <section
        id={`attack-panel-${attack.id}`}
        role="tabpanel"
        aria-labelledby={`attack-tab-${attack.id}`}
        className="space-y-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl bg-[var(--surface-subtle)] p-4">
          <div className="space-y-1 min-w-0">
            <div className="text-xs uppercase tracking-wider text-[var(--ink-muted)]">Reproduce from clean state</div>
            <code className="block font-mono-num text-sm font-semibold text-[var(--ink-primary)] break-all">
              {attack.command}
            </code>
          </div>
          <div className="flex items-center gap-2">
            {copyStatus === 'fail' && (
              <span className="text-xs text-[var(--state-fail-ink)]">Copy failed — select manually</span>
            )}
            <button
              type="button"
              onClick={() => void copyCommand()}
              className="touch-target shrink-0 rounded-lg border border-[var(--border-strong)] bg-[var(--surface-panel)] px-4 text-xs font-semibold text-[var(--ink-primary)] hover:bg-[var(--surface-canvas)] ui-fade"
            >
              {copyStatus === 'ok' ? 'Copied' : 'Copy Command'}
            </button>
          </div>
        </div>

        <p className="text-sm text-[var(--ink-secondary)]">
          {attack.summary}{' '}
          <span className="font-mono-num text-xs text-[var(--ink-muted)]">
            ({attack.logEntries} verified log entries · captured {attack.capturedAt})
          </span>
        </p>

        <div className="overflow-x-auto border-t border-b border-[var(--border-soft)]">
          <table className="w-full text-left text-sm">
            <thead className="text-xs uppercase tracking-wider text-[var(--ink-muted)] border-b border-[var(--border-soft)]">
              <tr>
                <th className="py-2.5 pr-4 font-medium">Attempt</th>
                <th className="py-2.5 pr-4 font-medium">Hub Response</th>
                <th className="py-2.5 pr-4 font-medium">Score Before → After</th>
                <th className="py-2.5 font-medium">Result</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-soft)]">
              {attack.steps.map((s, idx) => (
                <tr key={idx}>
                  <td className="py-3 pr-4 text-[var(--ink-primary)]">{s.attempt}</td>
                  <td className="py-3 pr-4 font-mono-num text-xs text-[var(--ink-secondary)]">{s.response}</td>
                  <td className="py-3 pr-4 font-mono-num text-xs text-[var(--ink-primary)]">{s.scoreChange}</td>
                  <td className="py-3">
                    <StatusBadge state={s.outcome} label={s.outcome.toUpperCase()} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div
          className="rounded-lg p-4 border"
          style={{
            backgroundColor: 'var(--state-warn-bg)',
            borderColor: 'var(--state-warn-border)',
            color: 'var(--state-warn-ink)',
          }}
        >
          <div className="text-xs font-semibold uppercase tracking-wider">What still gets through (documented leak)</div>
          <p className="mt-1 text-sm">{attack.leakNote}</p>
        </div>
      </section>
    </div>
  );
}
