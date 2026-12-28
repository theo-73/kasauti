import { useEffect, useState } from 'react';
import { shortId } from '../api';
import type { Agent, Owner } from '../types';
import { KeyIcon, StopOctagonIcon } from './Icons';
import { StatusBadge } from './StatusBadge';

interface AgentsViewProps {
  owners: Owner[];
  agents: Agent[];
  hasToken: boolean;
  onApproveOwner: (ownerId: string) => Promise<void>;
  onStopAgent: (agentId: string) => Promise<void>;
  onRevokeKey: (keyId: string) => Promise<void>;
  onOpenWhy: (opts: { agentId: string; skill?: string }) => void;
}

export function AgentsView({
  owners,
  agents,
  hasToken,
  onApproveOwner,
  onStopAgent,
  onRevokeKey,
  onOpenWhy,
}: AgentsViewProps) {
  const ownerMap = new Map(owners.map((o) => [o.owner_id, o]));
  const [confirmRevoke, setConfirmRevoke] = useState<string>('');

  useEffect(() => {
    if (!confirmRevoke) return;
    const t = setTimeout(() => setConfirmRevoke(''), 4000);
    return () => clearTimeout(t);
  }, [confirmRevoke]);

  return (
    <div className="space-y-8">
      <div className="border-b border-[var(--border-soft)] pb-4">
        <h2 className="font-display text-2xl tracking-tight text-[var(--ink-primary)]">Agents & Owners</h2>
        <p className="mt-1 text-sm text-[var(--ink-secondary)]">
          Identity comes from Ed25519 public keys, never display names. Scores never grant permissions or skip checks.
        </p>
      </div>

      <section className="space-y-3">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--ink-muted)]">Owners ({owners.length})</h3>
        {owners.length === 0 ? (
          <p className="text-sm text-[var(--ink-secondary)]">No owners registered yet.</p>
        ) : (
          <div className="overflow-x-auto border-t border-b border-[var(--border-soft)]">
            <table className="w-full text-left text-sm">
              <thead className="text-xs uppercase tracking-wider text-[var(--ink-muted)] border-b border-[var(--border-soft)]">
                <tr>
                  <th className="py-2.5 pr-4 font-medium">Owner</th>
                  <th className="py-2.5 pr-4 font-medium">Owner ID</th>
                  <th className="py-2.5 pr-4 font-medium">Status</th>
                  <th className="py-2.5 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-soft)]">
                {owners.map((o) => (
                  <tr key={o.owner_id}>
                    <td className="py-3 pr-4 font-medium text-[var(--ink-primary)]">{o.name}</td>
                    <td className="py-3 pr-4 font-mono-num text-xs text-[var(--ink-secondary)]">{o.owner_id}</td>
                    <td className="py-3 pr-4">
                      <StatusBadge state={o.approved ? 'approved' : 'pending_approval'} label={o.approved ? 'APPROVED' : 'PENDING APPROVAL'} />
                    </td>
                    <td className="py-3 text-right">
                      {!o.approved ? (
                        <button
                          type="button"
                          disabled={!hasToken}
                          onClick={() => void onApproveOwner(o.owner_id)}
                          title={hasToken ? 'Approve owner for discovery' : 'Enter operator token first'}
                          className="touch-target rounded-lg px-3.5 text-xs font-semibold disabled:opacity-60 disabled:cursor-not-allowed ui-fade"
                          style={{ backgroundColor: 'var(--surface-inverse)', color: 'var(--ink-inverse)' }}
                        >
                          Approve Owner
                        </button>
                      ) : (
                        <span className="text-xs text-[var(--ink-muted)]">Approved</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="space-y-3">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--ink-muted)]">Registered Agents ({agents.length})</h3>
        {agents.length === 0 ? (
          <p className="text-sm text-[var(--ink-secondary)]">No agents registered yet.</p>
        ) : (
          <div className="overflow-x-auto border-t border-b border-[var(--border-soft)]">
            <table className="w-full text-left text-sm">
              <thead className="text-xs uppercase tracking-wider text-[var(--ink-muted)] border-b border-[var(--border-soft)]">
                <tr>
                  <th className="py-2.5 pr-4 font-medium">Agent & Key</th>
                  <th className="py-2.5 pr-4 font-medium">Owner</th>
                  <th className="py-2.5 pr-4 font-medium">Skills & Perms</th>
                  <th className="py-2.5 pr-4 font-medium">Score (P / F)</th>
                  <th className="py-2.5 pr-4 font-medium">State</th>
                  <th className="py-2.5 font-medium text-right">Controls</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-soft)]">
                {agents.map((a) => {
                  const ow = ownerMap.get(a.owner_id);
                  const state = a.revoked
                    ? 'revoked'
                    : a.stopped
                      ? 'stopped'
                      : ow?.approved
                        ? 'active'
                        : 'pending_approval';
                  const stateLabel = a.revoked
                    ? 'KEY REVOKED'
                    : a.stopped
                      ? 'STOPPED'
                      : ow?.approved
                        ? 'ACTIVE'
                        : 'OWNER PENDING';
                  const armed = confirmRevoke === a.key_id;
                  return (
                    <tr key={a.agent_id}>
                      <td className="py-3 pr-4">
                        <div className="font-medium text-[var(--ink-primary)]">{a.name}</div>
                        <div className="font-mono-num text-xs text-[var(--ink-muted)]">{shortId(a.agent_id)}</div>
                        <div className="font-mono-num text-[11px] text-[var(--ink-muted)]">
                          key {shortId(a.key_id)} · {a.task_count} task(s) · reg #{a.reg_seq}
                        </div>
                      </td>
                      <td className="py-3 pr-4 text-xs text-[var(--ink-secondary)]">
                        <div>{ow?.name ?? 'unknown'}</div>
                        <div className="font-mono-num text-[var(--ink-muted)]">{shortId(a.owner_id)}</div>
                      </td>
                      <td className="py-3 pr-4 text-xs text-[var(--ink-secondary)]">
                        <div>{a.skills.join(', ')}</div>
                        <div className="font-mono-num text-[var(--ink-muted)]">{a.permissions.join(', ')}</div>
                      </td>
                      <td className="py-3 pr-4">
                        <button
                          type="button"
                          onClick={() => onOpenWhy({ agentId: a.agent_id, skill: a.skills[0] })}
                          className="text-left underline decoration-[var(--border-strong)] underline-offset-4 hover:decoration-[var(--accent)]"
                        >
                          <span className="font-semibold font-mono-num text-[var(--ink-primary)]">
                            {a.score.effective_score.toFixed(2)}
                          </span>
                          <span className="ml-2 text-xs font-mono-num text-[var(--ink-muted)]">
                            ({a.score.credited_passes}P / {a.score.failures}F)
                          </span>
                          {a.score.owner_has_failure && (
                            <div className="text-[11px] text-[var(--state-fail-ink)]">
                              owner ceiling {a.score.owner_score.toFixed(2)}
                            </div>
                          )}
                        </button>
                      </td>
                      <td className="py-3 pr-4">
                        <StatusBadge state={state} label={stateLabel} />
                      </td>
                      <td className="py-3 text-right">
                        <div className="inline-flex items-center gap-2">
                          <button
                            type="button"
                            disabled={!hasToken || a.stopped}
                            onClick={() => void onStopAgent(a.agent_id)}
                            className="touch-target inline-flex items-center gap-1.5 rounded-lg border border-[var(--state-fail-border)] px-3 text-xs font-medium text-[var(--state-fail-ink)] hover:bg-[var(--state-fail-bg)] disabled:opacity-60 disabled:cursor-not-allowed ui-fade"
                          >
                            <StopOctagonIcon className="w-3.5 h-3.5" />
                            <span>Stop</span>
                          </button>
                          <button
                            type="button"
                            disabled={!hasToken || a.revoked}
                            onClick={() => {
                              if (!armed) {
                                setConfirmRevoke(a.key_id);
                                return;
                              }
                              setConfirmRevoke('');
                              void onRevokeKey(a.key_id);
                            }}
                            className="touch-target inline-flex items-center gap-1.5 rounded-lg border px-3 text-xs font-medium disabled:opacity-60 disabled:cursor-not-allowed ui-fade"
                            style={
                              armed
                                ? { backgroundColor: 'var(--stop-bg)', color: 'var(--stop-ink)', borderColor: 'var(--stop-bg)' }
                                : { borderColor: 'var(--border-strong)', color: 'var(--ink-primary)' }
                            }
                          >
                            <KeyIcon className="w-3.5 h-3.5" />
                            <span>{armed ? 'Confirm Revoke' : 'Revoke'}</span>
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
