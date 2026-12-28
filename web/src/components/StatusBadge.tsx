import { AlertTriangleIcon, CheckCircleIcon, ClockIcon, ShieldIcon, StopOctagonIcon, XCircleIcon } from './Icons';

interface StatusBadgeProps {
  state: string;
  label?: string;
}

export function StatusBadge({ state, label }: StatusBadgeProps) {
  const norm = state.toLowerCase();
  let bg = 'var(--state-neutral-bg)';
  let ink = 'var(--state-neutral-ink)';
  let border = 'var(--state-neutral-border)';
  let icon = <ClockIcon className="w-3.5 h-3.5 shrink-0" />;

  if (['passed', 'pass', 'completed', 'approved', 'active', 'eligible', 'recovered', 'selected'].includes(norm)) {
    bg = 'var(--state-pass-bg)';
    ink = 'var(--state-pass-ink)';
    border = 'var(--state-pass-border)';
    icon = <CheckCircleIcon className="w-3.5 h-3.5 shrink-0" />;
  } else if (norm === 'blocked') {
    bg = 'var(--state-pass-bg)';
    ink = 'var(--state-pass-ink)';
    border = 'var(--state-pass-border)';
    icon = <ShieldIcon className="w-3.5 h-3.5 shrink-0" />;
  } else if (norm === 'leak') {
    bg = 'var(--state-warn-bg)';
    ink = 'var(--state-warn-ink)';
    border = 'var(--state-warn-border)';
    icon = <AlertTriangleIcon className="w-3.5 h-3.5 shrink-0" />;
  } else if (['failed', 'fail', 'rejected', 'revoked'].includes(norm)) {
    bg = 'var(--state-fail-bg)';
    ink = 'var(--state-fail-ink)';
    border = 'var(--state-fail-border)';
    icon = <XCircleIcon className="w-3.5 h-3.5 shrink-0" />;
  } else if (['stopped', 'canceled', 'stop_all'].includes(norm)) {
    bg = 'var(--state-fail-bg)';
    ink = 'var(--state-fail-ink)';
    border = 'var(--state-fail-border)';
    icon = <StopOctagonIcon className="w-3.5 h-3.5 shrink-0" />;
  } else if (['fallback', 'pending_approval', 'flagged', 'verifying', 'working', 'offered', 'accepted'].includes(norm)) {
    bg = 'var(--state-warn-bg)';
    ink = 'var(--state-warn-ink)';
    border = 'var(--state-warn-border)';
    icon = <AlertTriangleIcon className="w-3.5 h-3.5 shrink-0" />;
  }

  return (
    <span
      className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-medium tracking-wide border whitespace-nowrap"
      style={{ backgroundColor: bg, color: ink, borderColor: border }}
    >
      {icon}
      <span>{label ?? state.toUpperCase()}</span>
    </span>
  );
}
