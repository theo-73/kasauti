import type { AgentsResponse, Candidate, GraphResponse, LogEntry, Task } from './types';

async function readJson<T>(res: Response): Promise<T> {
  const text = await res.text();
  let parsed: unknown = null;
  try {
    parsed = text ? JSON.parse(text) : null;
  } catch {
    throw new Error(`Invalid JSON response (HTTP ${res.status})`);
  }
  if (!res.ok) {
    let msg = `Request failed (HTTP ${res.status})`;
    if (parsed && typeof parsed === 'object') {
      if ('error' in parsed && (parsed as { error: unknown }).error) {
        msg = String((parsed as { error: unknown }).error);
      } else if ('reason' in parsed && (parsed as { reason: unknown }).reason) {
        msg = String((parsed as { reason: unknown }).reason);
      }
    }
    throw new Error(msg);
  }
  return parsed as T;
}

function authHeaders(token: string): HeadersInit {
  const h: Record<string, string> = { 'Content-Type': 'application/json' };
  if (token.trim()) {
    h.Authorization = `Bearer ${token.trim()}`;
  }
  return h;
}

export async function fetchAgents(): Promise<AgentsResponse> {
  return readJson<AgentsResponse>(await fetch('/agents'));
}

export async function fetchGraph(): Promise<GraphResponse> {
  return readJson<GraphResponse>(await fetch('/graph'));
}

export async function fetchLog(): Promise<{ entries: LogEntry[] }> {
  return readJson<{ entries: LogEntry[] }>(await fetch('/log'));
}

export async function fetchDiscover(skill: string, taskId?: string): Promise<{ candidates: Candidate[] }> {
  const params = new URLSearchParams({ skill });
  if (taskId) params.set('task_id', taskId);
  return readJson<{ candidates: Candidate[] }>(await fetch(`/discover?${params.toString()}`));
}

export async function approveOwner(ownerId: string, token: string): Promise<void> {
  await readJson(await fetch(`/owners/${encodeURIComponent(ownerId)}/approve`, {
    method: 'POST',
    headers: authHeaders(token),
  }));
}

export async function submitTask(csv: string, token: string): Promise<Task> {
  return readJson<Task>(await fetch('/tasks', {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({ csv }),
  }));
}

export async function sendStop(
  scope: 'all' | 'agent' | 'task',
  targetId: string,
  reason: string,
  token: string,
): Promise<void> {
  await readJson(await fetch('/stop', {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({ scope, target_id: targetId, reason }),
  }));
}

export async function revokeKey(keyId: string, token: string): Promise<void> {
  await readJson(await fetch(`/keys/${encodeURIComponent(keyId)}/revoke`, {
    method: 'POST',
    headers: authHeaders(token),
  }));
}

export function formatPaise(paise: number): string {
  const sign = paise < 0 ? '-' : '';
  const abs = Math.abs(paise);
  const whole = Math.floor(abs / 100);
  const frac = String(abs % 100).padStart(2, '0');
  return `${sign}₹${whole}.${frac}`;
}

export function shortId(id?: string): string {
  if (!id) return '—';
  if (id.length <= 14) return id;
  return `${id.slice(0, 10)}…${id.slice(-4)}`;
}
