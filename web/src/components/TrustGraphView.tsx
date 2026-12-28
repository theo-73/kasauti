import { useMemo, useState } from 'react';
import { Background, Controls, Handle, MarkerType, Position, ReactFlow, type Edge, type Node, type NodeProps } from '@xyflow/react';
import { shortId } from '../api';
import type { Agent, GraphEdge, LogEntry, MutualRing, Owner, Review } from '../types';
import { StatusBadge } from './StatusBadge';

interface TrustGraphViewProps {
  owners: Owner[];
  agents: Agent[];
  logs: LogEntry[];
  creditedEdges: GraphEdge[];
  attemptedEdges: GraphEdge[];
  rings: MutualRing[];
  reviews: Review[];
}

interface OwnerNodeData extends Record<string, unknown> {
  label: string;
  id: string;
  inRing: boolean;
  selfCount: number;
}

function OwnerNode({ data }: NodeProps<Node<OwnerNodeData>>) {
  return (
    <div
      className="text-left rounded-[10px] p-2.5 w-[180px]"
      style={{
        background: data.inRing ? 'var(--state-warn-bg)' : 'var(--surface-panel)',
        border: data.inRing ? '2px solid var(--state-warn-border)' : '1px solid var(--border-strong)',
      }}
    >
      <Handle id="left-tgt" type="target" position={Position.Left} />
      <Handle id="right-src" type="source" position={Position.Right} />
      <Handle id="top-src-c" type="source" position={Position.Top} style={{ left: '25%' }} />
      <Handle id="top-tgt-c" type="target" position={Position.Top} style={{ left: '75%' }} />
      <Handle id="top-src-u" type="source" position={Position.Top} style={{ left: '40%' }} />
      <Handle id="top-tgt-u" type="target" position={Position.Top} style={{ left: '60%' }} />
      <Handle id="bottom-src" type="source" position={Position.Bottom} style={{ left: '65%' }} />
      <Handle id="bottom-tgt" type="target" position={Position.Bottom} style={{ left: '35%' }} />
      <div className="text-xs font-semibold text-[var(--ink-primary)] truncate">{data.label}</div>
      <div className="text-[11px] font-mono-num text-[var(--ink-muted)]">{shortId(data.id)}</div>
      {(data.inRing || data.selfCount > 0) && (
        <div className="mt-1.5 flex flex-wrap gap-1">
          {data.inRing && <StatusBadge state="flagged" label="RING MEMBER" />}
          {data.selfCount > 0 && <StatusBadge state="pending_approval" label={`SELF ×${data.selfCount}`} />}
        </div>
      )}
    </div>
  );
}

const nodeTypes = { owner: OwnerNode };

function logStrField(entry: LogEntry, key: string): string {
  if (!entry.data || typeof entry.data !== 'object') return '';
  const v = (entry.data as Record<string, unknown>)[key];
  return typeof v === 'string' ? v : '';
}

export function TrustGraphView({ owners, agents, logs, creditedEdges, attemptedEdges, rings, reviews }: TrustGraphViewProps) {
  const [selectedEdge, setSelectedEdge] = useState<GraphEdge | null>(null);

  const ringOwners = useMemo(() => {
    const s = new Set<string>();
    for (const r of rings) {
      s.add(r.owner_a);
      s.add(r.owner_b);
    }
    return s;
  }, [rings]);

  const ownerLabel = (id: string) => {
    if (id === 'ow_operator') return 'Operator (root)';
    return owners.find((o) => o.owner_id === id)?.name ?? shortId(id);
  };

  const agentLabel = (id: string) => {
    const a = agents.find((x) => x.agent_id === id);
    return a ? `${a.name} (${shortId(id)})` : shortId(id);
  };

  const allEdges = useMemo(() => [...creditedEdges, ...attemptedEdges], [creditedEdges, attemptedEdges]);

  const { nodes, edges } = useMemo(() => {
    const ids = new Set<string>();
    const selfCounts = new Map<string, number>();
    for (const e of allEdges) {
      ids.add(e.from_owner);
      ids.add(e.to_owner);
      if (e.from_owner === e.to_owner) {
        selfCounts.set(e.from_owner, (selfCounts.get(e.from_owner) ?? 0) + e.count);
      }
    }
    const list = Array.from(ids);
    list.sort((a, b) => {
      if (a === 'ow_operator') return -1;
      if (b === 'ow_operator') return 1;
      return a.localeCompare(b);
    });
    const idxMap = new Map(list.map((id, i) => [id, i]));

    const nList: Node<OwnerNodeData>[] = list.map((id, idx) => ({
      id,
      type: 'owner',
      position: {
        x: idx * 255,
        y: list.length <= 2 ? 120 : idx % 2 === 0 ? 150 : 60,
      },
      data: {
        label: ownerLabel(id),
        id,
        inRing: ringOwners.has(id),
        selfCount: selfCounts.get(id) ?? 0,
      },
    }));

    const eList: Edge<GraphEdge & Record<string, unknown>>[] = allEdges
      .filter((e) => e.from_owner !== e.to_owner)
      .map((e, i) => {
        const fromIdx = idxMap.get(e.from_owner) ?? 0;
        const toIdx = idxMap.get(e.to_owner) ?? 0;
        const reverse = fromIdx > toIdx;
        // Separate reverse/dual arrows across distinct handle lanes so none stack identically.
        const sourceHandle = reverse ? (e.credited ? 'top-src-c' : 'top-src-u') : e.credited ? 'right-src' : 'bottom-src';
        const targetHandle = reverse ? (e.credited ? 'top-tgt-c' : 'top-tgt-u') : e.credited ? 'left-tgt' : 'bottom-tgt';
        return {
          id: `${e.credited ? 'c' : 'a'}-${i}-${e.from_owner}-${e.to_owner}`,
          source: e.from_owner,
          target: e.to_owner,
          sourceHandle,
          targetHandle,
          type: e.credited ? 'smoothstep' : 'simplebezier',
          label: `${e.credited ? 'credited' : 'uncredited'} ×${e.count}`,
          data: { ...e },
          markerEnd: {
            type: MarkerType.ArrowClosed,
            color: e.credited ? 'var(--state-pass-ink)' : 'var(--state-warn-ink)',
          },
          style: {
            stroke: e.credited ? 'var(--state-pass-ink)' : 'var(--state-warn-ink)',
            strokeWidth: e.credited ? 2 : 1.75,
            strokeDasharray: e.credited ? undefined : '5 4',
          },
        };
      });

    return { nodes: nList, edges: eList };
  }, [allEdges, owners, ringOwners]);

  // Link ring members to step_verify_pass log sequence numbers for human review.
  const ringSeqs = useMemo(() => {
    const out = new Map<string, number[]>();
    if (rings.length === 0) return out;
    const ownerOfAgent = new Map(agents.map((a) => [a.agent_id, a.owner_id]));
    const ringSet = (a: string, b: string) => [a, b].sort().join('|');
    const wanted = new Set(rings.map((r) => ringSet(r.owner_a, r.owner_b)));
    for (const l of logs) {
      if (l.action !== 'step_verify_pass') continue;
      const ag = logStrField(l, 'agent_id');
      const toOw = ownerOfAgent.get(ag);
      const fromOw = logStrField(l, 'requester_owner');
      if (!toOw) continue;
      if (fromOw) {
        const k = ringSet(fromOw, toOw);
        if (wanted.has(k) && fromOw !== toOw) {
          const arr = out.get(k) ?? [];
          arr.push(l.seq);
          out.set(k, arr);
        }
        continue;
      }
      // Fallback for older logs without requester_owner.
      for (const r of rings) {
        if (toOw === r.owner_a || toOw === r.owner_b) {
          const k = ringSet(r.owner_a, r.owner_b);
          if (wanted.has(k)) {
            const arr = out.get(k) ?? [];
            arr.push(l.seq);
            out.set(k, arr);
          }
        }
      }
    }
    return out;
  }, [rings, logs, agents]);

  return (
    <div className="space-y-6">
      <div className="border-b border-[var(--border-soft)] pb-4 flex flex-wrap items-end justify-between gap-4">
        <div>
          <h2 className="font-display text-2xl tracking-tight text-[var(--ink-primary)]">Trust Graph & Ring Flags</h2>
          <p className="mt-1 text-sm text-[var(--ink-secondary)]">
            Solid edges show operator-rooted credited passes; dashed edges show uncredited self-dealing, capped, or peer attempts.
          </p>
        </div>
        <StatusBadge
          state={rings.length > 0 ? 'flagged' : 'approved'}
          label={rings.length > 0 ? `${rings.length} MUTUAL RING(S)` : 'NO RINGS DETECTED'}
        />
      </div>

      <div className="xyflow-shell h-[420px] w-full rounded-xl overflow-hidden">
        {nodes.length === 0 ? (
          <div className="h-full flex items-center justify-center text-sm text-[var(--ink-secondary)]">
            Credit edges appear once tasks are verified.
          </div>
        ) : (
          <ReactFlow
            key={`trust-${nodes.length}-${edges.length}`}
            nodes={nodes}
            edges={edges}
            nodeTypes={nodeTypes}
            forceColorMode="light"
            nodesDraggable={false}
            nodesConnectable={false}
            nodesFocusable
            edgesFocusable
            ariaLabelConfig={{
              'controls.ariaLabel': 'Trust graph controls',
              'controls.zoomIn.ariaLabel': 'Zoom in trust graph',
              'controls.zoomOut.ariaLabel': 'Zoom out trust graph',
              'controls.fitView.ariaLabel': 'Fit trust graph to view',
            }}
            onPaneClick={() => setSelectedEdge(null)}
            onEdgeClick={(_, edge) => {
              const d = edge.data as GraphEdge | undefined;
              if (d) setSelectedEdge(d);
            }}
            fitView
            minZoom={0.25}
            fitViewOptions={{ padding: '14%' }}
            proOptions={{ hideAttribution: true }}
          >
            <Background gap={22} size={1} color="var(--border-soft)" />
            <Controls showInteractive={false} />
          </ReactFlow>
        )}
      </div>

      {selectedEdge && (
        <div className="rounded-lg bg-[var(--surface-subtle)] p-4 flex flex-wrap items-center justify-between gap-2 text-sm">
          <div>
            <span className="font-semibold">{ownerLabel(selectedEdge.from_owner)}</span> →{' '}
            <span className="font-semibold">{ownerLabel(selectedEdge.to_owner)}</span>{' '}
            <span className="font-mono-num text-xs text-[var(--ink-muted)]">({selectedEdge.count}×)</span>
          </div>
          <StatusBadge state={selectedEdge.credited ? 'approved' : 'flagged'} label={selectedEdge.credited ? 'CREDITED' : 'UNCREDITED (+0)'} />
        </div>
      )}

      {allEdges.length > 0 && (
        <section className="space-y-2">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--ink-muted)]">
            Credit Edge Summary (accessible table)
          </h3>
          <div className="overflow-x-auto border-t border-b border-[var(--border-soft)]">
            <table className="w-full text-left text-xs">
              <thead className="text-[var(--ink-muted)] uppercase border-b border-[var(--border-soft)]">
                <tr>
                  <th className="py-2 pr-3 font-medium">From Owner</th>
                  <th className="py-2 pr-3 font-medium">To Owner</th>
                  <th className="py-2 pr-3 font-medium">Count</th>
                  <th className="py-2 font-medium">Credit Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-soft)]">
                {allEdges.map((e, i) => (
                  <tr key={`${e.credited ? 'c' : 'a'}-row-${i}`}>
                    <td className="py-2 pr-3 text-[var(--ink-primary)]">{ownerLabel(e.from_owner)}</td>
                    <td className="py-2 pr-3 text-[var(--ink-primary)]">{ownerLabel(e.to_owner)}</td>
                    <td className="py-2 pr-3 font-mono-num">{e.count}×</td>
                    <td className="py-2">
                      <StatusBadge
                        state={e.credited ? 'approved' : 'flagged'}
                        label={e.from_owner === e.to_owner ? 'SELF (+0)' : e.credited ? 'CREDITED' : 'UNCREDITED (+0)'}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {rings.length > 0 && (
        <section className="space-y-2">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--ink-muted)]">Flagged 2-Owner Rings</h3>
          <ul className="divide-y divide-[var(--border-soft)] border-t border-b border-[var(--border-soft)] text-sm">
            {rings.map((r, i) => {
              const key = [r.owner_a, r.owner_b].sort().join('|');
              const seqs = ringSeqs.get(key) ?? [];
              return (
                <li key={i} className="py-2.5 flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <span>{ownerLabel(r.owner_a)} ↔ {ownerLabel(r.owner_b)}</span>
                    {seqs.length > 0 && (
                      <span className="ml-2 text-xs font-mono-num text-[var(--ink-muted)]">
                        (logs #{seqs.join(', #')})
                      </span>
                    )}
                  </div>
                  <StatusBadge state="flagged" label={`${r.kind.toUpperCase()} RING`} />
                </li>
              );
            })}
          </ul>
        </section>
      )}

      <section className="space-y-2">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--ink-muted)]">
          Stored Text Reviews ({reviews.length} — worth zero reputation)
        </h3>
        {reviews.length === 0 ? (
          <p className="text-sm text-[var(--ink-secondary)]">No text reviews submitted.</p>
        ) : (
          <ul className="divide-y divide-[var(--border-soft)] border-t border-b border-[var(--border-soft)] text-sm">
            {reviews.map((rev) => (
              <li key={rev.log_seq} className="py-2.5 space-y-0.5">
                <div className="flex flex-wrap justify-between gap-2 text-xs text-[var(--ink-muted)] font-mono-num">
                  <span>{agentLabel(rev.from)} → {agentLabel(rev.target_agent)} · rating {rev.rating}</span>
                  <span>weight 0 · log #{rev.log_seq}</span>
                </div>
                <p className="text-[var(--ink-primary)] break-words">{rev.text}</p>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
