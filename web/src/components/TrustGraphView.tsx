import { useMemo, useState } from 'react';
import { Background, Controls, MarkerType, Position, ReactFlow, type Edge, type Node } from '@xyflow/react';
import { shortId } from '../api';
import type { GraphEdge, MutualRing, Owner, Review } from '../types';
import { StatusBadge } from './StatusBadge';

interface TrustGraphViewProps {
  owners: Owner[];
  creditedEdges: GraphEdge[];
  attemptedEdges: GraphEdge[];
  rings: MutualRing[];
  reviews: Review[];
}

export function TrustGraphView({ owners, creditedEdges, attemptedEdges, rings, reviews }: TrustGraphViewProps) {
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

  const { nodes, edges } = useMemo(() => {
    const ids = new Set<string>();
    for (const e of [...creditedEdges, ...attemptedEdges]) {
      ids.add(e.from_owner);
      ids.add(e.to_owner);
    }
    const list = Array.from(ids);
    list.sort((a, b) => {
      if (a === 'ow_operator') return -1;
      if (b === 'ow_operator') return 1;
      return a.localeCompare(b);
    });
    const nList: Node[] = list.map((id, idx) => {
      const inRing = ringOwners.has(id);
      const yOffset = idx % 2 === 0 ? 110 : 12;
      return {
        id,
        position: {
          x: idx * 245,
          y: list.length <= 2 ? 80 : yOffset,
        },
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
        data: {
          label: (
            <div className="text-left">
              <div className="text-xs font-semibold text-[var(--ink-primary)]">{ownerLabel(id)}</div>
              <div className="text-[11px] font-mono-num text-[var(--ink-muted)]">{shortId(id)}</div>
              {inRing && (
                <div className="mt-1">
                  <StatusBadge state="flagged" label="RING MEMBER" />
                </div>
              )}
            </div>
          ),
        },
        style: {
          width: 175,
          background: inRing ? 'var(--state-warn-bg)' : 'var(--surface-panel)',
          border: inRing ? '2px solid var(--state-warn-border)' : '1px solid var(--border-strong)',
          borderRadius: 10,
          padding: 10,
        },
      };
    });

    const eList: Edge<GraphEdge & Record<string, unknown>>[] = [...creditedEdges, ...attemptedEdges].map((e, i) => ({
      id: `${e.credited ? 'c' : 'a'}-${i}-${e.from_owner}-${e.to_owner}`,
      source: e.from_owner,
      target: e.to_owner,
      // Use distinct curve types so dual credited + uncredited edges never overlap.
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
    }));

    return { nodes: nList, edges: eList };
  }, [creditedEdges, attemptedEdges, owners, ringOwners]);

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

      <div className="xyflow-shell h-[400px] w-full rounded-xl overflow-hidden">
        {nodes.length === 0 ? (
          <div className="h-full flex items-center justify-center text-sm text-[var(--ink-secondary)]">
            Credit edges appear once tasks are verified.
          </div>
        ) : (
          <ReactFlow
            key={`trust-${nodes.length}-${edges.length}`}
            nodes={nodes}
            edges={edges}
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
            onEdgeClick={(_, edge) => {
              const d = edge.data as GraphEdge | undefined;
              if (d) setSelectedEdge(d);
            }}
            fitView
            fitViewOptions={{ padding: 0.3 }}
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

      {rings.length > 0 && (
        <section className="space-y-2">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--ink-muted)]">Flagged 2-Owner Rings</h3>
          <ul className="divide-y divide-[var(--border-soft)] border-t border-b border-[var(--border-soft)] text-sm">
            {rings.map((r, i) => (
              <li key={i} className="py-2.5 flex flex-wrap items-center justify-between gap-2">
                <span>
                  {ownerLabel(r.owner_a)} ↔ {ownerLabel(r.owner_b)}
                </span>
                <StatusBadge state="flagged" label={`${r.kind.toUpperCase()} RING`} />
              </li>
            ))}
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
                  <span>{shortId(rev.from)} → {shortId(rev.target_agent)} · rating {rev.rating}</span>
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
