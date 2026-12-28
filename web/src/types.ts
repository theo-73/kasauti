export interface ScoreEvent {
  agent_id: string;
  owner_id: string;
  task_id?: string;
  step?: string;
  kind: string;
  reason: string;
  before: number;
  after: number;
  log_seq: number;
}

export interface ScoreView {
  agent_id: string;
  owner_id: string;
  credited_passes: number;
  failures: number;
  raw_score: number;
  owner_score: number;
  owner_has_failure: boolean;
  effective_score: number;
  events?: ScoreEvent[];
}

export interface Owner {
  owner_id: string;
  name: string;
  public_key: string;
  approved: boolean;
  reg_seq: number;
}

export interface Agent {
  agent_id: string;
  key_id: string;
  name: string;
  owner_id: string;
  skills: string[];
  permissions: string[];
  public_key: string;
  revoked: boolean;
  stopped: boolean;
  reg_seq: number;
  task_count: number;
  score: ScoreView;
}

export interface StepRecord {
  step: string;
  status: string;
  assigned_agent?: string;
  requester_owner?: string;
  grant_id?: string;
  attempts: number;
  reassignments: number;
  excluded_agents?: string[];
  accepted_at?: string;
  offered_at?: string;
  verdict?: string;
  reason?: string;
  log_seq?: number;
}

export interface SalesStats {
  rows_in: number;
  kept: number;
  dropped_total: number;
  dropped_by_reason: Record<string, number>;
  total_paise: number;
  by_region: Record<string, number>;
  by_month: Record<string, number>;
}

export interface CleanSummary {
  rows_in: number;
  kept: number;
  dropped_total: number;
  dropped_by_reason: Record<string, number>;
}

export interface Task {
  id: string;
  state: string;
  started_by_operator: boolean;
  requester_owner: string;
  lead_agent_id?: string;
  created_at: string;
  updated_at: string;
  reason?: string;
  steps: Record<string, StepRecord>;
  clean_summary?: CleanSummary;
  report_template?: string;
  final_report?: string;
  used_fallback?: boolean;
  stats?: SalesStats;
}

export interface GraphEdge {
  from_owner: string;
  to_owner: string;
  count: number;
  credited: boolean;
}

export interface MutualRing {
  owner_a: string;
  owner_b: string;
  kind: 'credited' | 'attempted';
}

export interface Review {
  from: string;
  target_agent: string;
  task_id: string;
  rating: number;
  text: string;
  log_seq: number;
}

export interface Candidate {
  agent_id: string;
  name: string;
  owner_id: string;
  score: number;
  raw_score: number;
  owner_score: number;
  owner_has_failure: boolean;
  credited_passes: number;
  failures: number;
  task_count: number;
  reg_seq: number;
  eligible: boolean;
  selected: boolean;
  exclude_reason?: string;
}

export interface LogEntry {
  seq: number;
  time: string;
  prev_hash: string;
  hash: string;
  actor: string;
  action: string;
  reason: string;
  data?: unknown;
}

export interface AgentsResponse {
  hub_key_id: string;
  hub_public_key: string;
  stop_all: boolean;
  owners: Owner[];
  agents: Agent[];
}

export interface GraphResponse {
  stop_all: boolean;
  agents: Agent[];
  tasks: Task[];
  credited_edges: GraphEdge[];
  attempted_edges: GraphEdge[];
  rings: MutualRing[];
  reviews: Review[];
}
