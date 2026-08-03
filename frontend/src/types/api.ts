// Shapes mirror dashboard/schemas/*.py and dashboard/store.py exactly - see
// dashboard/routers/*.py for the endpoints that return them.

export type Role = 'ADMIN' | 'ANALYST' | 'VIEWER'

export interface StandardResponse<T> {
  status: 'success' | 'error'
  message: string
  data: T
  metadata: Record<string, unknown>
}

export interface UserInfo {
  username: string
  role: Role
}

export interface TokenResponse {
  access_token: string
  token_type: string
  role: Role
}

export type ScanStatus = 'queued' | 'running' | 'completed' | 'failed' | 'cancelled'

export interface ScanProgress {
  stage: string
  label: string
  percent: number
}

export interface ScanSummary {
  asset_summary: Record<string, unknown>
  findings: Finding[]
  recommendations: unknown[]
  technologies: string[]
  open_ports: number[]
  owasp_top10: unknown[]
}

export interface Finding {
  title?: string
  severity?: 'Critical' | 'High' | 'Medium' | 'Low' | 'Info'
  category?: string
  description?: string
  [key: string]: unknown
}

export interface Scan {
  id: string
  target: string
  status: ScanStatus
  risk_level: string | null
  total_risk_score: number | null
  created_at: string
  completed_at: string | null
  error: string | null
  report_json_path: string | null
  report_html_path: string | null
  report_pdf_path: string | null
  summary: ScanSummary | null
  progress?: ScanProgress
}

export interface Stats {
  targets_scanned: number
  severity_counts: Record<'Critical' | 'High' | 'Medium' | 'Low', number>
  latest_scan: Scan | null
  active_count: number
}

export type WorkflowStepStatus = 'NOT_STARTED' | 'RUNNING' | 'COMPLETED' | 'FAILED' | 'SKIPPED' | 'CANCELLED'

export interface WorkflowStepState {
  id: string
  name: string
  status: WorkflowStepStatus
  started_at: string | null
  finished_at: string | null
  attempts: number
  error: string | null
  warnings: string[]
  duration_seconds: number | null
}

export interface WorkflowState {
  workflow_id: string
  target: string
  status: WorkflowStepStatus
  steps: Record<string, WorkflowStepState>
  started_at: string | null
  finished_at: string | null
  current_step: string | null
}

export interface Plugin {
  name: string
  version: string
  enabled: boolean
  status: string
  category: string
  [key: string]: unknown
}

export interface ClusterStatus {
  workers: number
  online: number
  offline: number
  tasks: number
  pending_tasks: number
  running_tasks: number
  completed_tasks: number
  failed_tasks: number
}

export interface ClusterWorker {
  node_id: string
  status: 'ONLINE' | 'OFFLINE'
  max_concurrent_tasks: number
  registered_at: string
  last_heartbeat_at: string | null
  running_task_ids: string[]
  completed_tasks: number
  failed_tasks: number
  load: number
}

export interface SystemInfo {
  python_version: string
  platform: string
  cyberrecon_version: string
  api_version: string
}

export interface SystemConfig {
  scan: { mode: string; parallel_enabled: boolean; parallel_max_workers: number }
  plugins_enabled: boolean
  logging_level: string
  workflow: Record<string, unknown>
  distributed: Record<string, unknown>
}

// GET /evidence's row shape (dashboard/routers/evidence.py, database/services/
// evidence_service.py) - `type`/`severity`/`confidence` are the table's own promoted
// columns; everything else (source/location/description/...) comes from that row's
// `details` JSON column, spread flat by the backend's own `_to_dict`.
export interface EvidenceRow {
  id: string
  scan_id: string
  target: string
  type: string
  severity: string | null
  confidence: number
  created_at: string
  source?: string
  location?: string
  description?: string
  related_asset?: string | null
  timestamp?: string
  fingerprint?: string
  status?: string
  notes?: string[]
  tags?: string[]
  source_id?: string
}

export interface DashboardSettings {
  threads: number
  timeout: number
  default_report_format: string
  theme_default: string
}

export interface ApiError {
  error: string
  message: string
  request_id?: string
}
