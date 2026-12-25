// Public TypeScript types matching Strata OpenAPI v1.0.0 (api/openapi.yaml).

export interface ErrorEnvelope {
  code: string;
  message: string;
  details?: unknown;
  request_id?: string;
}

export interface HealthResponse {
  status: string;
  version?: string;
}

export interface HostCheck {
  name: string;
  status: "pass" | "warn" | "fail";
  message: string;
  remediation?: string;
}

export interface HostInfo {
  hostname: string;
  kernel: string;
  arch: string;
  driver: string;
  quota_mode: string;
  data_dir: string;
  cpu_cores: number;
  memory_total_mb: number;
  disk_total_mb: number;
  disk_free_mb: number;
  checks_passed: boolean;
  checks?: HostCheck[];
  labels?: Record<string, string>;
}

export interface SandboxLimits {
  memory_mb: number;
  cpu_millis: number;
  cpu_burst_millis?: number;
  pids: number;
  disk_mb: number;
  swap_mb?: number;
  net_egress_kbps?: number;
}

export interface SandboxIdlePolicy {
  stop_after_s: number;
  freeze_after_s: number;
  evict_after_s: number;
}

export interface SandboxCheckpointPolicy {
  keep_last_auto: number;
  keep_daily?: number;
  keep_weekly?: number;
}

export interface SandboxHooks {
  pre_start?: string;
  post_stop?: string;
  secret_ref?: string;
}

export interface Sandbox {
  id: string;
  owner_id: string;
  name: string;
  username: string;
  uid: number;
  image: string;
  toolchains?: string[];
  limits: SandboxLimits;
  idle_policy: SandboxIdlePolicy;
  checkpoint_policy: SandboxCheckpointPolicy;
  env?: Record<string, string>;
  hooks?: SandboxHooks;
  state: string;
  keep_alive: boolean;
  last_checkpoint_id?: string;
  last_activity_at?: string | null;
  created_at: string;
  updated_at: string;
  deleted_at?: string | null;
}

export interface CreateSandboxRequest {
  owner_id: string;
  name: string;
  username: string;
  uid?: number;
  image: string;
  toolchains?: string[];
  limits?: Partial<SandboxLimits>;
  idle_policy?: Partial<SandboxIdlePolicy>;
  checkpoint_policy?: Partial<SandboxCheckpointPolicy>;
  env?: Record<string, string>;
  hooks?: SandboxHooks;
  keep_alive?: boolean;
}

export interface UpdateSandboxRequest {
  name?: string;
  toolchains?: string[];
  limits?: SandboxLimits;
  idle_policy?: SandboxIdlePolicy;
  checkpoint_policy?: SandboxCheckpointPolicy;
  env?: Record<string, string>;
  hooks?: SandboxHooks;
  keep_alive?: boolean;
}

export interface ExecRequest {
  cmd: string[];
  cwd?: string;
  env?: Record<string, string>;
  timeout_s?: number;
  user?: string;
}

export interface JobResponse {
  job_id: string;
}

export interface Job {
  id: string;
  type: string;
  status: string;
  progress?: number;
  error?: string;
  result?: unknown;
  created_at: string;
  updated_at: string;
}

export interface Checkpoint {
  id: string;
  sandbox_id: string;
  owner_id: string;
  scope: string;
  kind: string;
  label?: string;
  pinned?: boolean;
  seq: number;
  manifest_hash: string;
  total_bytes?: number;
  created_at: string;
}

export interface CreateCheckpointRequest {
  scope?: "system" | "home" | "both";
  kind?: "manual" | "auto";
  label?: string;
  mode?: "consistent" | "fast";
}

export interface SandboxStatsSample {
  timestamp: string;
  sandbox_id: string;
  owner_id: string;
  state: string;
  uptime_s: number;
  mem_current_bytes: number;
  mem_peak_bytes: number;
  mem_limit_bytes: number;
  cpu_percent: number;
  cpu_throttled_usec: number;
  io_read_bps: number;
  io_write_bps: number;
  pids_current: number;
  net_rx_bps: number;
  net_tx_bps: number;
  disk_home_bytes: number;
  disk_system_bytes: number;
  disk_limit_bytes: number;
}

export interface SandboxStatsResponse {
  sandbox_id: string;
  latest: SandboxStatsSample | null;
  history?: SandboxStatsSample[];
}

export interface OwnerStatsResponse {
  owner: string;
  sandboxes: SandboxStatsSample[];
}

export interface SandboxUsage {
  sandbox_id: string;
  owner_id: string;
  state?: string;
  home_bytes: number;
  system_diff_bytes: number;
  checkpoints_unique_bytes: number;
  shared_base_bytes?: number;
  disk_limit_bytes?: number;
  disk_usage_pct?: number;
  drift_detected?: boolean;
  last_measured_at?: string;
}

export interface OwnerUsage {
  owner_id: string;
  home_bytes: number;
  system_diff_bytes: number;
  checkpoints_unique_bytes: number;
  total_bytes: number;
  sandboxes?: SandboxUsage[];
}

export interface OOMEvent {
  id: number;
  sandbox_id: string;
  owner_id: string;
  oom_count: number;
  oom_kill_count: number;
  mem_peak_bytes: number;
  mem_limit_bytes: number;
  pids_current: number;
  cpu_throttled_usec: number;
  scope_killed: boolean;
  memory_stat?: Record<string, number>;
  action_taken: string;
  occurred_at: string;
}

export interface OOMHistoryResponse {
  sandbox_id: string;
  events: OOMEvent[];
}

export interface StrataEvent {
  id?: string;
  type: string;
  owner_id?: string;
  sandbox_id?: string;
  payload?: unknown;
  ts?: string;
}

export interface StrataClientOptions {
  baseUrl: string;
  token?: string;
  fetch?: typeof globalThis.fetch;
  headers?: Record<string, string>;
}
