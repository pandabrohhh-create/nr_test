export type ShellMode = "pywebview" | "edge" | "headless" | string;

export interface HealthResponse {
  ok: boolean;
  mode: ShellMode;
  version: string;
}

export interface Capabilities {
  pywebview: boolean;
  edge: boolean;
}

export interface PipelineStepItem {
  id: string;
  icon: string;
  text: string;
  value: string;
  status: "running" | "done" | "warn" | string;
}

export interface PipelineStep {
  index: number;
  key: "parse" | "correlate" | "reason" | "verify" | string;
  label: string;
  verb: string;
  status: "pending" | "running" | "done" | string;
  elapsed: number | null;
  items: PipelineStepItem[];
}

export interface DiagSnapshot {
  running: boolean;
  task_id: number;
  has_result: boolean;
  error: string | null;
  elapsed: number | null;
  progress_pct?: number;
  progress_message?: string;
  pipeline_steps?: PipelineStep[];
}

export interface PhyStreamStats {
  总样本数: number | null;
  有效样本数: number | null;
  剔除0值数: number | null;
  正样本数: number | null;
  负样本数: number | null;
  最小值: number | null;
  最大值: number | null;
  平均值: number | null;
  中位数: number | null;
  标准差: number | null;
}

export interface PhyErrorInfo {
  stage: string;
  stage_label: string;
  reason: string;
}

export interface PhyStatus {
  running: boolean;
  has_result: boolean;
  source_name: string | null;
  error: PhyErrorInfo | null;
  stream_type: string | null;
  is_single_stream: boolean | null;
  stream2_all_zero: boolean | null;
  metrics_text: Record<string, string>;
  stats: Record<"流1" | "流2", PhyStreamStats> | null;
  charts: Record<string, string>;
}

export interface PingSummaryMetrics {
  target: string | null;
  sent: number;
  received: number;
  lost: number;
  loss_pct: number;
  min: number | null;
  mean: number | null;
  median: number | null;
  p90: number | null;
  p95: number | null;
  max: number | null;
  severity?: string;
  latency_count?: number;
}

export interface PingStatus {
  has_result: boolean;
  source_name?: string;
  chart_id: string | null;
  summary_metrics: PingSummaryMetrics | null;
  warnings?: string[];
}

export interface SessionSnapshot {
  csrf_token: string;
  shell_mode: ShellMode;
  capabilities: Capabilities;
  diagnosis: DiagSnapshot;
  tools: {
    phy: PhyStatus;
    ping: PingStatus;
  };
}

export type DialogMode = "dir" | "file" | "files" | "save_png" | "save_csv";

export interface DialogPickRequest {
  mode: DialogMode;
  title?: string;
  filters?: [string, string][];
  default_name?: string;
}

export interface DialogPickResponse {
  paths: string[];
  cancelled: boolean;
}

export interface SlotPaths {
  pcap: string[];
  du: string[];
  cu_debug: string[];
  cu_stats: string[];
  phy: string[];
}

export interface ClassifyCuResponse {
  cu_debug: string[];
  cu_stats: string[];
}

export interface DiagnoseRequest {
  mode: "mock" | "api";
  mask_ip: boolean;
  model?: string;
  base_url?: string;
  pcap: string[];
  du: string[];
  cu_debug: string[];
  cu_stats: string[];
  phy: string[];
}

export interface TaskStartResponse {
  ok: boolean;
  task_id: number;
  status: string;
}

export interface FindingItem {
  style: "urgent" | "warning" | "excluded" | "neutral" | string;
  text: string;
  detail: string;
  cited_ids: string[];
}

export interface EvidenceRow {
  id: string;
  source: string;
  source_label: string;
  severity: "CRITICAL" | "WARN" | "INFO" | "NORMAL" | string;
  severity_label: string;
  timestamp_local: string;
  summary: string;
  anchors_short: string;
  anchors_full: string;
  file: string;
  category: string;
  scope: string;
  event_count: number;
}

export interface CorrelationGroupRow {
  group_id: string;
  is_joint: boolean;
  sources: string[];
  source_labels: string[];
  time_range_local: string;
  evidence_ids: string[];
  rule_preliminary_findings: string[];
}

export interface FollowupRec {
  target_source: string;
  target_label: string;
  slot_key: string;
  priority: "HIGH" | "MEDIUM" | "OPTIONAL" | string;
  reason: string;
  trigger_evidence_ids: string[];
}

export interface FailedModule {
  source: string;
  source_label: string;
  warnings: string[];
}

export interface AiMeta {
  request_id: string | null;
  response_model: string | null;
  usage: {
    prompt_tokens?: number;
    completion_tokens?: number;
    total_tokens?: number;
  };
  raw_response: string;
}

export interface DuCandidate {
  key: string;
  rnti: number | null;
  label: string;
  group: "dropped" | "normal" | string;
  kind: "dropped_release" | "normal_release" | "online" | string;
  release_seq: number;
  cu_ue_id: number | null;
  severity: string;
}

export interface DuMeta {
  candidates: DuCandidate[];
  default_key: string;
  counts: {
    all: number;
    dropped: number;
    normal: number;
  };
}

export interface ChartItem {
  chart_id: string;
  title: string;
  source: string;
  is_du_dynamic: boolean;
  du_meta: DuMeta | null;
}

export interface SignalingOverview {
  total_frames: number;
  key_frames: number;
  sub_event_count: number;
  total_attempts: number;
  success_count: number;
  failure_total: number;
  reliable_failure_total: number;
  unclassified_count: number;
  pdu_established: number;
  pdu_rejected: number;
  release_count: number;
  explicit_reject_count: number;
  rrc_setup_req: number;
  reg_accept: number;
  pdu_accept: number;
  deregister_req: number;
  unpacked_ok_frames: number;
  unpacked_failed_frames: number;
  module_count: number;
  reliability_status: "exact" | "partial_degraded" | "untrusted" | string;
  concurrent_packing_detected: boolean;
  release_causes: Record<string, number>;
  failure_subtypes: Record<string, number>;
  reliable_failure_subtypes: Record<string, number>;
  imsi_stats: {
    total_unique: number;
    success_unique: number;
    failed_only_unique: number;
    failed_retry_with_imsi: number;
    failed_retry_unique_imsi: number;
    reliable_failed_retry_with_imsi: number;
    reliable_failed_retry_unique_imsi: number;
  };
  audit_failure_count: number;
}

export interface DiagnosisResultPayload {
  has_result: boolean;
  shield_state: "NORMAL" | "WARN" | "CRITICAL" | string;
  shield_message: string;
  elapsed: number;
  mode: string;
  model: string;
  confidence: number;
  guard_passed: boolean;
  guard: {
    passed: boolean;
    invalid_evidence_ids: string[];
    ghost_refs: string[];
    warnings: string[];
  };
  inferred_scenario: string;
  scenario_label: string;
  root_cause_domain: string;
  root_cause_domain_label: string;
  overall_verdict: string;
  verdict_citations: string[];
  findings: {
    anomalies: FindingItem[];
    excluded: FindingItem[];
    other: FindingItem[];
  };
  evidences: EvidenceRow[];
  groups: CorrelationGroupRow[];
  followup_recommendations: FollowupRec[];
  next_actions: string[];
  failed_modules: FailedModule[];
  ai_meta: AiMeta;
  charts: ChartItem[];
  signaling_overview: SignalingOverview | null;
  pipeline_steps?: PipelineStep[];
  output_ready: boolean;
}

export interface PhyExportRequest {
  mode: "all" | "image";
  target_dir?: string;
  target_path?: string;
  stream?: "流1" | "流2";
}

export interface PhyExportResponse {
  ok: boolean;
  mode: string;
  exported_dir?: string;
  saved_path?: string;
  files?: string[];
  stream?: string;
}

export interface PingRunResponse {
  ok: boolean;
  chart_id: string;
  summary_metrics: PingSummaryMetrics;
  warnings: string[];
}

export interface PingSaveResponse {
  ok: boolean;
  saved_path: string;
}

export interface DecoderOpenResponse {
  ok: boolean;
  pid: number;
}

export interface OpenLocalRequest {
  target: "report" | "output_dir" | "chart" | "du_chart";
  chart_id?: string;
  key?: string;
}

export interface SettingsResponse {
  base_url: string;
  model: string;
  api_key_set: boolean;
  api_key_masked: string;
}

export interface SettingsSaveRequest {
  base_url: string;
  model: string;
  api_key?: string;
}

export interface SettingsSaveResponse extends SettingsResponse {
  overridden: string[];
}

export interface DecoderStatus {
  decode_gen: number;
  backfill_ver?: number;
  decoding: boolean;
  analyzing: boolean;
  pcap_path: string;
  pcap_name: string;
  tshark_path: string;
  tshark_ready: boolean;
  total_rows: number;
  elapsed: number;
  truncation_warning: string;
  backfill_applied: boolean;
  has_access_report: boolean;
  available_protocols: string[];
  available_crntis: string[];
  available_imsis: string[];
  error: string | null;
  access_error: string | null;
}

export interface DecoderDecodeRequest {
  pcap_path: string;
  auto_access?: boolean;
  force_restart?: boolean;
}

export interface DecoderDecodeResponse {
  ok: boolean;
  decode_gen: number;
  pcap_name: string;
  status: string;
}

export interface DecoderFramesParams {
  page?: number;
  page_size?: number;
  all?: boolean;
  mode?: "all" | "page";
  hide_mr_paging?: boolean;
  protocol?: string;
  direction?: string;
  crnti?: string;
  imsi?: string;
  attempt_id?: string;
  q?: string;
}

export interface DecoderFrameRow {
  row_index: number;
  row_id: string;
  frame: string;
  time: string;
  protocol: string;
  message: string;
  direction: string;
  src: string;
  dst: string;
  src_port?: string;
  dst_port?: string;
  info: string;
  attempt_id: string;
  c_rnti: string;
  imsi: string;
  analysis_marker: string;
  analysis_text: string;
}

export interface DecoderFramesResponse {
  total_rows: number;
  filtered_total: number;
  page: number;
  page_size: number;
  items: DecoderFrameRow[];
}

export interface DecoderLocateResponse {
  found: boolean;
  hidden_by_filter: boolean;
  frame: number;
  page?: number;
  index_in_page?: number;
  row_index?: number;
  row?: DecoderFrameRow;
}

export interface DecoderTreeNode {
  id: string;
  label: string;
  open: boolean;
  children: DecoderTreeNode[];
}

export interface DecoderFrameDetailResponse {
  frame: number;
  format: "pdml" | "json" | string;
  tree: DecoderTreeNode[];
  key_fields: Record<string, string>;
  msg_types: string;
  row_meta: Omit<DecoderFrameRow, "row_index"> | null;
  raw_json?: string;
  raw_pdml?: string;
}

export interface DecoderPreheatResponse {
  ok: boolean;
  queued: number;
  frames: number[];
}

export interface DecoderAccessStartResponse {
  ok: boolean;
  cached: boolean;
  access_gen?: number;
  status: string;
}

export interface AccessFilterOption {
  value: string;
  label: string;
}

export interface AccessStageItem {
  stage_name: string;
  stage_label: string;
  status: string;
  display_status: string;
  status_label: string;
  completed: boolean;
  evidence_frames: number[];
  missing_messages: string[];
  waiting_for: string;
  notes: string;
}

export interface AccessDiagnosisAlternative {
  title: string;
  fact: string;
  probable_causes: string[];
}

export interface AccessDiagnosis {
  rule_id: string;
  category: string;
  title: string;
  fact: string;
  probable_causes: string[];
  confidence: string;
  evidence_frames: number[];
  alternatives: AccessDiagnosisAlternative[];
}

export interface AccessAssociatedEvent {
  frame: number;
  sub_index: number;
  display_time: string;
  epoch_time: number;
  protocols: string[];
  message_types: string[];
  direction: string;
  info: string;
}

export interface AccessAttemptItem {
  attempt_id: string;
  ue_label: string;
  ue_key: string;
  flow_type: string;
  flow_label: string;
  outcome: string;
  outcome_label: string;
  result: string;
  result_label: string;
  failure_category: string;
  failure_category_label: string;
  failure_subtype: string;
  failed_stage: string;
  failed_stage_label: string;
  current_or_failed_stage: string;
  pdu_status: string;
  pdu_status_label: string;
  c_rnti: string;
  imsi: string;
  correlation_confidence?: string;
  start_frame: number;
  end_frame: number;
  start_time?: number;
  end_time?: number;
  duration_ms: number;
  failure_frame?: number | null;
  success_terminal_frame?: number | null;
  access_terminal_frame?: number | null;
  evidence_frames: number[];
  post_access_observation_frames?: number[];
  stages: AccessStageItem[];
  diagnosis: AccessDiagnosis | null;
  associated_events: AccessAssociatedEvent[];
}

export interface RadioRecoveryItem {
  event_id: string;
  start_frame: number;
  end_frame: number;
  start_time?: number;
  end_time?: number;
  duration_ms: number;
  outcome: string;
  outcome_label: string;
  ue_key: string;
  correlation_confidence?: string;
  description: string;
  evidence_frames: number[];
  success_terminal_frame?: number | null;
  primary_reason?: {
    rule_id: string;
    category: string;
    title: string;
    fact: string;
    probable_causes: string[];
    confidence: string;
  };
}

export interface AccessAnalysisSummary {
  total_attempts: number;
  success_count: number;
  explicit_failure_count: number;
  timeout_failure_count: number;
  incomplete_count: number;
  unclassified_count: number;
  ue_terminated_count: number;
  failure_total: number;
  success_rate: number | null;
  pdu_established_count: number;
  pdu_rejected_count: number;
  pdu_in_progress_count: number;
  pdu_not_observed_count: number;
  pdu_ambiguous_count: number;
  pdu_success_rate: number | null;
  recovery_total: number;
  recovery_success: number;
  recovery_failed: number;
  recovery_incomplete: number;
  failure_categories: Record<string, number>;
  reliability_status: "exact" | "partial_degraded" | "untrusted" | string;
  analysis_time_s: number;
  warnings: string[];
  capture: {
    pcap_name: string;
    total_frames: number;
    first_frame_time: number | null;
    last_frame_time: number | null;
    capture_duration_s: number | null;
    pcap_fingerprint: string;
  } | null;
}

export interface AccessAnalysisReport {
  has_report: boolean;
  summary: AccessAnalysisSummary;
  attempts: AccessAttemptItem[];
  recoveries: RadioRecoveryItem[];
  filter_options: {
    failure_categories: AccessFilterOption[];
    stages: AccessFilterOption[];
    pdu_statuses: AccessFilterOption[];
  };
}

export interface DecoderExportCsvResponse {
  ok: boolean;
  saved_path: string;
  exported_rows: number;
}

export interface DecoderProgressState {
  decode_gen: number;
  parsed: number;
  frame: number;
}

export interface ChatUsage {
  prompt_tokens?: number;
  completion_tokens?: number;
  total_tokens?: number;
}

export interface ChatMessage {
  id: string;
  role: "user" | "assistant";
  content: string;
  valid_citations: string[];
  invalid_citations: string[];
  usage?: ChatUsage;
  created_at: string;
}

export interface ChatHistoryResponse {
  has_diagnosis: boolean;
  api_key_set: boolean;
  model: string;
  messages: ChatMessage[];
}

export interface ChatAskRequest {
  question: string;
  mask_ip?: boolean;
}

export interface ChatAskResponse {
  ok: boolean;
  user_message: ChatMessage;
  assistant_message: ChatMessage;
  model: string;
  usage: ChatUsage;
}
