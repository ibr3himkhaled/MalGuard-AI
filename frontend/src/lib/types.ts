export type Role = 'admin' | 'analyst' | string

export interface AuthUser {
  id: string
  username: string
  role: Role
}

export interface AuthMe {
  authenticated: boolean
  user: AuthUser | null
  auth_method?: 'session' | 'bearer' | string
  is_admin?: boolean
  session?: {
    created_at?: string
    expires_at?: string
    idle_timeout_seconds?: number
    absolute_timeout_seconds?: number
  }
}

export interface DisplayMetric {
  key: string
  value: number | null
  evidence_class: string
  scope: string
  evidence: string | null
  note: string
}

export interface CapabilityFormat {
  id: string
  label: string
  category: string
  extensions: string[]
  static_analysis: boolean
  ml_route: string | null
  ml_state: string
  ml_candidate: string | null
  ml_algorithm: string | null
  ml_version: string | null
  evidence_class: string | null
  enforcement_mode: string | null
  note: string
}

export interface CapabilityCandidate {
  candidate_id: string
  label: string
  name: string
  version: string
  algorithm: string
  evidence_class: string
  eligible: boolean
  is_active?: boolean
  validation_metrics: Record<string, number | null>
  ineligible_reason: string
  report_only: boolean
  status: string
  display_status: string
}

export interface CapabilityRoute {
  route: string
  file_type: string
  selected_candidate: string | null
  selected_candidate_id: string
  version: string | null
  algorithm: string | null
  evidence_class: string | null
  selection_status: string
  selection_tier: string | null
  quality_gate_failures: string[]
  comparison_status: string | null
  enforcement_mode: string | null
  candidate_count: number
  eligible_count: number
  selection_reason: string
  selection_policy_version: string | null
  selected_at: string | null
  candidates: CapabilityCandidate[]
  display: {
    canonical: string
    name: string
    file_types: string[]
    family: string
  }
}

export interface MatrixCell {
  route: string
  algorithm: string
  file_type: string
  state: string
  candidate_id: string
  candidate_name: string
  candidate_version: string
  training_status: string
  evaluation_status: string
  dataset_fingerprint: string
  split_fingerprint: string
  feature_schema_hash: string
  accuracy: number | null
  balanced_accuracy: number | null
  precision: number | null
  recall: number | null
  f1: number | null
  macro_f1: number | null
  mcc: number | null
  roc_auc: number | null
  pr_auc: number | null
  false_positive_rate: number | null
  false_negative_rate: number | null
  validation_samples: number | null
  test_samples: number | null
  artifact_sha256: string
  selected: boolean
  selection_reason: string
  selected_algorithm: string | null
  enforcement_mode: string
  evidence_class: string
  ineligible_reason: string
  reason: string
  historical_version_count: number
  validation_metrics: Record<string, number | null>
  test_metrics: Record<string, number | null>
  artifact_present: boolean
  limitations: string
  technical_availability: boolean
  verification_status: string
  verification_timestamp: string | null
  verification_failure: string
  evaluation_cohort_id: string
  comparison_status: string
  artifact_load_success: boolean | null
  schema_match_success: boolean | null
  inference_success: boolean | null
  validation_class_distribution: Record<string, number>
  dataset_identity: string
  split_description: string
}

export interface Capabilities {
  formats: CapabilityFormat[]
  routes: CapabilityRoute[]
  matrix: MatrixCell[]
  matrix_algorithms: Record<string, {
    algorithm: string
    candidate_records: number
    compatible_routes: number
    technically_available_routes: number
    production_routes: number
    model_route_combinations: number
    validated_routes: number
    selected_routes: number
    training_coverage: number
    total_routes: number
  }>
  legacy_baselines: string[]
  policy_version: string
  algorithms: Record<string, {
    selected: number
    compatible: number
    validated: number
    candidate_count: number
  }>
  other_algorithms: Record<string, {
    selected: number
    candidate_count: number
    routes: string[]
  }>
  selection_quality: {
    quality_approved: number
    provisional: number
    insufficient_evidence: number
    with_problems: number
    total: number
  }
  app: { version: string }
  security_intelligence: { misp_configured: boolean; misp_enabled: boolean }
}

export interface Bootstrap {
  capabilities: Capabilities
  signup: { open: boolean; title: string; explanation: string }
  runtime: { app_version: string; python_version: string }
  max_upload_mb: number
  extension_count: number
  declared_format_count: number
  active_model: {
    name: string | null
    version: string | null
    algorithm: string | null
    feature_count: number
  } | null
  accuracy: DisplayMetric
  auc: DisplayMetric
  not_validated_message: string
}

export interface RecentAnalysis {
  id: string
  file_name: string
  file_type: string
  verdict: string
  status: string
  risk_level: string
  risk_score: number | null
  is_scored: boolean
  confidence: number | null
  created_at: string
}

export interface DashboardSummary {
  stats: {
    total: number
    malicious: number
    benign: number
    inconclusive: number
    failed: number
  }
  avg_confidence: number | null
  confidence_sample: number
  recent: RecentAnalysis[]
  recent_scope: string
  trend: {
    labels: string[]
    total: number[]
    malware: number[]
    scope: string
  }
  risk: {
    values: Record<string, number>
    scope: string
  }
}

export interface HistoryItem {
  analysis_id: string
  file_name: string
  file_type: string
  file_size: number
  sha256: string
  verdict: string
  is_malicious: boolean | null
  status: string
  risk_score: number | null
  is_scored: boolean
  risk_level: string
  risk_score_basis: string
  ml_available: boolean
  model_name?: string | null
  model_version?: string | null
  ml_error?: string | null
  started_at: string
  completed_at?: string | null
  error?: string | null
  detail_url?: string
}

export interface HistoryPageData {
  items: HistoryItem[]
  total: number
  page: number
  page_size: number
  page_count: number
  has_next: boolean
  has_previous: boolean
  first_item_number: number
  last_item_number: number
  verdict_counts: Record<string, number>
  applied_filters: Record<string, string | null>
}

export interface RiskFinding {
  factor_name: string
  contribution: number
  description: string
  severity: string
  category: string
  evidence: string
}

export interface AnalysisResult {
  analysis_id: string
  status: string
  verdict: string
  file_name: string
  file_type: string
  file_size: number
  sha256: string
  is_malicious: boolean | null
  risk_score: number | null
  is_scored: boolean
  risk_level: string
  ml_prediction: number | null
  ml_confidence: number | null
  model_name: string | null
  model_version: string | null
  feature_schema_id: string | null
  schema_id: string | null
  breakdown: RiskFinding[]
  feature_importance: Record<string, number>
  feature_importance_kind: string
  feature_importance_scope: string
  local_explanation: Record<string, unknown> | null
  risk_score_basis: string
  explanation: string
  created_at: string
  completed_at: string | null
  error: string | null
  ml_error: string | null
  evidence: Record<string, unknown> | null
  decision_trace: Record<string, unknown> | null
  feature_diagnostics: Record<string, unknown> | null
  consistency_report: Record<string, unknown> | null
  pe_subtype: string | null
  ml_fallback?: {
    original_algorithm?: string
    original_candidate?: string
    original_version?: string
    executed_algorithm?: string
    executed_candidate?: string
    executed_version?: string
    route?: string
    reason?: string
    fallback_applied?: boolean
  } | null
}

export interface AnalysisWorkspace {
  result: AnalysisResult
  security_intelligence: Record<string, unknown> | null
  top_features: Record<string, number>
  local_explanation: Record<string, unknown> | null
  explanation_state: { state: string; available: boolean; reason: string; kind?: string }
  capability: Record<string, unknown>
  capability_label: string
  pe_subtype_label: string
  ml_declined: boolean
  not_validated_message: string
}

export interface UploadResponse {
  analysis_id: string
  status: string
  file_name: string
  file_type: string
  file_size: number
  sha256: string
  created_at: string
  message: string
}

export interface HistoryQueryParams {
  page?: number
  page_size?: number
  search?: string
  verdict?: string
  file_type?: string
  date_from?: string
  date_to?: string
}

export interface PivotObservation {
  analysis_id: string
  file_name: string | null
  file_type: string | null
  sha256: string | null
  indicator_type: string
  normalized_value: string
  original_value: string | null
  evidence_id: string | null
  source_engine: string | null
  confidence: string | null
  confidence_basis: string | null
  provenance: string | null
  first_observed: string | null
  last_observed: string | null
}

export interface PivotResponse {
  indicator_type: string
  normalized_value: string
  total: number
  offset: number
  limit: number
  has_more: boolean
  observations: PivotObservation[]
}

export interface GraphNode {
  id: string
  type: string
  label: string
  sha256: string | null
  file_type: string | null
  normalized_value: string | null
  original_value: string | null
  status: string | null
}

export interface GraphEdge {
  source: string
  target: string
  relationship: string
  evidence_id: string | null
  first_observed: string | null
}

export interface GraphResponse {
  nodes: GraphNode[]
  edges: GraphEdge[]
  seed: Record<string, unknown>
  truncated: boolean
  node_count: number
  edge_count: number
}

export type IndicatorType = 'sha256' | 'sha1' | 'md5' | 'ipv4' | 'ipv6' | 'domain' | 'url'

export interface SimilarMatch {
  sample_sha256: string
  analysis_id: string | null
  file_type: string | null
  file_subtype: string | null
  algorithm: string
  similarity: number
  evidence_id: string | null
  first_observed: string | null
  file_name: string | null
  file_size: number | null
  sha256: string | null
}

export interface SimilarMatchesResponse {
  sample_sha256: string
  total: number
  offset: number
  limit: number
  has_more: boolean
  matches: SimilarMatch[]
  algorithm: string
}

export interface ClusterMember {
  sample_sha256: string
  file_type: string | null
  file_subtype: string | null
  algorithm: string | null
}

export interface Cluster {
  cluster_id: string
  sample_count: number
  members: ClusterMember[]
}

export interface SimilarClustersResponse {
  clusters: Cluster[]
}

export interface AttackDetectorMapping {
  detector_id: string
  detector_name: string
  detector_type: string
  technique_id: string
  technique_name: string | null
  tactic: string | null
  confidence: string
  provenance: string
  status: string
  validation: string
  limitations: string[]
  metadata: Record<string, unknown>
}

export interface AttackCoverageTechnique {
  technique_id: string
  technique_name: string | null
  tactic: string | null
  coverage_state: 'active' | 'partial' | 'inactive' | 'unverified' | 'no_declared_coverage' | string
  observed: boolean
  observed_count: number
  analysis_count: number
  detector_count: number
  detectors: AttackDetectorMapping[]
  sources: string[]
  confidence_values: string[]
  file_types: string[]
}

export interface AttackCoverageMetrics {
  technique_rows: number
  observed_techniques: number
  observed_covered_techniques: number
  observed_gap_techniques: number
  declared_coverage_techniques: number
  coverage_rate_observed: number | null
  gap_rate_observed: number | null
  state_counts: Record<string, number>
  denominators: Record<string, string>
}

export interface AttackGapRecommendation {
  technique_id: string
  technique_name: string | null
  tactic: string | null
  coverage_state: string
  priority: string
  observed_count: number
  analysis_count: number
  evidence_basis: Record<string, unknown>
  recommendation: string
  recommended_detector_types: string[]
  auto_apply: boolean
}

export interface AttackCoverageReport {
  generated_at: string
  dataset_version: string | null
  dataset_digest?: string | null
  filters: Record<string, unknown>
  metrics: AttackCoverageMetrics
  techniques: AttackCoverageTechnique[]
  gaps: AttackCoverageTechnique[]
  recommendations: AttackGapRecommendation[]
  limitations: string[]
  scanned_analyses?: number
  total_available_analyses?: number
  correlation_id?: string
}

export interface AttackCoverageExport {
  report: AttackCoverageReport
  navigator_layer: Record<string, unknown>
  correlation_id?: string
}
