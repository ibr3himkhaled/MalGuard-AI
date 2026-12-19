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
  experimental: boolean | null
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
  experimental: boolean | null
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
  analysis_complete?: boolean | null
  core_analysis_status?: string | null
  core_analysis_label?: string | null
  optional_enrichment_status?: string | null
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
    suspicious: number
    low_risk: number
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
  analysis_complete?: boolean | null
  core_analysis_status?: string | null
  core_analysis_label?: string | null
  optional_enrichment_status?: string | null
  optional_enrichment_label?: string | null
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
  finding_id: string
}

export interface FindingEvidenceItem {
  evidence_id: string
  kind: string
  label: string
  source: string
  feature: string | null
  fields: Record<string, unknown>
  limitations: string | null
}

export interface FindingEvidence {
  analysis_id: string
  finding_id: string
  factor_name: string
  description: string
  category: string
  severity: string
  evidence_kind: string
  contribution: number
  score_before: number | null
  score_after: number | null
  score_basis: string
  recorded: boolean
  unavailable_reason: string | null
  evidence: FindingEvidenceItem[]
  limitations: string[]
  provenance: Record<string, unknown>
  capability: Record<string, unknown> | null
}

export interface AuthenticodeEvidence {
  num_certs?: number | null
  self_signed?: number | boolean | null
  empty_program_name?: number | null
  no_countersigner?: number | null
  parse_error?: number | null
  chain_max_depth?: number | null
  latest_signing_time?: number | null
  signing_time_diff?: number | null
  signature_integrity?: 'valid' | 'invalid' | 'unverifiable' | 'not_applicable' | string
  signature_reason?: string | null
  signer_name?: string | null
  program_name?: string | null
  /** Only set when the file digest verified; provenance context, not a verdict. */
  signature_verified?: boolean | null
  verified_publisher?: string | null
  /** indicate chain trust was NOT evaluated, never a pass. */
  chain_validation?: string | null
  timestamp_present?: boolean | null
  timestamp_verification?: string | null
  certificate_validity?: string | null
}

export interface LanguageMetadata {
  primary_language: string | null
  primary_language_source: string
  primary_language_confidence: number | null
  primary_language_evidence: string | null
  embedded_interpreters: string[] | null
  embedded_interpreters_source: string
  decoded_content_language: string | null
  decoded_content_language_reason: string
  deobfuscation_detected_language: string | null
  deobfuscation_detected_language_meaning: string | null
}

export interface CoreAnalysisSummary {
  status: string
  complete: boolean
  label: string
  meaning: string
  basis: string
  static_extraction: string
  model_input: string
  structural_validation: string
  ml_coverage: string
  ml_coverage_label?: string | null
  ml_status: string | null
  ml_reason: string | null
  engines_completed: number | null
  engines_total: number | null
  engines_configured_total: number | null
  engine_states: Record<string, string> | null
  incomplete_reasons: string[]
  archive_metadata_only: boolean
}

export interface OptionalEnrichmentSummary {
  status: string
  complete: boolean
  label: string
  meaning: string
  basis: string
  engine_execution: string
  engine_execution_ratio: number | null
  engines_completed: number | null
  engines_total: number | null
  engines_configured_total: number | null
  engines_excluded: Record<string, string>
  engines_excluded_counts: Record<string, number>
  engine_states: Record<string, string> | null
  status_counts: Record<string, number>
  dependencies: Record<string, string>
  engine_execution_meaning: string
}

export interface CompletionSummary {
  workflow_status: string
  workflow_status_meaning: string
  structural_validation: string
  structural_validation_meaning: string
  static_extraction: string
  static_extraction_meaning: string
  static_extraction_reason: string | null
  ml_status: string | null
  ml_status_meaning: string
  ml_coverage: string
  /** Human label for the coverage state; render this, not the raw token. */
  ml_coverage_label?: string | null
  engine_execution: string
  engine_execution_ratio: number | null
  engines_completed: number | null
  engines_configured_total: number | null
  engines_total: number | null
  engines_excluded: Record<string, number>
  engine_states: Record<string, string> | null
  engine_execution_meaning: string
  core_analysis?: CoreAnalysisSummary | null
  optional_enrichment?: OptionalEnrichmentSummary | null
  overall_evidence_completeness: string
  overall_evidence_completeness_basis: string
  overall_evidence_completeness_meaning?: string
  analysis_complete: boolean
  analysis_complete_meaning: string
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
  static_analysis_status: string | null
  static_analysis_reason: string | null
  static_analysis_label: string | null
  risk_level: string
  ml_prediction: number | null
  ml_stored_prediction: number | null
  ml_confidence: number | null
  ml_predicted_class: string | null
  ml_prediction_status: string | null
  /** Structured ML state; a language refusal is not an inference failure. */
  ml_inference_status?: string | null
  ml_confidence_semantics: string | null
  ml_threshold: number | null
  ml_threshold_source: string | null
  ml_calibration_status: string | null
  ml_enforcement_eligible: boolean | null
  ml_enforcement_reason: string | null
  ml_configured_enforcement_mode: string | null
  ml_effective_enforcement_mode: string | null
  ml_experimental: boolean | null
  verdict_reason: string | null
  /** 'static_only' when this build has no model for the file's language, so
   *  the verdict came from static evidence alone. */
  verdict_basis: string | null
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
  deobfuscation?: Record<string, unknown> | null
  /** Primary/embedded/decoded language as three separate facts. */
  language_metadata?: LanguageMetadata | null
  /** Named completion dimensions; never inferred from `status` alone. */
  completion?: CompletionSummary | null
  pe_subtype: string | null
  pe_subtype_label?: string | null
  ml_selected_model?: string | null
  ml_selected_version?: string | null
  ml_selection_route?: string | null
  ml_selection_status?: string | null
  ml_selection_reason?: string | null
  authenticode?: AuthenticodeEvidence | null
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

export interface LocalExplanation {
  available: boolean
  method: string
  scope: string
  unit: string
  baseline: string
  base_value: number
  reference_output: number
  total_contribution: number
  additivity_error: number
  verified: boolean
  omitted: number
  contributions: Array<{ feature?: string; contribution?: number }>
  feature_values?: Array<{ feature?: string; value?: number }>
  feature_provenance?: FeatureProvenance[]
  reason?: string | null
}

export interface FeatureProvenance {
  feature: string
  position: number
  value: number
  value_type: string
  measurement_status: string
  transform: string
  schema_id: string
}

export interface ModelSchemaMetadata {
  schema_id: string
  names_id: string
  label: string
  schema_version: string
  feature_count: number
  dtype: string
  extractor: string
  extractor_version: string
  preprocessing: string
  missing_value_policy: string
}

export interface AnalysisWorkspace {
  result: AnalysisResult
  security_intelligence: Record<string, unknown> | null
  top_features: Record<string, number>
  local_explanation: LocalExplanation | null
  explanation_state: { state: string; available: boolean; reason: string; kind?: string }
  model_schema: ModelSchemaMetadata | null
  feature_definitions: Record<string, string>
  capability: Record<string, unknown>
  evidence_capability: Record<string, unknown> | null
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
  attribution_status?: string | null
  confidence_level?: string | null
  confidence_score?: number | null
  method?: string | null
  method_version?: string | null
}

export interface GraphEdge {
  source: string
  target: string
  relationship: string
  evidence_id: string | null
  first_observed: string | null
  attribution_status?: string | null
  confidence_level?: string | null
  similarity?: number | null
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

export interface AttributionEvidenceRef {
  evidence_id: string | null
  source_type: string
  engine: string | null
  detail: string
  weight: number
  provenance: Record<string, unknown>
}

export interface AttributionRecord {
  id?: string | null
  analysis_id: string
  kind: 'family' | 'campaign' | string
  status: 'Attributed' | 'Candidate' | 'Unknown' | 'Inconclusive' | string
  name?: string | null
  family_id?: string | null
  campaign_id?: string | null
  confidence_level: string
  confidence_score: number
  confidence_explanation?: string | null
  supporting_evidence: AttributionEvidenceRef[]
  conflicting_evidence: AttributionEvidenceRef[]
  source_types: string[]
  related_techniques: string[]
  related_iocs: Array<Record<string, unknown>>
  similar_samples: Array<Record<string, unknown>>
  method?: string | null
  method_version?: string | null
  actor_type?: string | null
  actor?: string | null
  is_current?: boolean
  supersedes_id?: string | null
  details?: Record<string, unknown>
  created_at?: string | null
  updated_at?: string | null
}

export interface AttributionReview {
  id: string
  attribution_id: string
  analysis_id: string
  reviewer: string
  decision: string
  corrected_name?: string | null
  corrected_kind?: string | null
  notes?: string | null
  created_at?: string | null
  machine_snapshot?: Record<string, unknown> | null
}

export interface AttributionResponse {
  analysis_id: string
  family: AttributionRecord | null
  campaign: AttributionRecord | null
  history: AttributionRecord[]
  reviews: AttributionReview[]
}

export interface AttributionSummaryItem {
  id: string
  name: string
  verified: boolean
  status?: string | null
  source: string | null
  attribution_count: number
  created_at?: string | null
}

export interface AttributionList {
  items: AttributionSummaryItem[]
  total: number
  limit: number
  offset: number
}

export interface RescanPreview {
  eligible_count: number
  unavailable_count: number
  unavailable: Array<Record<string, unknown>>
}

export interface RescanJob {
  id: string
  job_type: string
  criteria_type: string
  criteria: Record<string, unknown>
  config_snapshot: Record<string, unknown>
  status: string
  requested_by?: string | null
  owner_username?: string | null
  schedule_id?: string | null
  total_eligible: number
  total_unavailable: number
  processed_count: number
  succeeded_count: number
  failed_count: number
  skipped_count: number
  error_summary?: string | null
  started_at?: string | null
  completed_at?: string | null
  cancel_requested: boolean
  created_at?: string | null
  updated_at?: string | null
}

export interface RescanJobList { items: RescanJob[]; limit: number; offset: number; total?: number | null }
export interface RescanRecord {
  id: string
  job_id: string
  original_analysis_id?: string | null
  sample_sha256: string
  file_name: string
  file_type: string
  status: string
  original_verdict?: string | null
  rescan_verdict?: string | null
  original_risk_score?: number | null
  rescan_risk_score?: number | null
  original_risk_level?: string | null
  rescan_risk_level?: string | null
  model_name?: string | null
  model_version?: string | null
  model_digest?: string | null
  ruleset_digest?: string | null
  config_digest: string
  change_classification: string
  comparison_summary: Record<string, unknown>
  error?: string | null
  started_at?: string | null
  completed_at?: string | null
  created_at?: string | null
}
export interface RescanRecords { job_id?: string | null; items: RescanRecord[]; limit?: number | null; offset?: number | null; total?: number | null }
export interface RescanSchedule {
  id: string; name: string; status: string; criteria_type: string; criteria: Record<string, unknown>; interval_minutes: number; max_samples_per_run: number; next_run_at?: string | null; last_run_at?: string | null; last_job_id?: string | null; owner_username?: string | null; enabled_by?: string | null; created_at?: string | null; updated_at?: string | null
}
