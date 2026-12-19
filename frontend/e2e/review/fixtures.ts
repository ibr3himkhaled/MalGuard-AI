/* Design-review fixtures. Synthetic but structurally faithful API payloads so
   every route renders with representative content without a backend. */

const SHA = (seed: string) => {
  let h = ''
  const base = 'abcdef0123456789'
  for (let i = 0; i < 64; i += 1) {
    const code = seed.charCodeAt(i % seed.length) + i * 7
    h += base[code % 16]
  }
  return h
}

const ADMIN = { id: 'usr_01HX', username: 'ibrahim', role: 'admin' }

export const authMe = {
  authenticated: true,
  user: ADMIN,
  auth_method: 'session',
  is_admin: true,
  session: {
    created_at: '2026-12-18T22:04:11Z',
    expires_at: '2026-12-19T06:04:11Z',
    idle_timeout_seconds: 3600,
    absolute_timeout_seconds: 28800,
  },
}

export const anonMe = { authenticated: false, user: null }

type RouteDef = {
  route: string
  label: string
  family: string
  ext: string[]
  ml: boolean
  state: string
  enforcement: string
  evidence: string
}

const ROUTES: RouteDef[] = [
  { route: 'pe', label: 'Portable Executable', family: 'Windows binary', ext: ['.exe', '.dll', '.sys'], ml: true, state: 'active', enforcement: 'enforcing', evidence: 'validated' },
  { route: 'msi', label: 'Windows Installer', family: 'Windows package', ext: ['.msi'], ml: true, state: 'active', enforcement: 'report_only', evidence: 'validated' },
  { route: 'docm', label: 'Word Macro Document', family: 'OOXML', ext: ['.docm', '.dotm'], ml: true, state: 'provisional', enforcement: 'report_only', evidence: 'provisional' },
  { route: 'docx', label: 'Word Document', family: 'OOXML', ext: ['.docx'], ml: true, state: 'active', enforcement: 'enforcing', evidence: 'validated' },
  { route: 'xlsm', label: 'Excel Macro Workbook', family: 'OOXML', ext: ['.xlsm', '.xltm'], ml: true, state: 'active', enforcement: 'enforcing', evidence: 'validated' },
  { route: 'xlsx', label: 'Excel Workbook', family: 'OOXML', ext: ['.xlsx'], ml: true, state: 'active', enforcement: 'enforcing', evidence: 'validated' },
  { route: 'pptm', label: 'PowerPoint Macro Deck', family: 'OOXML', ext: ['.pptm'], ml: true, state: 'active', enforcement: 'report_only', evidence: 'validated' },
  { route: 'pptx', label: 'PowerPoint Deck', family: 'OOXML', ext: ['.pptx'], ml: true, state: 'active', enforcement: 'report_only', evidence: 'validated' },
  { route: 'legacy_office', label: 'Legacy Office (OLE)', family: 'OLE compound', ext: ['.doc', '.xls', '.ppt'], ml: true, state: 'active', enforcement: 'enforcing', evidence: 'validated' },
  { route: 'pdf', label: 'PDF Document', family: 'Document', ext: ['.pdf'], ml: true, state: 'active', enforcement: 'enforcing', evidence: 'validated' },
  { route: 'apk', label: 'Android Package', family: 'Mobile', ext: ['.apk'], ml: true, state: 'active', enforcement: 'report_only', evidence: 'validated' },
  { route: 'gzip', label: 'GZIP Archive', family: 'Archive', ext: ['.gz', '.tgz'], ml: true, state: 'active', enforcement: 'report_only', evidence: 'validated' },
  { route: 'zip', label: 'ZIP Archive', family: 'Archive', ext: ['.zip'], ml: false, state: 'static_only', enforcement: 'none', evidence: 'insufficient' },
  { route: 'powershell', label: 'PowerShell Script', family: 'Script', ext: ['.ps1', '.psm1'], ml: true, state: 'experimental', enforcement: 'report_only', evidence: 'provisional' },
  { route: 'javascript', label: 'JavaScript', family: 'Script', ext: ['.js', '.mjs'], ml: false, state: 'static_only', enforcement: 'none', evidence: 'insufficient' },
  { route: 'python', label: 'Python Script', family: 'Script', ext: ['.py'], ml: false, state: 'static_only', enforcement: 'none', evidence: 'insufficient' },
  { route: 'batch', label: 'Batch Script', family: 'Script', ext: ['.bat', '.cmd'], ml: false, state: 'static_only', enforcement: 'none', evidence: 'insufficient' },
  { route: 'vbscript', label: 'VBScript', family: 'Script', ext: ['.vbs'], ml: false, state: 'static_only', enforcement: 'none', evidence: 'insufficient' },
]

const ALGOS = ['LightGBM', 'RandomForest', 'XGBoost']

const metrics = (seed: number) => ({
  accuracy: 0.88 + (seed % 7) / 100,
  balanced_accuracy: 0.86 + (seed % 5) / 100,
  precision: 0.9 + (seed % 4) / 100,
  recall: 0.84 + (seed % 6) / 100,
  f1: 0.87 + (seed % 5) / 100,
  macro_f1: 0.86 + (seed % 4) / 100,
  mcc: 0.72 + (seed % 9) / 100,
  roc_auc: 0.94 + (seed % 3) / 100,
  pr_auc: 0.9 + (seed % 4) / 100,
  false_positive_rate: 0.04 + (seed % 3) / 100,
  false_negative_rate: 0.08 + (seed % 4) / 100,
})

const formats = ROUTES.map((r) => ({
  id: r.route,
  label: r.label,
  category: r.family,
  extensions: r.ext,
  static_analysis: true,
  ml_route: r.ml ? r.route : null,
  ml_state: r.state,
  ml_candidate: r.ml ? `${r.route}_${r.route === 'pe' ? 'lightgbm' : 'lightgbm'}_unified` : null,
  ml_algorithm: r.ml ? 'LightGBM' : null,
  ml_version: r.ml ? '1.3.0' : null,
  evidence_class: r.evidence,
  enforcement_mode: r.enforcement,
  experimental: r.state === 'experimental',
  note: r.ml ? 'Route-specific model selected by policy v4.' : 'Static analysis only; no model is registered for this route.',
}))

const routes = ROUTES.map((r, i) => {
  const cands = r.ml
    ? ALGOS.map((algo, j) => ({
        candidate_id: `${r.route}-${algo.toLowerCase()}-1.3.0`,
        label: `${algo} · unified corpus`,
        name: `${r.route}_${algo.toLowerCase()}_unified`,
        version: j === 0 ? '1.3.0' : `0.${9 - j}.0`,
        algorithm: algo,
        evidence_class: j === 0 ? 'validated' : 'insufficient',
        eligible: j === 0,
        is_active: j === 0,
        validation_metrics: metrics(i + j),
        ineligible_reason: j === 0 ? '' : 'below minimum macro-F1 on the held-out split',
        report_only: j !== 0,
        status: j === 0 ? 'selected' : 'candidate',
        experimental: false,
        display_status: j === 0 ? 'Selected' : 'Not selected',
      }))
    : []
  return {
    route: r.route,
    file_type: r.label,
    selected_candidate: r.ml ? `${r.route}_lightgbm_unified` : null,
    selected_candidate_id: r.ml ? `${r.route}-lightgbm-1.3.0` : '',
    version: r.ml ? '1.3.0' : null,
    algorithm: r.ml ? 'LightGBM' : null,
    evidence_class: r.evidence,
    selection_status: r.ml ? 'selected' : 'static_only',
    selection_tier: r.ml ? 'tier-1' : null,
    quality_gate_failures: r.route === 'docm' ? ['false_positive_rate above 0.05 gate'] : [],
    comparison_status: r.ml ? 'complete' : null,
    enforcement_mode: r.enforcement,
    candidate_count: cands.length,
    eligible_count: r.ml ? 1 : 0,
    selection_reason: r.ml ? 'highest tier and cohort match, then macro-F1' : 'no registered model for this format',
    selection_policy_version: '4.1.0',
    selected_at: '2026-12-12T09:14:00Z',
    candidates: cands,
    display: { canonical: r.label, name: r.label, file_types: r.ext, family: r.family },
  }
})

const matrix = ROUTES.flatMap((r, i) =>
  (r.ml ? ALGOS : ALGOS.slice(0, 1)).map((algo, j) => {
    const m = metrics(i + j + 3)
    const selected = r.ml && j === 0
    return {
      route: r.route,
      algorithm: algo,
      file_type: r.label,
      state: selected ? 'selected' : 'candidate',
      candidate_id: `${r.route}-${algo.toLowerCase()}-1.3.0`,
      candidate_name: `${r.route}_${algo.toLowerCase()}_unified`,
      candidate_version: '1.3.0',
      training_status: 'complete',
      evaluation_status: 'complete',
      dataset_fingerprint: `ds_${(i + j) % 9}f2a`,
      split_fingerprint: `sp_${(i * 3 + j) % 7}c41`,
      feature_schema_hash: `schema_${88}`,
      ...m,
      validation_samples: 4200 + i * 130,
      test_samples: 1050 + i * 32,
      artifact_sha256: SHA(`${r.route}${algo}`),
      selected,
      selection_reason: selected ? 'policy winner' : 'lower tier than selected candidate',
      selected_algorithm: selected ? algo : 'LightGBM',
      enforcement_mode: selected ? r.enforcement : 'none',
      evidence_class: selected ? r.evidence : 'insufficient',
      ineligible_reason: selected ? '' : 'quality gate not met',
      reason: selected ? 'selected' : 'not selected',
      historical_version_count: 2,
      validation_metrics: m,
      test_metrics: m,
      artifact_present: true,
      limitations: 'single-cohort evaluation; no live traffic calibration',
      technical_availability: true,
      verification_status: 'verified',
      verification_timestamp: '2026-12-12T09:14:00Z',
      verification_failure: '',
      evaluation_cohort_id: `cohort_${i % 4}`,
      comparison_status: 'complete',
      artifact_load_success: true,
      schema_match_success: true,
      inference_success: true,
      validation_class_distribution: { benign: 2100, malicious: 2100 },
      dataset_identity: `unified-2026-11`,
      split_description: '70/15/15 stratified by family',
    }
  }),
)

export const bootstrap = {
  capabilities: {
    formats,
    routes,
    matrix,
    matrix_algorithms: Object.fromEntries(
      ALGOS.map((algo, j) => [
        algo,
        {
          algorithm: algo,
          candidate_records: 18 - j * 2,
          compatible_routes: 18 - j,
          technically_available_routes: 16 - j,
          production_routes: j === 0 ? 12 : 0,
          model_route_combinations: 54,
          validated_routes: j === 0 ? 12 : 3,
          selected_routes: j === 0 ? 12 : 0,
          training_coverage: 1,
          total_routes: 18,
        },
      ]),
    ),
    legacy_baselines: ['legacy_word_lightgbm v0.9.2', 'legacy_excel_randomforest v0.8.4'],
    policy_version: '4.1.0',
    algorithms: Object.fromEntries(
      ALGOS.map((algo, j) => [
        algo,
        { selected: j === 0 ? 12 : 0, compatible: 18 - j, validated: j === 0 ? 12 : 3, candidate_count: 18 - j * 2 },
      ]),
    ),
    other_algorithms: {
      CatBoost: { selected: 0, candidate_count: 4, routes: ['pe', 'msi', 'apk', 'pdf'] },
    },
    selection_quality: { quality_approved: 12, provisional: 3, insufficient_evidence: 3, with_problems: 2, total: 18 },
    app: { version: '1.4.2' },
    security_intelligence: { misp_configured: false, misp_enabled: false },
  },
  signup: { open: false, title: 'Accounts are closed', explanation: 'This instance has an administrator. Ask them for an account.' },
  runtime: { app_version: '1.4.2', python_version: '3.13.5' },
  max_upload_mb: 100,
  extension_count: 62,
  declared_format_count: 18,
  active_model: { name: 'pe_lightgbm_unified', version: '1.3.0', algorithm: 'LightGBM', feature_count: 88 },
  accuracy: { key: 'accuracy', value: 0.914, evidence_class: 'validated', scope: 'PE cohort, held-out split', evidence: 'docs/evaluation/pe_holdout.json', note: 'single cohort' },
  auc: { key: 'roc_auc', value: 0.962, evidence_class: 'validated', scope: 'PE cohort, held-out split', evidence: 'docs/evaluation/pe_holdout.json', note: 'single cohort' },
  not_validated_message: 'Not validated on live traffic; metrics come from a held-out split of the unified corpus.',
}

const RECENT = [
  ['an_9f3c1d7e42', 'invoice_2026_11_update.docm', 'docm', 'malicious', 'critical', 87.4, 0.9412, true],
  ['an_1b77e0c9a4', 'chrome_update_helper.msi', 'msi', 'suspicious', 'high', 68.1, 0.7124, true],
  ['an_44a2f18bd0', 'quarterly_report_q3.pdf', 'pdf', 'benign', 'low', 12.3, 0.0681, true],
  ['an_7c01d9e6b3', 'payroll_export.xlsm', 'xlsm', 'malicious', 'critical', 91.7, 0.9733, true],
  ['an_2e58b4a7c1', 'signed_inventory_tool.exe', 'pe', 'benign', 'minimal', 4.9, 0.0212, true],
  ['an_88f3a02d15', 'client_brief_final.docx', 'docx', 'benign', 'minimal', 3.1, 0.0144, true],
  ['an_6d4c7b90ee', 'release_candidate_14.apk', 'apk', 'suspicious', 'medium', 54.6, 0.588, true],
  ['an_0a91c3f2d8', 'ps_loader_stage2.ps1', 'powershell', 'inconclusive', 'medium', 35.3, null, false],
  ['an_5f20e8b61c', 'vendor_contract_scanned.pdf', 'pdf', 'benign', 'low', 9.8, 0.0433, true],
  ['an_b1e7d45a09', 'archive_bundle_11.zip', 'zip', 'inconclusive', 'medium', 28.0, null, false],
]

const recent = RECENT.map(([id, name, type, verdict, level, score, conf, scored], i) => ({
  id: id as string,
  file_name: name as string,
  file_type: type as string,
  verdict: verdict as string,
  status: 'completed',
  analysis_complete: verdict !== 'inconclusive',
  core_analysis_status: verdict === 'inconclusive' ? 'incomplete' : 'complete',
  core_analysis_label: verdict === 'inconclusive' ? 'Incomplete' : 'Complete',
  optional_enrichment_status: i % 4 === 0 ? 'partial' : 'complete',
  risk_level: level as string,
  risk_score: score as number,
  is_scored: scored as boolean,
  confidence: conf as number | null,
  created_at: new Date(Date.UTC(2026, 11, 18, 21 - i, 12)).toISOString(),
}))

export const dashboard = {
  stats: { total: 47, malicious: 12, suspicious: 7, low_risk: 6, benign: 19, inconclusive: 2, failed: 1 },
  avg_confidence: 0.8642,
  confidence_sample: 34,
  recent,
  recent_scope: 'All analyses recorded on this instance, newest first. Local database, no external calls.',
  trend: {
    labels: ['11-24', '11-25', '11-26', '11-27', '11-28', '11-29', '11-30', '12-01', '12-02', '12-03', '12-04', '12-05', '12-06', '12-07'],
    total: [1, 2, 1, 4, 3, 2, 5, 4, 3, 6, 4, 2, 3, 2],
    malware: [0, 1, 0, 1, 1, 1, 2, 1, 1, 3, 2, 1, 1, 0],
    scope: 'completed analyses per day, last 14 days',
  },
  risk: {
    values: { critical: 4, high: 7, medium: 9, low: 8, minimal: 19 },
    scope: 'risk level across all analyses',
  },
}

const historyItems = RECENT.map(([id, name, type, verdict, level, score, , scored], i) => ({
  analysis_id: id as string,
  file_name: name as string,
  file_type: type as string,
  file_size: 184320 + i * 51200,
  sha256: SHA(name as string),
  verdict: verdict as string,
  is_malicious: verdict === 'malicious' ? true : verdict === 'benign' ? false : null,
  status: 'completed',
  risk_score: score as number,
  is_scored: scored as boolean,
  risk_level: level as string,
  risk_score_basis: 'static indicators + route model',
  ml_available: scored as boolean,
  model_name: `${type}_lightgbm_unified`,
  model_version: '1.3.0',
  ml_error: null,
  started_at: new Date(Date.UTC(2026, 11, 18, 21 - i, 12)).toISOString(),
  completed_at: new Date(Date.UTC(2026, 11, 18, 21 - i, 13)).toISOString(),
  error: null,
  analysis_complete: true,
  core_analysis_status: 'complete',
  core_analysis_label: 'Complete',
  optional_enrichment_status: 'complete',
  optional_enrichment_label: 'Enriched',
  detail_url: `/dashboard/analysis/${id}`,
}))

export const history = {
  items: historyItems,
  total: 47,
  page: 1,
  page_size: 10,
  page_count: 5,
  has_next: true,
  has_previous: false,
  first_item_number: 1,
  last_item_number: 10,
  verdict_counts: { malicious: 12, suspicious: 7, benign: 19, inconclusive: 2 },
  applied_filters: { search: null, verdict: null, file_type: null, date_from: null, date_to: null },
}

const FINDINGS = [
  ['f_01', 'macro_autoexec_chain', 26.4, 'critical', 'structure', 'A VBA macro part declares an AutoOpen entry point that runs on document open.', 'observed'],
  ['f_02', 'suspicious_shell_invocation', 18.9, 'high', 'behaviour', 'The macro builds a command string that starts a hidden PowerShell process.', 'observed'],
  ['f_03', 'remote_template_reference', 12.1, 'high', 'network', 'The document references a template URL on a host registered 11 days ago.', 'observed'],
  ['f_04', 'obfuscated_string_table', 9.6, 'medium', 'obfuscation', 'String literals are assembled from a decoder table at runtime.', 'observed'],
  ['f_05', 'unsigned_macro_project', 7.2, 'medium', 'provenance', 'The VBA project carries no digital signature.', 'observed'],
  ['f_06', 'embedded_executable_payload', 6.1, 'high', 'structure', 'An OLE stream contains a PE header consistent with a packed loader.', 'observed'],
]

const breakdown = FINDINGS.map(([finding_id, factor_name, contribution, severity, category, description, evidence]) => ({
  finding_id,
  factor_name,
  contribution,
  severity,
  category,
  description,
  evidence,
}))

export const workspace = {
  result: {
    analysis_id: 'an_9f3c1d7e42',
    status: 'completed',
    verdict: 'malicious',
    file_name: 'invoice_2026_11_update.docm',
    file_type: 'docm',
    file_size: 184320,
    sha256: SHA('invoice_2026_11_update.docm'),
    is_malicious: true,
    risk_score: 87.4,
    is_scored: true,
    static_analysis_status: 'findings',
    static_analysis_reason: null,
    static_analysis_label: 'Static analysis completed — 6 risk findings recorded',
    risk_level: 'critical',
    ml_prediction: 0.9412,
    ml_stored_prediction: 0.9412,
    ml_confidence: 0.9412,
    ml_predicted_class: 'malicious',
    ml_prediction_status: 'scored',
    ml_inference_status: 'scored',
    ml_confidence_semantics: 'probability assigned to the malicious class',
    ml_threshold: 0.5,
    ml_threshold_source: 'candidate manifest, docm_lightgbm_unified 1.3.0',
    ml_calibration_status: 'uncalibrated',
    ml_enforcement_eligible: true,
    ml_enforcement_reason: null,
    ml_configured_enforcement_mode: 'report_only',
    ml_effective_enforcement_mode: 'report_only',
    ml_experimental: false,
    verdict_reason:
      'Six static findings combine with a route model score of 0.94. The auto-executing macro chain and the embedded loader are the decisive indicators.',
    model_name: 'docm_lightgbm_unified',
    model_version: '1.3.0',
    feature_schema_id: 'schema_88',
    schema_id: 'schema_88',
    breakdown,
    feature_importance: {
      macro_autoexec_chain: 0.184,
      suspicious_shell_invocation: 0.151,
      remote_template_reference: 0.097,
      obfuscated_string_table: 0.071,
      unsigned_macro_project: 0.052,
      embedded_executable_payload: 0.048,
      macro_part_count: 0.031,
      stream_entropy_max: 0.022,
    },
    feature_importance_kind: 'global',
    feature_importance_scope: 'docm route model, all training folds',
    local_explanation: null,
    risk_score_basis: 'static indicators + route-specific model, weighted 60/40',
    explanation:
      'The document is a macro-enabled Word file whose macro project opens automatically, launches a hidden interpreter and pulls a remote template from a newly registered host.',
    created_at: '2026-12-18T20:41:02Z',
    completed_at: '2026-12-18T20:41:19Z',
    error: null,
    ml_error: null,
    evidence: {
      sections: {
        structural: {
          content: {
            file_type: 'docm',
            container: 'OOXML zip',
            parts: 14,
            macro_parts: ['word/vbaProject.bin'],
            external_relationships: ['https://cdn.templates-mirror.example/office/theme.dotm'],
            permission_details: [
              { scope: 'document', principal: 'Everyone', access: 'edit', source: 'settings.xml' },
              { scope: 'macro project', principal: 'Everyone', access: 'full control', source: 'vbaProject.bin' },
            ],
          },
        },
        extraction: {
          content: {
            extra_names: ['macro_autoexec_chain', 'suspicious_shell_invocation', 'remote_template_reference'],
          },
        },
        observations: {
          content: {
            values: {
              macro_part_count: 1,
              stream_entropy_max: 7.81,
              vba_module_count: 4,
              external_url_count: 1,
            },
            omitted_names: ['ole_stream_names', 'embedded_object_hashes'],
          },
        },
      },
    },
    decision_trace: { policy_version: '4.1.0', verdict_rule: 'risk >= 70 and model >= 0.5' },
    feature_diagnostics: { policy_filled_detail: { stream_entropy_max: { filled: true, source: 'measured' } } },
    consistency_report: { checked: 8, mismatches: 0, status: 'consistent' },
    language_metadata: {
      primary_language: 'vba',
      primary_language_source: 'macro_project_parser',
      primary_language_confidence: 0.93,
      primary_language_evidence: 'vbaProject.bin contains four modules with AutoOpen entry points',
      embedded_interpreters: ['powershell'],
      embedded_interpreters_source: 'verified_invocation_scan',
      decoded_content_language: null,
      decoded_content_language_reason: 'no encoded payload was decoded',
      deobfuscation_detected_language: 'vba',
      deobfuscation_detected_language_meaning: 'deobfuscation engine selected the VBA decoder',
    },
    completion: {
      workflow_status: 'completed',
      workflow_status_meaning: 'the applicable processing pipeline terminated and its final state was recorded',
      structural_validation: 'validated',
      structural_validation_meaning: 'the submitted input passed its format structural check',
      static_extraction: 'complete',
      static_extraction_meaning: 'every applicable static feature group was measured',
      static_extraction_reason: null,
      ml_status: 'scored',
      ml_status_meaning: 'a compatible route model executed and returned a score',
      ml_coverage: 'full',
      engine_execution: 'full',
      engine_execution_ratio: 1,
      engines_completed: 5,
      engines_configured_total: 5,
      engines_total: 6,
      engines_excluded: { not_configured: 1 },
      engine_states: {
        yara: 'completed_with_findings',
        ioc: 'completed_with_findings',
        deobfuscator: 'completed_with_findings',
        capa: 'completed_no_findings',
        attck: 'completed_with_findings',
        misp: 'not_configured',
      },
      engine_execution_meaning: '5 of 5 applicable and configured security engines completed',
      core_analysis: {
        status: 'complete',
        complete: true,
        label: 'Core analysis complete',
        meaning: 'static extraction, structural validation and the route model all completed',
        basis: '5 engines, 88 features, 1 model',
        static_extraction: 'complete',
        model_input: 'complete',
        structural_validation: 'validated',
        ml_coverage: 'full',
        ml_status: 'scored',
        ml_reason: null,
        engines_completed: 3,
        engines_total: 3,
        engines_configured_total: 3,
        engine_states: { yara: 'completed_with_findings', ioc: 'completed_with_findings', attck: 'completed_with_findings' },
        incomplete_reasons: [],
        archive_metadata_only: false,
      },
      optional_enrichment: {
        status: 'complete',
        complete: true,
        label: 'Enrichment complete',
        meaning: 'optional engines finished with usable output',
        basis: 'capa, deobfuscator completed',
        engine_execution: 'full',
        engine_execution_ratio: 1,
        engines_completed: 2,
        engines_total: 2,
        engines_configured_total: 2,
        engines_excluded: { not_configured: 1 },
        engines_excluded_counts: { not_configured: 1 },
        engine_states: { capa: 'completed_no_findings', deobfuscator: 'completed_with_findings' },
        status_counts: { completed: 2 },
        dependencies: {},
        engine_execution_meaning: 'optional engines completed',
      },
      overall_evidence_completeness: 'complete',
      overall_evidence_completeness_basis: 'all core and optional engines completed; model scored',
      overall_evidence_completeness_meaning: 'nothing applicable was skipped',
      analysis_complete: true,
      analysis_complete_meaning: 'core analysis finished and every dimension was recorded',
    },
    pe_subtype: null,
    pe_subtype_label: '',
    ml_selected_model: 'docm_lightgbm_unified',
    ml_selected_version: '1.3.0',
    ml_selection_route: 'docm',
    ml_selection_status: 'selected',
    ml_selection_reason: 'policy winner for the docm route',
    authenticode: null,
    ml_fallback: null,
  },
  security_intelligence: {
    engine_verdicts: {
      yara: { status: 'completed_with_findings', matches: 4, error: null },
      ioc: { status: 'completed_with_findings', indicators: 6, error: null },
      deobfuscator: { status: 'completed_with_findings', decoded: 1, error: null },
      capa: { status: 'completed_no_findings', rules: 0, error: null },
      attck: { status: 'completed_with_findings', techniques: 5, error: null },
      misp: { status: 'not_configured', error: null },
    },
    extended_risk: { score: 91.2, level: 'critical', basis: 'intelligence corroboration of the static verdict' },
    security_explanation: {
      summary: 'The sample matches four YARA rules for macro droppers and contacts one host already seen in two earlier analyses.',
      confidence: 'high',
    },
  },
  top_features: {
    macro_autoexec_chain: 0.184,
    suspicious_shell_invocation: 0.151,
    remote_template_reference: 0.097,
    obfuscated_string_table: 0.071,
    unsigned_macro_project: 0.052,
  },
  local_explanation: {
    available: true,
    method: 'SHAP TreeExplainer',
    scope: 'docm route model, this sample',
    unit: 'log-odds',
    baseline: 'training prior 0.42',
    base_value: -0.31,
    reference_output: 0.42,
    total_contribution: 2.76,
    additivity_error: 0.0004,
    verified: true,
    omitted: 80,
    contributions: [
      { feature: 'macro_autoexec_chain', contribution: 0.92 },
      { feature: 'suspicious_shell_invocation', contribution: 0.71 },
      { feature: 'remote_template_reference', contribution: 0.48 },
      { feature: 'obfuscated_string_table', contribution: 0.31 },
      { feature: 'unsigned_macro_project', contribution: 0.19 },
      { feature: 'embedded_executable_payload', contribution: 0.15 },
      { feature: 'vba_module_count', contribution: 0.04 },
      { feature: 'stream_entropy_max', contribution: 0.03 },
    ],
    feature_values: [
      { feature: 'macro_autoexec_chain', value: 1 },
      { feature: 'suspicious_shell_invocation', value: 1 },
    ],
    feature_provenance: [
      {
        feature: 'macro_autoexec_chain',
        position: 12,
        value: 1,
        value_type: 'boolean',
        measurement_status: 'measured',
        transform: 'identity',
        schema_id: 'schema_88',
      },
    ],
    reason: null,
  },
  explanation_state: { state: 'available', available: true, reason: '', kind: 'shap' },
  model_schema: {
    schema_id: 'schema_88',
    names_id: 'names_88',
    label: 'docm unified feature schema',
    schema_version: '2.1.0',
    feature_count: 88,
    dtype: 'float64',
    extractor: 'malguard.features.ooxml',
    extractor_version: '1.9.0',
    preprocessing: 'impute median, clip at 1e6',
    missing_value_policy: 'median fill with missing indicator',
  },
  feature_definitions: {
    macro_autoexec_chain: 'a macro entry point that runs without user action',
    suspicious_shell_invocation: 'macro code that starts an interpreter process',
    remote_template_reference: 'an external relationship pointing at a template',
  },
  capability: { label: 'Macro-enabled document', route: 'docm', ml_route: 'docm', enforcement_mode: 'report_only' },
  evidence_capability: null,
  capability_label: 'Macro-enabled document — static analysis and route model',
  pe_subtype_label: '',
  ml_declined: false,
  not_validated_message: 'Model metrics come from a held-out split of the unified corpus, not live traffic.',
}

export const findingEvidence = {
  analysis_id: 'an_9f3c1d7e42',
  finding_id: 'f_01',
  factor_name: 'macro_autoexec_chain',
  description: 'A VBA macro part declares an AutoOpen entry point that runs on document open.',
  category: 'structure',
  severity: 'critical',
  evidence_kind: 'structural',
  contribution: 26.4,
  score_before: 61.0,
  score_after: 87.4,
  score_basis: 'static indicators + route-specific model',
  recorded: true,
  unavailable_reason: null,
  evidence: [
    {
      evidence_id: 'ev_01',
      kind: 'vba_module',
      label: 'Module ThisDocument',
      source: 'word/vbaProject.bin',
      feature: 'macro_autoexec_chain',
      fields: { entry_point: 'AutoOpen', lines: 42, calls: 'Shell, CreateObject' },
      limitations: null,
    },
    {
      evidence_id: 'ev_02',
      kind: 'decoded_string',
      label: 'Command string',
      source: 'vbaProject.bin stream 3',
      feature: 'suspicious_shell_invocation',
      fields: { decoded: 'powershell -w hidden -enc <base64>', length: 312 },
      limitations: 'decoded with the document decoder table',
    },
  ],
  limitations: ['no dynamic execution; behaviour is inferred from static structure'],
  provenance: { extractor: 'malguard.features.ooxml', version: '1.9.0' },
  capability: { route: 'docm', enforcement_mode: 'report_only' },
}

export const pivot = {
  indicator_type: 'domain',
  normalized_value: 'cdn.templates-mirror.example',
  total: 3,
  offset: 0,
  limit: 25,
  has_more: false,
  observations: [
    {
      analysis_id: 'an_9f3c1d7e42',
      file_name: 'invoice_2026_11_update.docm',
      file_type: 'docm',
      sha256: SHA('invoice_2026_11_update.docm'),
      indicator_type: 'domain',
      normalized_value: 'cdn.templates-mirror.example',
      original_value: 'https://cdn.templates-mirror.example/office/theme.dotm',
      evidence_id: 'ev_11',
      source_engine: 'ioc',
      confidence: 'high',
      confidence_basis: 'appears in a document relationship, not a string literal',
      provenance: 'document.xml.rels',
      first_observed: '2026-12-18T20:41:12Z',
      last_observed: '2026-12-18T20:41:12Z',
    },
    {
      analysis_id: 'an_7c01d9e6b3',
      file_name: 'payroll_export.xlsm',
      file_type: 'xlsm',
      sha256: SHA('payroll_export.xlsm'),
      indicator_type: 'domain',
      normalized_value: 'cdn.templates-mirror.example',
      original_value: 'cdn.templates-mirror.example',
      evidence_id: 'ev_22',
      source_engine: 'ioc',
      confidence: 'medium',
      confidence_basis: 'string literal in a macro module',
      provenance: 'vbaProject.bin',
      first_observed: '2026-12-14T09:02:44Z',
      last_observed: '2026-12-14T09:02:44Z',
    },
    {
      analysis_id: 'an_5f20e8b61c',
      file_name: 'vendor_contract_scanned.pdf',
      file_type: 'pdf',
      sha256: SHA('vendor_contract_scanned.pdf'),
      indicator_type: 'domain',
      normalized_value: 'cdn.templates-mirror.example',
      original_value: 'cdn.templates-mirror.example',
      evidence_id: 'ev_33',
      source_engine: 'ioc',
      confidence: 'low',
      confidence_basis: 'single occurrence in metadata',
      provenance: 'pdf metadata',
      first_observed: '2026-12-09T16:20:00Z',
      last_observed: '2026-12-09T16:20:00Z',
    },
  ],
}

export const graph = {
  nodes: [
    { id: 'n1', type: 'sample', label: 'invoice_2026_11_update.docm', sha256: SHA('a'), file_type: 'docm', normalized_value: null, original_value: null, status: 'malicious', attribution_status: 'Candidate', confidence_level: 'high', confidence_score: 0.81, method: 'ioc-overlap', method_version: '1.2.0' },
    { id: 'n2', type: 'domain', label: 'cdn.templates-mirror.example', sha256: null, file_type: null, normalized_value: 'cdn.templates-mirror.example', original_value: 'https://cdn.templates-mirror.example/office/theme.dotm', status: null, attribution_status: null, confidence_level: 'high', confidence_score: null, method: null, method_version: null },
    { id: 'n3', type: 'sample', label: 'payroll_export.xlsm', sha256: SHA('b'), file_type: 'xlsm', normalized_value: null, original_value: null, status: 'malicious', attribution_status: 'Attributed', confidence_level: 'high', confidence_score: 0.9, method: 'ioc-overlap', method_version: '1.2.0' },
    { id: 'n4', type: 'technique', label: 'T1204.002 User Execution: Malicious File', sha256: null, file_type: null, normalized_value: 'T1204.002', original_value: null, status: null, attribution_status: null, confidence_level: null, confidence_score: null, method: null, method_version: null },
    { id: 'n5', type: 'family', label: 'MacroDrop', sha256: null, file_type: null, normalized_value: 'MacroDrop', original_value: null, status: 'Candidate', attribution_status: 'Candidate', confidence_level: 'medium', confidence_score: 0.64, method: 'yara-family-map', method_version: '0.9.0' },
  ],
  edges: [
    { source: 'n1', target: 'n2', relationship: 'contacts', evidence_id: 'ev_11', first_observed: '2026-12-18T20:41:12Z', attribution_status: null, confidence_level: 'high', similarity: null },
    { source: 'n3', target: 'n2', relationship: 'contacts', evidence_id: 'ev_22', first_observed: '2026-12-14T09:02:44Z', attribution_status: null, confidence_level: 'medium', similarity: null },
    { source: 'n1', target: 'n3', relationship: 'similar_sample', evidence_id: 'ev_44', first_observed: '2026-12-18T20:41:12Z', attribution_status: null, confidence_level: 'high', similarity: 0.91 },
    { source: 'n1', target: 'n4', relationship: 'maps_to', evidence_id: 'ev_51', first_observed: '2026-12-18T20:41:15Z', attribution_status: null, confidence_level: 'high', similarity: null },
    { source: 'n1', target: 'n5', relationship: 'attributed_to', evidence_id: 'ev_61', first_observed: '2026-12-18T20:41:16Z', attribution_status: 'Candidate', confidence_level: 'medium', similarity: null },
  ],
  seed: { analysis_id: 'an_9f3c1d7e42' },
  truncated: false,
  node_count: 5,
  edge_count: 5,
}

const TECHNIQUES = [
  ['T1204.002', 'User Execution: Malicious File', 'execution', 'active', true, 9, 4],
  ['T1059.001', 'Command and Scripting Interpreter: PowerShell', 'execution', 'active', true, 7, 5],
  ['T1566.001', 'Phishing: Spearphishing Attachment', 'initial-access', 'active', true, 6, 3],
  ['T1027', 'Obfuscated Files or Information', 'defense-evasion', 'active', true, 8, 6],
  ['T1221', 'Template Injection', 'defense-evasion', 'active', true, 3, 2],
  ['T1105', 'Ingress Tool Transfer', 'command-and-control', 'partial', true, 4, 2],
  ['T1547.001', 'Registry Run Keys', 'persistence', 'inactive', false, 0, 1],
  ['T1055', 'Process Injection', 'defense-evasion', 'inactive', false, 0, 1],
  ['T1486', 'Data Encrypted for Impact', 'impact', 'no_declared_coverage', false, 0, 0],
  ['T1490', 'Inhibit System Recovery', 'impact', 'no_declared_coverage', false, 0, 0],
  ['T1071.001', 'Web Protocols', 'command-and-control', 'partial', true, 2, 2],
  ['T1548.002', 'Bypass User Account Control', 'privilege-escalation', 'unverified', false, 0, 1],
]

const techniques = TECHNIQUES.map(([technique_id, technique_name, tactic, coverage_state, observed, observed_count, detector_count]) => ({
  technique_id,
  technique_name,
  tactic,
  coverage_state,
  observed,
  observed_count,
  analysis_count: 14,
  detector_count,
  detectors: detector_count
    ? [
        {
          detector_id: `det_${technique_id}`,
          detector_name: `${technique_id} static detector`,
          detector_type: 'static-rule',
          technique_id,
          technique_name,
          tactic,
          confidence: 'medium',
          provenance: 'rules/attck.yaml',
          status: 'active',
          validation: 'unit-tested',
          limitations: ['static only'],
          metadata: {},
        },
      ]
    : [],
  sources: ['yara', 'attck'],
  confidence_values: ['medium'],
  file_types: ['docm', 'xlsm', 'ps1'],
}))

const coverageMetrics = {
  technique_rows: 12,
  observed_techniques: 8,
  observed_covered_techniques: 6,
  observed_gap_techniques: 2,
  declared_coverage_techniques: 7,
  coverage_rate_observed: 0.75,
  gap_rate_observed: 0.25,
  state_counts: { active: 5, partial: 2, inactive: 2, unverified: 1, no_declared_coverage: 2 },
  denominators: { observed: '8 techniques observed across 14 analyses', declared: '7 detectors declared in rules/attck.yaml' },
}

export const coverage = {
  generated_at: '2026-12-18T22:10:00Z',
  dataset_version: 'ruleset 2026-12-12',
  dataset_digest: 'sha256:4f1c9a',
  filters: {},
  metrics: coverageMetrics,
  techniques,
  gaps: techniques.filter((t) => t.observed && t.coverage_state === 'inactive'),
  recommendations: techniques
    .filter((t) => t.observed && t.coverage_state === 'inactive')
    .map((t) => ({
      technique_id: t.technique_id,
      technique_name: t.technique_name,
      tactic: t.tactic,
      coverage_state: t.coverage_state,
      priority: 'high',
      observed_count: t.observed_count,
      analysis_count: 14,
      evidence_basis: { analyses: 14 },
      recommendation: `Add a static detector for ${t.technique_id} and validate it against the recorded samples.`,
      recommended_detector_types: ['static-rule'],
      auto_apply: false,
    })),
  limitations: ['coverage is derived from declared detectors and recorded analyses, not from live execution'],
  scanned_analyses: 14,
  total_available_analyses: 47,
}

export const coverageExport = { report: coverage, navigator_layer: { techniques: [] } }

export const families = {
  items: [
    { id: 'fam_01', name: 'MacroDrop', verified: true, status: 'active', source: 'yara', attribution_count: 6, created_at: '2026-11-02T10:00:00Z' },
    { id: 'fam_02', name: 'LoaderX', verified: false, status: 'candidate', source: 'similarity', attribution_count: 3, created_at: '2026-11-19T14:22:00Z' },
    { id: 'fam_03', name: 'AmberKite', verified: true, status: 'active', source: 'manual', attribution_count: 2, created_at: '2026-10-08T08:10:00Z' },
  ],
  total: 3,
  limit: 50,
  offset: 0,
}

export const campaigns = {
  items: [
    { id: 'cmp_01', name: 'Invoice lure wave, November', verified: true, status: 'active', source: 'manual', attribution_count: 4, created_at: '2026-11-21T09:00:00Z' },
    { id: 'cmp_02', name: 'Template injection cluster', verified: false, status: 'candidate', source: 'similarity', attribution_count: 2, created_at: '2026-12-02T11:40:00Z' },
  ],
  total: 2,
  limit: 50,
  offset: 0,
}

export const attribution = {
  analysis_id: 'an_9f3c1d7e42',
  family: {
    id: 'att_01',
    analysis_id: 'an_9f3c1d7e42',
    kind: 'family',
    status: 'Candidate',
    name: 'MacroDrop',
    family_id: 'fam_01',
    campaign_id: null,
    confidence_level: 'medium',
    confidence_score: 0.64,
    confidence_explanation: 'two YARA rules and one shared domain, no code-level similarity',
    supporting_evidence: [
      { evidence_id: 'ev_61', source_type: 'yara', engine: 'yara', detail: 'rule macro_dropper_chain matched', weight: 0.4, provenance: {} },
      { evidence_id: 'ev_11', source_type: 'ioc', engine: 'ioc', detail: 'shared template host', weight: 0.24, provenance: {} },
    ],
    conflicting_evidence: [],
    source_types: ['yara', 'ioc'],
    related_techniques: ['T1204.002', 'T1221'],
    related_iocs: [{ type: 'domain', value: 'cdn.templates-mirror.example' }],
    similar_samples: [{ sha256: SHA('b'), similarity: 0.91 }],
    method: 'ioc-overlap',
    method_version: '1.2.0',
    actor_type: 'family',
    actor: 'MacroDrop',
    is_current: true,
    supersedes_id: null,
    details: {},
    created_at: '2026-12-18T20:41:16Z',
    updated_at: '2026-12-18T20:41:16Z',
  },
  campaign: null,
  history: [],
  reviews: [],
}

export const similar = {
  sample_sha256: SHA('a'),
  total: 2,
  offset: 0,
  limit: 10,
  has_more: false,
  algorithm: 'ssdeep',
  matches: [
    { sample_sha256: SHA('b'), analysis_id: 'an_7c01d9e6b3', file_type: 'xlsm', file_subtype: null, algorithm: 'ssdeep', similarity: 0.91, evidence_id: 'ev_44', first_observed: '2026-12-14T09:02:44Z', file_name: 'payroll_export.xlsm', file_size: 220160, sha256: SHA('b') },
    { sample_sha256: SHA('c'), analysis_id: 'an_1b77e0c9a4', file_type: 'docm', file_subtype: null, algorithm: 'ssdeep', similarity: 0.72, evidence_id: 'ev_45', first_observed: '2026-12-11T10:11:00Z', file_name: 'po_acknowledgement.docm', file_size: 176128, sha256: SHA('c') },
  ],
}

export const rescanHistory = {
  job_id: null,
  items: [
    {
      id: 'rs_01',
      job_id: 'job_09',
      original_analysis_id: 'an_9f3c1d7e42',
      sample_sha256: SHA('a'),
      file_name: 'invoice_2026_11_update.docm',
      file_type: 'docm',
      status: 'succeeded',
      original_verdict: 'suspicious',
      rescan_verdict: 'malicious',
      original_risk_score: 62.4,
      rescan_risk_score: 87.4,
      original_risk_level: 'high',
      rescan_risk_level: 'critical',
      model_name: 'docm_lightgbm_unified',
      model_version: '1.3.0',
      model_digest: 'sha256:aa12',
      ruleset_digest: 'sha256:bb34',
      config_digest: 'sha256:cc56',
      change_classification: 'verdict_changed',
      comparison_summary: {},
      error: null,
      started_at: '2026-12-18T20:41:00Z',
      completed_at: '2026-12-18T20:41:19Z',
      created_at: '2026-12-18T20:41:00Z',
    },
  ],
  limit: 10,
  offset: 0,
  total: 1,
}
