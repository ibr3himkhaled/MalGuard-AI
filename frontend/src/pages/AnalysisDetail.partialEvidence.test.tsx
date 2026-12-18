import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { AnalysisResult, AnalysisWorkspace } from '@/lib/types'
import { IdentityPanel } from '@/components/analysis/IdentityPanel'
import {
  AnalysisCoveragePanel,
  AnalysisLimitationsPanel,
  ApkEvidencePanel,
  ExtractionObservationsPanel,
  FeatureDiagnosticsPanel,
} from './AnalysisDetail'

const VALUES = {
  apk_archive: {
    entry_count: 4,
    manifest_present: true,
    entries: [
      { name: 'AndroidManifest.xml', compressed_size: 512, suspicious: false },
      { name: 'classes.dex', compressed_size: 4096, suspicious: false },
    ],
  },
  permission_manifest_parsed: true,
  permission_manifest_reason: null,
  num_permissions: 3,
  permission_details: [
    { name: 'android.permission.INTERNET', short_name: 'INTERNET', category: 'network' },
    { name: 'android.permission.CAMERA', short_name: 'CAMERA', category: 'hardware' },
  ],
  num_activities: 1,
  min_sdk: 8,
}

function apkEvidence(values: Record<string, unknown> | null) {
  return {
    evidence_version: '1',
    analysis_id: 'a1',
    sections: {
      structural: {
        recorded: true,
        content: { status: 'validated', complete: true, checks: [] },
      },
      extraction: {
        recorded: true,
        content: { status: 'partial', extra_names: Object.keys(VALUES) },
      },
      observations:
        values === null
          ? { recorded: false }
          : {
              recorded: true,
              content: {
                observations_version: '1',
                values,
                omitted_names: ['apk_container_entropy'],
              },
            },
      diagnostics: { recorded: false },
    },
  }
}

function workspace(overrides: Partial<AnalysisWorkspace> = {}): AnalysisWorkspace {
  return {
    result: {
      status: 'completed',
      file_type: 'apk',
      verdict: 'low_risk',
      risk_score: 0,
      breakdown: [],
      static_analysis_status: 'incomplete',
      static_analysis_label: 'No static findings',
      static_analysis_reason: "feature extraction reported 'partial'",
      evidence: apkEvidence(VALUES),
      feature_diagnostics: {
        measured_count: 161,
        expected_count: 231,
        surprise_count: 0,
      },
      consistency_report: null,
    } as unknown as AnalysisResult,
    security_intelligence: {
      engine_verdicts: {
        yara: { status: 'completed_no_findings' },
        capa: { status: 'unsupported_input' },
      },
      extended_risk: { limitations: ['Archive inspection is bounded.'] },
      security_explanation: { limitations: ['No signature authority was available.'] },
      limitations: ['Engine memory was not inspected.'],
    },
    explanation_state: {
      state: 'unavailable',
      available: false,
      reason: 'model explanation was not recorded for this analysis',
    },
    ...overrides,
  } as unknown as AnalysisWorkspace
}

describe('ExtractionObservationsPanel', () => {
  it('renders archive entries and declared permissions as observations', () => {
    render(<ExtractionObservationsPanel evidence={apkEvidence(VALUES)} />)
    expect(screen.getByText('Extraction observations')).toBeTruthy()
    expect(screen.getByText('apk_archive')).toBeTruthy()
    expect(screen.getByText('AndroidManifest.xml')).toBeTruthy()
    expect(screen.getByText('permission details (2)')).toBeTruthy()
    expect(screen.getByText('android.permission.INTERNET')).toBeTruthy()
  })

  it('names the observations it could not store', () => {
    render(<ExtractionObservationsPanel evidence={apkEvidence(VALUES)} />)
    expect(screen.getByText(/apk_container_entropy/)).toBeTruthy()
  })

  it('says not recorded for a historical analysis with no observations', () => {
    render(<ExtractionObservationsPanel evidence={apkEvidence(null)} />)
    expect(screen.getByText('Extraction observations')).toBeTruthy()
    expect(screen.getByText(/not recorded/i)).toBeTruthy()
  })

  it('renders nothing for a format that declares no extras', () => {
    const evidence = {
      sections: {
        extraction: { recorded: true, content: { status: 'complete', extra_names: [] } },
        observations: { recorded: false },
      },
    }
    const { container } = render(<ExtractionObservationsPanel evidence={evidence} />)
    expect(container.textContent).toBe('')
  })
})

describe('ApkEvidencePanel', () => {
  it('shows the manifest parse state and that a declaration is not a grant', () => {
    render(<ApkEvidencePanel evidence={apkEvidence(VALUES)} fileType="apk" />)
    expect(screen.getByText('Android manifest')).toBeTruthy()
    expect(screen.getByText('Parsed')).toBeTruthy()
    expect(screen.getByText(/manifest request/i)).toBeTruthy()
    expect(screen.getAllByText(/INTERNET/).length).toBeGreaterThan(0)
  })

  it('is not rendered for other formats', () => {
    const { container } = render(<ApkEvidencePanel evidence={apkEvidence(VALUES)} fileType="pe" />)
    expect(container.textContent).toBe('')
  })
})

describe('AnalysisCoveragePanel', () => {
  it('keeps a zero score over partial coverage distinct from a clean result', () => {
    render(<AnalysisCoveragePanel workspace={workspace()} />)
    expect(screen.getByText('Evidence coverage')).toBeTruthy()
    expect(screen.getByText('0 (incomplete)')).toBeTruthy()
    expect(screen.getByText('161 of 231 measured')).toBeTruthy()
    expect(screen.getByText(/not a clean result/i)).toBeTruthy()
    expect(screen.getByText('yara: completed, no findings')).toBeTruthy()
    expect(screen.getByText('capa: unsupported input')).toBeTruthy()
  })
})

describe('AnalysisCoveragePanel completion dimensions', () => {
  it('renders readable engine states, error context and excluded engines separately', () => {
    const withCompletion = workspace()
    withCompletion.security_intelligence = {
      engine_verdicts: {
        yara: { status: 'completed_no_findings', error: null },
        ioc: { status: 'completed_with_findings', error: null },
        capa: { status: 'error', error: 'capa exited with code 1' },
        attck: {
          status: 'skipped_dependency_failed',
          error: 'ATT&CK mapping has no capability input: capa error (capa exited with code 1)',
        },
        misp: { status: 'not_configured', error: 'MISP not configured' },
      },
      extended_risk: { limitations: ['Archive inspection is bounded.'] },
      security_explanation: { limitations: ['No signature authority was available.'] },
      limitations: ['Engine memory was not inspected.'],
    }
    withCompletion.result.completion = {
      workflow_status: 'completed',
      workflow_status_meaning: 'workspace meaning',
      structural_validation: 'validated',
      structural_validation_meaning: 'structure meaning',
      static_extraction: 'partial',
      static_extraction_meaning: 'extraction meaning',
      static_extraction_reason: 'feature groups not measured: has_download',
      ml_status: 'unsupported_language',
      ml_status_meaning: 'ml meaning',
      ml_coverage: 'withheld_unsupported_language',
      engine_execution: 'partial',
      engine_execution_ratio: 0.5,
      engines_completed: 2,
      engines_configured_total: 4,
      engines_total: 5,
      engines_excluded: { not_configured: 1 },
      engine_states: {
        yara: 'completed_no_findings',
        ioc: 'completed_with_findings',
        capa: 'error',
        attck: 'skipped_dependency_failed',
        misp: 'not_configured',
      },
      engine_execution_meaning: 'engine meaning',
      core_analysis: {
        status: 'partial',
        complete: false,
        label: 'Analysis Incomplete',
        meaning: 'core meaning',
        basis: 'core basis',
        static_extraction: 'partial',
        model_input: 'partial',
        structural_validation: 'validated',
        ml_coverage: 'withheld_unsupported_language',
        ml_status: 'unsupported_language',
        ml_reason: null,
        engines_completed: 1,
        engines_total: 1,
        engines_configured_total: 1,
        engine_states: { ioc: 'completed_with_findings' },
        incomplete_reasons: ['static_extraction:partial'],
        archive_metadata_only: false,
      },
      optional_enrichment: {
        status: 'partial',
        complete: false,
        label: 'Optional Enrichment Partial',
        meaning: 'optional meaning',
        basis: 'optional basis',
        engine_execution: 'minimal',
        engine_execution_ratio: 0.25,
        engines_completed: 1,
        engines_total: 4,
        engines_configured_total: 3,
        engines_excluded: { misp: 'not_configured' },
        engines_excluded_counts: { not_configured: 1 },
        engine_states: {
          yara: 'completed_no_findings',
          capa: 'error',
          attck: 'skipped_dependency_failed',
          misp: 'not_configured',
        },
        status_counts: {
          completed_no_findings: 1,
          error: 1,
          skipped_dependency_failed: 1,
          not_configured: 1,
        },
        dependencies: { attck: 'capa' },
        engine_execution_meaning: 'optional engine meaning',
      },
      overall_evidence_completeness: 'partial',
      overall_evidence_completeness_basis: 'coverage basis',
      analysis_complete: false,
      analysis_complete_meaning: 'complete meaning',
    }

    render(<AnalysisCoveragePanel workspace={withCompletion} />)

    expect(screen.getByText('Core analysis coverage')).toBeTruthy()
    expect(screen.getByText('Optional enrichment coverage')).toBeTruthy()
    expect(screen.getByText('Analysis Incomplete')).toBeTruthy()
    expect(screen.getByText('Optional Enrichment Partial')).toBeTruthy()
    expect(screen.getByText('ioc: completed, findings recorded')).toBeTruthy()
    expect(
      screen.getByText(
        'yara: completed, no findings · capa: failed — capa exited with code 1 · attck: skipped (dependency failed)',
      ),
    ).toBeTruthy()
    expect(screen.getByText('misp: not configured')).toBeTruthy()
    expect(screen.getAllByText(/yara:/).length).toBe(1)
    expect(screen.queryByText(/completed_no_findings/)).toBeNull()
    expect(screen.queryByText(/skipped_dependency_failed/)).toBeNull()
    expect(screen.queryByText(/not_configured/)).toBeNull()
    expect(screen.getByText('withheld_unsupported_language · unsupported_language')).toBeTruthy()
    expect(screen.getByText(/never as failures/i)).toBeTruthy()
  })

  it('shows Analysis Complete on the core panel despite unavailable optional engines', () => {
    const ws = workspace()
    ws.security_intelligence = {
      engine_verdicts: {
        yara: { status: 'external_service_unavailable', error: 'YARA not installed' },
        ioc: { status: 'completed_no_findings' },
        capa: { status: 'timeout', error: 'capa timed out' },
        attck: { status: 'skipped_dependency_failed' },
        misp: { status: 'disabled' },
      },
      extended_risk: { limitations: [] },
      security_explanation: { limitations: [] },
      limitations: [],
    }
    ws.result.static_analysis_status = 'completed_empty'
    ws.result.completion = {
      workflow_status: 'completed',
      workflow_status_meaning: 'workspace meaning',
      structural_validation: 'validated',
      structural_validation_meaning: 'structure meaning',
      static_extraction: 'complete',
      static_extraction_meaning: 'extraction meaning',
      static_extraction_reason: null,
      ml_status: 'predicted',
      ml_status_meaning: 'ml meaning',
      ml_coverage: 'executed',
      engine_execution: 'none',
      engine_execution_ratio: 0,
      engines_completed: 1,
      engines_configured_total: 4,
      engines_total: 5,
      engines_excluded: { disabled: 1 },
      engine_states: {
        yara: 'external_service_unavailable',
        ioc: 'completed_no_findings',
        capa: 'timeout',
        attck: 'skipped_dependency_failed',
        misp: 'disabled',
      },
      engine_execution_meaning: 'engine meaning',
      core_analysis: {
        status: 'complete',
        complete: true,
        label: 'Analysis Complete',
        meaning: 'core meaning',
        basis: 'core basis',
        static_extraction: 'complete',
        model_input: 'complete',
        structural_validation: 'validated',
        ml_coverage: 'executed',
        ml_status: 'predicted',
        ml_reason: null,
        engines_completed: 1,
        engines_total: 1,
        engines_configured_total: 1,
        engine_states: { ioc: 'completed_no_findings' },
        incomplete_reasons: [],
        archive_metadata_only: false,
      },
      optional_enrichment: {
        status: 'unavailable',
        complete: false,
        label: 'Optional Enrichment Unavailable',
        meaning: 'optional meaning',
        basis: 'optional engine execution none (0 of 3 applicable and configured optional engines completed)',
        engine_execution: 'none',
        engine_execution_ratio: 0,
        engines_completed: 0,
        engines_total: 4,
        engines_configured_total: 3,
        engines_excluded: { misp: 'disabled' },
        engines_excluded_counts: { disabled: 1 },
        engine_states: {
          yara: 'external_service_unavailable',
          capa: 'timeout',
          attck: 'skipped_dependency_failed',
          misp: 'disabled',
        },
        status_counts: {
          external_service_unavailable: 1,
          timeout: 1,
          skipped_dependency_failed: 1,
          disabled: 1,
        },
        dependencies: { attck: 'capa' },
        engine_execution_meaning: 'optional engine meaning',
      },
      overall_evidence_completeness: 'partial',
      overall_evidence_completeness_basis: 'coverage basis',
      analysis_complete: true,
      analysis_complete_meaning: 'core meaning',
    }

    render(<AnalysisCoveragePanel workspace={ws} />)

    expect(screen.getByText('Analysis Complete')).toBeTruthy()
    expect(screen.getByText('Optional Enrichment Unavailable')).toBeTruthy()
    expect(screen.getByText('ioc: completed, no findings')).toBeTruthy()
    expect(
      screen.getByText(
        'yara: external service unavailable — YARA not installed · capa: timed out — capa timed out · attck: skipped (dependency failed)',
      ),
    ).toBeTruthy()
    expect(screen.getByText('misp: disabled')).toBeTruthy()
    expect(screen.getByText(/0 of 3 applicable and configured optional engines completed/)).toBeTruthy()
  })

  it('lists disabled and unconfigured optional engines separately from failures', () => {
    const ws = workspace()
    ws.security_intelligence = {
      engine_verdicts: {
        yara: { status: 'disabled', error: 'YARA integration is disabled' },
        ioc: { status: 'completed_no_findings' },
        capa: { status: 'disabled', error: 'CAPA integration is disabled' },
        attck: { status: 'not_applicable' },
        misp: { status: 'not_configured', error: 'MISP not configured' },
      },
      extended_risk: { limitations: [] },
      security_explanation: { limitations: [] },
      limitations: [],
    }

    render(<AnalysisCoveragePanel workspace={ws} />)

    expect(screen.getByText('ioc: completed, no findings')).toBeTruthy()
    expect(
      screen.getByText(
        'yara: disabled · capa: disabled · attck: not applicable · misp: not configured',
      ),
    ).toBeTruthy()
    expect(screen.queryByText(/yara: completed/)).toBeNull()
    expect(screen.queryByText(/CAPA integration is disabled/)).toBeNull()
  })

  it('falls back to excluded counts for records without named engine states', () => {
    const withCompletion = workspace()
    withCompletion.security_intelligence = {
      engine_verdicts: {},
      extended_risk: { limitations: [] },
      security_explanation: { limitations: [] },
      limitations: [],
    }
    withCompletion.result.completion = {
      workflow_status: 'completed',
      workflow_status_meaning: 'workspace meaning',
      structural_validation: 'validated',
      structural_validation_meaning: 'structure meaning',
      static_extraction: 'complete',
      static_extraction_meaning: 'extraction meaning',
      static_extraction_reason: null,
      ml_status: null,
      ml_status_meaning: 'ml meaning',
      ml_coverage: 'not_applicable',
      engine_execution: 'full',
      engine_execution_ratio: 1,
      engines_completed: 3,
      engines_configured_total: 3,
      engines_total: 6,
      engines_excluded: { unsupported_input: 1, not_applicable: 1, not_configured: 1 },
      engine_states: null,
      engine_execution_meaning: 'engine meaning',
      overall_evidence_completeness: 'partial',
      overall_evidence_completeness_basis: 'coverage basis',
      analysis_complete: false,
      analysis_complete_meaning: 'complete meaning',
    }

    render(<AnalysisCoveragePanel workspace={withCompletion} />)

    expect(
      screen.getByText('unsupported input: 1 · not applicable: 1 · not configured: 1'),
    ).toBeTruthy()
  })
})

describe('AnalysisCoveragePanel engine state source priority', () => {
  function withEngineSources(
    completionStates: Record<string, string> | null,
    security: Record<string, unknown>,
  ): AnalysisWorkspace {
    const withSources = workspace()
    withSources.security_intelligence = {
      extended_risk: { limitations: [] },
      security_explanation: { limitations: [] },
      limitations: [],
      ...security,
    }
    withSources.result.completion = {
      workflow_status: 'completed',
      workflow_status_meaning: 'workspace meaning',
      structural_validation: 'validated',
      structural_validation_meaning: 'structure meaning',
      static_extraction: 'complete',
      static_extraction_meaning: 'extraction meaning',
      static_extraction_reason: null,
      ml_status: null,
      ml_status_meaning: 'ml meaning',
      ml_coverage: 'not_applicable',
      engine_execution: 'full',
      engine_execution_ratio: 1,
      engines_completed: 2,
      engines_configured_total: 2,
      engines_total: 4,
      engines_excluded: {},
      engine_states: completionStates,
      engine_execution_meaning: 'engine meaning',
      overall_evidence_completeness: 'complete',
      overall_evidence_completeness_basis: 'coverage basis',
      analysis_complete: true,
      analysis_complete_meaning: 'complete meaning',
    }
    return withSources
  }

  it('falls back to verdict states when completion engine_states is null', () => {
    const ws = withEngineSources(null, {
      engine_verdicts: { yara: { status: 'completed_no_findings' } },
    })

    render(<AnalysisCoveragePanel workspace={ws} />)

    expect(screen.getByText('yara: completed, no findings')).toBeTruthy()
  })

  it('falls back to verdict states when completion engine_states is an empty object', () => {
    const ws = withEngineSources(
      {},
      {
        engine_verdicts: { yara: { status: 'completed_no_findings' } },
      },
    )

    render(<AnalysisCoveragePanel workspace={ws} />)

    expect(screen.getByText('yara: completed, no findings')).toBeTruthy()
  })

  it('falls back to security engine_states when completion and verdict states are empty', () => {
    const ws = withEngineSources(
      {},
      {
        engine_verdicts: {},
        engine_states: { yara: { status: 'completed_with_findings' } },
      },
    )

    render(<AnalysisCoveragePanel workspace={ws} />)

    expect(screen.getByText('yara: completed, findings recorded')).toBeTruthy()
  })

  it('renders not recorded when every engine state source is empty', () => {
    const ws = withEngineSources(
      {},
      {
        engine_verdicts: {},
        engine_states: {},
      },
    )

    render(<AnalysisCoveragePanel workspace={ws} />)

    expect(screen.getAllByText('not recorded').length).toBeGreaterThan(0)
  })

  it('prefers non-empty completion states over verdict and security states', () => {
    const ws = withEngineSources(
      { yara: 'completed_with_findings' },
      {
        engine_verdicts: {
          yara: { status: 'error', error: 'must not surface' },
          ioc: { status: 'completed_no_findings' },
        },
        engine_states: { ioc: 'not_configured' },
      },
    )

    render(<AnalysisCoveragePanel workspace={ws} />)

    expect(screen.getByText('yara: completed, findings recorded')).toBeTruthy()
    expect(screen.queryByText(/ioc:/)).toBeNull()
    expect(screen.queryByText(/must not surface/)).toBeNull()
  })

  it('keeps a partially populated completion state map authoritative', () => {
    const ws = withEngineSources(
      { yara: 'completed_no_findings' },
      {
        engine_verdicts: {
          yara: { status: 'completed_no_findings' },
          capa: { status: 'completed_with_findings' },
        },
        engine_states: { ioc: 'completed_with_findings' },
      },
    )

    render(<AnalysisCoveragePanel workspace={ws} />)

    expect(screen.getByText('yara: completed, no findings')).toBeTruthy()
    expect(screen.queryByText(/capa:/)).toBeNull()
    expect(screen.queryByText(/ioc:/)).toBeNull()
  })
})

describe('IdentityPanel language facts', () => {
  it('separates the file language from the deobfuscation decoder selection', () => {
    render(
      <IdentityPanel
        peSubtypeLabel={null}
        result={
          {
            file_name: 'system-optimization.bat',
            file_type: 'script',
            file_size: 10786,
            sha256: 'a'.repeat(64),
            status: 'completed',
            created_at: '2026-12-16T00:00:00Z',
            language_metadata: {
              primary_language: 'batch',
              primary_language_source: 'legacy_ml_routing_metadata',
              primary_language_confidence: null,
              primary_language_evidence: null,
              embedded_interpreters: null,
              embedded_interpreters_source: 'not_recorded',
              decoded_content_language: null,
              decoded_content_language_reason: 'decoded_bytes_not_usable_text',
              deobfuscation_detected_language: 'powershell',
              deobfuscation_detected_language_meaning: 'decoder-table heuristic',
            },
          } as unknown as AnalysisResult
        }
      />,
    )

    expect(screen.getByText('batch (derived from stored routing metadata)')).toBeTruthy()
    expect(
      screen.getByText('powershell (decoder selection, not the file language)'),
    ).toBeTruthy()
  })
})

describe('AnalysisLimitationsPanel', () => {
  it('lists every stored limitation, deduplicated', () => {
    render(<AnalysisLimitationsPanel workspace={workspace()} />)
    expect(screen.getByText('Archive inspection is bounded.')).toBeTruthy()
    expect(screen.getByText('No signature authority was available.')).toBeTruthy()
    expect(screen.getByText('Engine memory was not inspected.')).toBeTruthy()
    expect(
      screen.getByText(/model explanation: model explanation was not recorded/i),
    ).toBeTruthy()
  })
})

describe('FeatureDiagnosticsPanel', () => {
  it('explains why each policy-filled input is not a measurement', () => {
    render(
      <FeatureDiagnosticsPanel
        diagnostics={{
          measured_count: 161,
          expected_count: 231,
          policy_filled_count: 2,
          policy_filled_names: ['num_activities'],
          policy_filled_detail: {
            num_activities: { reason: 'extractor_fallback', value: 0 },
            target_sdk: { reason: 'contract_optional_default', value: 21 },
          },
          warnings: ['policy_filled_features'],
        }}
      />,
    )
    expect(screen.getByText(/documented extractor fallback/i)).toBeTruthy()
    expect(screen.getByText(/optional key in the routed model's contract/i)).toBeTruthy()
    expect(screen.getByText(/do not change this verdict/i)).toBeTruthy()
  })
})

describe('Archive provenance and coverage rendering', () => {
  const ARCHIVE_LIMITATION =
    'Archive member contents were not recursively unpacked or scanned as members; archive evidence covers member names, paths, nesting, and compression-budget observations only.'

  function archiveWorkspace(): AnalysisWorkspace {
    const ws = workspace()
    ws.result = {
      ...ws.result,
      file_type: 'archive',
      evidence: {
        evidence_version: '1',
        analysis_id: 'a1',
        sections: {
          structural: {
            recorded: true,
            content: { status: 'validated', complete: true, checks: [] },
          },
          extraction: {
            recorded: true,
            content: {
              status: 'partial',
              default_value_names: ['max_nested_depth'],
              contract_default_value_names: [],
              extra_names: [],
            },
          },
          observations: { recorded: false },
        },
      },
      feature_diagnostics: {
        expected_count: 19,
        measured_count: 19,
        observed_count: 19,
        policy_filled_count: 0,
        policy_filled_names: [],
        missing_required_count: 0,
        unexpected_count: 0,
        type_mismatch_count: 0,
        model_input_status: 'complete',
        contract_id: '1b36ce9b9cd7cf43',
        contract_version: '1.0.0',
        warnings: [],
      },
    } as unknown as AnalysisResult
    ws.security_intelligence = {
      engine_verdicts: {
        yara: {
          status: 'skipped_size_limit',
          error: 'file size 67871232 exceeds limit 52428800',
        },
        ioc: { status: 'completed_no_findings' },
        capa: { status: 'unsupported_input' },
        attck: { status: 'not_applicable' },
        misp: { status: 'not_configured' },
      },
      extended_risk: {
        limitations: [
          'yara: skipped by size/resource limit: file size 67871232 exceeds limit 52428800',
        ],
      },
      security_explanation: { limitations: [ARCHIVE_LIMITATION] },
      limitations: [ARCHIVE_LIMITATION],
    }
    return ws
  }

  it('separates model input completeness from static extraction policy fills', () => {
    const ws = archiveWorkspace()
    render(<AnalysisCoveragePanel workspace={ws} />)

    expect(screen.getByText('partial · policy-filled: max_nested_depth')).toBeTruthy()
    expect(screen.getByText('19 of 19 measured (complete)')).toBeTruthy()
    expect(
      screen.getByText('not inspected (metadata-only walk; no recursive unpacking)'),
    ).toBeTruthy()
    expect(screen.getByText('ioc: completed, no findings')).toBeTruthy()
    expect(
      screen.getByText(
        'yara: skipped (size/resource limit) — file size 67871232 exceeds limit 52428800',
      ),
    ).toBeTruthy()
    expect(
      screen.getByText('capa: unsupported input · attck: not applicable · misp: not configured'),
    ).toBeTruthy()
    expect(screen.queryByText(/completed_no_findings/)).toBeNull()
  })

  it('renders model input diagnostics with complete counts and no false warning', () => {
    const ws = archiveWorkspace()
    render(<FeatureDiagnosticsPanel diagnostics={ws.result.feature_diagnostics} />)

    expect(
      screen.getByText(
        /19 of 19 measured, 0 policy-filled, 0 unexpected, 0 missing; model input complete, 0 warning\(s\)/,
      ),
    ).toBeTruthy()
    expect(screen.getByText(/These counts describe the model-input vector/)).toBeTruthy()
  })

  it('surfaces archive member-content and YARA limit limitations', () => {
    render(<AnalysisLimitationsPanel workspace={archiveWorkspace()} />)

    expect(screen.getByText(ARCHIVE_LIMITATION)).toBeTruthy()
    expect(
      screen.getByText(/yara: skipped by size\/resource limit: file size 67871232 exceeds limit 52428800/),
    ).toBeTruthy()
  })
})
