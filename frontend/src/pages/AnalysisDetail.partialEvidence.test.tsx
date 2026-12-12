import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { AnalysisResult, AnalysisWorkspace } from '@/lib/types'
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
    expect(screen.getByText(/yara: completed_no_findings/)).toBeTruthy()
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
