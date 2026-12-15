import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { AnalysisResult } from '@/lib/types'
import {
  FeatureDiagnosticsPanel,
  MacroEvidencePanel,
  StructuralValidationPanel,
} from './AnalysisDetail'

function officeResult(overrides: Partial<AnalysisResult>): AnalysisResult {
  return {
    file_type: 'ooxml',
    deobfuscation: null,
    ...overrides,
  } as unknown as AnalysisResult
}

describe('StructuralValidationPanel', () => {
  it('shows a validated package and its checks', () => {
    render(
      <StructuralValidationPanel
        evidence={{
          sections: {
            structural: {
              recorded: true,
              content: {
                status: 'validated',
                complete: true,
                checks: [
                  { name: 'root_part', passed: true, evidence: 'canonical word main part present' },
                ],
              },
            },
          },
        }}
      />,
    )

    expect(screen.getByText('Validated')).toBeInTheDocument()
    expect(screen.getByText('root_part')).toBeInTheDocument()
    expect(screen.getByText(/canonical word main part present/)).toBeInTheDocument()
  })

  it('states the reason when the package was not validated', () => {
    render(
      <StructuralValidationPanel
        evidence={{
          sections: {
            structural: {
              recorded: true,
              content: {
                status: 'indeterminate',
                complete: false,
                reason: 'package inspection was truncated at a bounded budget',
                checks: [],
              },
            },
          },
        }}
      />,
    )

    expect(screen.getByText('Indeterminate')).toBeInTheDocument()
    expect(screen.getByText(/truncated at a bounded budget/)).toBeInTheDocument()
  })

  it('says not recorded when no structural result exists', () => {
    render(<StructuralValidationPanel evidence={null} />)

    expect(screen.getByText(/not recorded/i)).toBeInTheDocument()
  })
})

describe('MacroEvidencePanel', () => {
  it('names a confirmed macro project', () => {
    render(
      <MacroEvidencePanel
        result={officeResult({ deobfuscation: { status: 'not_detected', detected_language: 'vba' } })}
      />,
    )

    expect(screen.getByText('VBA project confirmed')).toBeInTheDocument()
  })

  it('distinguishes an incomplete inspection from no macros', () => {
    render(
      <MacroEvidencePanel
        result={officeResult({
          deobfuscation: {
            status: 'failed',
            detected_language: null,
            errors: ['vba inspection incomplete: VBA parser library is unavailable'],
          },
        })}
      />,
    )

    expect(screen.getByText('VBA inspection incomplete')).toBeInTheDocument()
    expect(screen.getByText(/VBA parser library is unavailable/)).toBeInTheDocument()
  })

  it('reports an unavailable parser instead of a failed inspection', () => {
    render(
      <MacroEvidencePanel
        result={officeResult({
          deobfuscation: {
            status: 'failed',
            vba_inspection: 'parser_unavailable',
            detected_language: 'vba',
            errors: [
              'VBA project is present in the package but its source could not be inspected: VBA parser library is unavailable',
            ],
          },
        })}
      />,
    )

    expect(screen.getByText('VBA project confirmed')).toBeInTheDocument()
    expect(screen.getByText('Unavailable')).toBeInTheDocument()
    expect(screen.queryByText('Failed')).not.toBeInTheDocument()
    expect(screen.getByText(/VBA parser library is unavailable/)).toBeInTheDocument()
  })

  it('reports a package with no VBA project without claiming a language', () => {
    render(
      <MacroEvidencePanel
        result={officeResult({ deobfuscation: { status: 'not_detected', detected_language: null } })}
      />,
    )

    expect(screen.getByText('No VBA project found')).toBeInTheDocument()
    expect(screen.queryByText('VBA project confirmed')).not.toBeInTheDocument()
  })

  it('renders nothing for a non-Office file', () => {
    const { container } = render(
      <MacroEvidencePanel
        result={officeResult({ file_type: 'pe', deobfuscation: { status: 'success' } })}
      />,
    )

    expect(container).toBeEmptyDOMElement()
  })
})

describe('FeatureDiagnosticsPanel', () => {
  it('shows counts and the affected feature names', () => {
    render(
      <FeatureDiagnosticsPanel
        diagnostics={{
          diagnostics_version: '1',
          observed_count: 43,
          measured_count: 42,
          expected_count: 43,
          policy_filled_count: 0,
          unexpected_count: 1,
          unexpected_names: ['analysis_mode'],
          missing_required_count: 1,
          missing_required_names: ['pptx_entropy_mean'],
          type_mismatch_count: 0,
          type_mismatch_names: [],
          model_input_status: 'complete',
          warnings: ['missing_required_features'],
        }}
      />,
    )

    expect(screen.getByText(/42 of 43 measured/)).toBeInTheDocument()
    expect(screen.getByText('missing_required_features')).toBeInTheDocument()
    expect(screen.getByText(/missing \(1\):/)).toBeInTheDocument()
    expect(screen.getByText(/pptx_entropy_mean/)).toBeInTheDocument()
    expect(screen.getByText(/unexpected \(1\):/)).toBeInTheDocument()
  })

  it('reads a healthy vector as a clean measured result', () => {
    render(
      <FeatureDiagnosticsPanel
        diagnostics={{
          observed_count: 43,
          measured_count: 43,
          expected_count: 43,
          policy_filled_count: 0,
          unexpected_count: 0,
          unexpected_names: [],
          missing_required_count: 0,
          missing_required_names: [],
          type_mismatch_count: 0,
          type_mismatch_names: [],
          model_input_status: 'complete',
          warnings: [],
        }}
      />,
    )

    expect(screen.getByText(/43 of 43 measured/)).toBeInTheDocument()
    expect(screen.getByText(/0 warning\(s\)/)).toBeInTheDocument()
  })
})
