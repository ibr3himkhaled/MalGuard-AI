import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { AnalysisResult, AnalysisWorkspace } from '@/lib/types'
import { MlStatusPanel } from './MlStatusPanel'

function workspaceFor(result: Partial<AnalysisResult>): AnalysisWorkspace {
  return {
    result: {
      file_type: 'ooxml',
      model_name: 'docx_ooxml_lightgbm_unified_candidate',
      model_version: '1.0.0',
      ml_error: null,
      ml_confidence_semantics:
        'probability of the malicious class (the model positive class); ' +
        'the value is an uncalibrated model score, not a real-world likelihood',
      ml_threshold: 0.5,
      ml_threshold_source: 'sidecar.threshold',
      ml_calibration_status: 'not_recorded',
      ml_enforcement_eligible: false,
      ml_enforcement_reason: 'model is declared report_only',
      ml_configured_enforcement_mode: 'report_only',
      ml_effective_enforcement_mode: 'report_only',
      ml_fallback: null,
      ...result,
    } as AnalysisResult,
    security_intelligence: null,
    top_features: {},
    local_explanation: null,
    explanation_state: { state: 'unavailable', available: false, reason: '' },
    capability: {},
    capability_label: 'OOXML structural analysis',
    pe_subtype_label: '',
    ml_declined: false,
    not_validated_message: '',
  }
}

function rowText(label: string): string {
  return screen.getByText(label).closest('div')?.textContent ?? ''
}

describe('MlStatusPanel advisory predictions', () => {
  it('shows the supplied report-only inference as advisory malicious, not benign', () => {
    render(
      <MlStatusPanel
        workspace={workspaceFor({
          ml_prediction: 0,
          ml_predicted_class: 'malicious',
          ml_prediction_status: 'advisory',
          ml_confidence: 0.652038,
        })}
      />,
    )

    expect(rowText('Model Prediction')).toContain('Malicious')
    expect(rowText('Prediction Status')).toContain('Advisory')
    expect(rowText('Malicious-class Probability')).toContain('65.2%')
    expect(rowText('Decision Threshold')).toContain('50.0%')
    expect(rowText('Calibration')).toContain('Not recorded')
    expect(rowText('Effective enforcement mode')).toContain('Report-only')
    expect(screen.queryByText(/benign/i)).not.toBeInTheDocument()
  })

  it('shows an enforced prediction as enforced, using the same class field', () => {
    render(
      <MlStatusPanel
        workspace={workspaceFor({
          ml_prediction: 1,
          ml_predicted_class: 'malicious',
          ml_prediction_status: 'enforced',
          ml_confidence: 0.91,
          ml_enforcement_eligible: true,
          ml_enforcement_reason: '',
          ml_effective_enforcement_mode: 'full_enforcement',
        })}
      />,
    )

    expect(rowText('Model Prediction')).toContain('Malicious')
    expect(rowText('Prediction Status')).toContain('Enforced')
    expect(rowText('Effective enforcement mode')).toContain('Enforced')
  })

  it('does not guess a class when the advisory prediction was not recorded', () => {
    render(
      <MlStatusPanel
        workspace={workspaceFor({
          ml_prediction: 0,
          ml_predicted_class: null,
          ml_prediction_status: 'advisory',
          ml_confidence: 0.9,
        })}
      />,
    )

    expect(rowText('Model Prediction')).toContain('Not available')
    expect(rowText('Prediction Status')).toContain('Advisory')
    expect(screen.queryByText(/benign/i)).not.toBeInTheDocument()
    expect(screen.queryByText(/malicious$/i)).not.toBeInTheDocument()
  })
})
