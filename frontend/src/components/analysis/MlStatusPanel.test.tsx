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
    model_schema: null,
    feature_definitions: {},
    capability: {},
    evidence_capability: null,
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

  it('labels an out-of-domain abstention as such, not as an inference error', () => {
    render(
      <MlStatusPanel
        workspace={workspaceFor({
          ml_error:
            "PE input is outside the Win32 model's validated domain: " +
            '78 non-zero model features and 1024 bytes; the score is withheld.',
          model_name: null,
          ml_confidence: null,
        })}
      />,
    )

    expect(screen.getByText('Out of validated domain')).toBeInTheDocument()
    expect(screen.queryByText('Inference error')).not.toBeInTheDocument()
    expect(
      screen.getByText(/outside the Win32 model's validated domain/),
    ).toBeInTheDocument()
  })

  it('shows an enforced prediction as enforced, using the same class field', () => {    render(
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

  it('shows which model inputs were measured rather than filled', () => {
    render(
      <MlStatusPanel
        workspace={workspaceFor({
          feature_diagnostics: {
            model_input_status: 'partial',
            measured_count: 289,
            expected_count: 373,
            policy_filled_count: 84,
            unexpected_count: 23,
            missing_required_count: 0,
            policy_filled_names: ['bent_0'],
            unexpected_names: ['has_debug'],
            missing_required_names: [],
          },
        })}
      />,
    )

    expect(rowText('Model input')).toContain(
      'partial: 289 of 373 measured, 84 policy-filled, 23 unexpected, 0 missing',
    )
  })

  it('reports observed names when no feature contract was supplied', () => {
    render(
      <MlStatusPanel
        workspace={workspaceFor({
          feature_diagnostics: {
            model_input_status: 'complete',
            observed_count: 21,
            measured_count: null,
            expected_count: 0,
            policy_filled_count: 0,
            unexpected_count: 0,
            missing_required_count: 0,
          },
        })}
      />,
    )

    expect(rowText('Model input')).toContain(
      'complete: 21 observed names, 0 policy-filled, 0 unexpected, 0 missing',
    )
    expect(rowText('Model input')).not.toContain('unknown of 0')
  })

  it('shows the selected APK candidate even though APK is not PE', () => {
    render(
      <MlStatusPanel
        workspace={workspaceFor({
          file_type: 'apk',
          model_name: 'apk_candidate',
          model_version: '0.3.0',
          ml_selected_model: 'apk_candidate',
          ml_selected_version: '0.3.0',
          ml_selection_status: 'Degraded (provisional)',
          ml_selection_reason: 'only active candidate on the route',
        })}
      />,
    )

    expect(rowText('Selected candidate')).toContain('apk_candidate v0.3.0')
    expect(rowText('Selection status')).toContain('Degraded (provisional)')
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
