import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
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

function renderPanel(workspace: AnalysisWorkspace) {
  return render(
    <MemoryRouter>
      <MlStatusPanel workspace={workspace} />
    </MemoryRouter>,
  )
}

describe('MlStatusPanel advisory predictions', () => {
  it('shows the supplied report-only inference as advisory malicious, not benign', () => {
    renderPanel(
      workspaceFor({
        ml_prediction: 0,
        ml_predicted_class: 'malicious',
        ml_prediction_status: 'advisory',
        ml_confidence: 0.652038,
      }),
    )

    expect(rowText('Prediction')).toContain('Malicious')
    expect(rowText('Prediction status')).toContain('Advisory')
    expect(rowText('Malicious-class score')).toContain('65.2%')
    expect(rowText('Decision threshold')).toContain('50.0%')
    expect(rowText('Effective mode')).toContain('Report-only')
    expect(rowText('Configured mode')).toContain('Report-only')
    expect(screen.getByText(/Advisory prediction: model is declared report_only/)).toBeInTheDocument()
    expect(screen.queryByText(/benign/i)).not.toBeInTheDocument()
  })

  it('keeps the two enforcement modes apart', () => {
    renderPanel(
      workspaceFor({
        ml_configured_enforcement_mode: 'full_enforcement',
        ml_effective_enforcement_mode: 'report_only',
      }),
    )

    expect(rowText('Configured mode')).toContain('Full enforcement')
    expect(rowText('Effective mode')).toContain('Report-only')
  })

  it('labels an out-of-domain abstention as such, not as an inference error', () => {
    renderPanel(
      workspaceFor({
        ml_inference_status: 'withheld',
        ml_error:
          "PE input is outside the Win32 model's validated domain: " +
          '78 non-zero model features and 1024 bytes; the score is withheld.',
        model_name: null,
        ml_confidence: null,
      }),
    )

    expect(screen.getByText('Out of validated domain')).toBeInTheDocument()
    expect(screen.queryByText('Inference error')).not.toBeInTheDocument()
    expect(
      screen.getByText(/outside the Win32 model's validated domain/),
    ).toBeInTheDocument()
  })

  it('shows an enforced prediction as enforced, using the same class field', () => {
    renderPanel(
      workspaceFor({
        ml_prediction: 1,
        ml_predicted_class: 'malicious',
        ml_prediction_status: 'enforced',
        ml_confidence: 0.91,
        ml_enforcement_eligible: true,
        ml_enforcement_reason: '',
        ml_effective_enforcement_mode: 'full_enforcement',
      }),
    )

    expect(rowText('Prediction')).toContain('Malicious')
    expect(rowText('Prediction status')).toContain('Enforced')
    expect(rowText('Effective mode')).toContain('Full enforcement')
    expect(screen.queryByText(/Advisory prediction:/)).not.toBeInTheDocument()
  })

  it('no longer repeats the provenance rows the dedicated panels carry', () => {
    renderPanel(
      workspaceFor({
        ml_prediction: 0,
        ml_predicted_class: 'malicious',
        ml_prediction_status: 'advisory',
        ml_confidence: 0.7,
        ml_selected_model: 'docx_ooxml_lightgbm_unified_candidate',
        ml_selection_status: 'Quality-approved',
        feature_diagnostics: { measured_count: 10, expected_count: 10 },
      }),
    )

    for (const gone of [
      'Calibration',
      'Executed candidate identity',
      'Selected candidate',
      'Selection status',
      'Capability',
      'Probability meaning',
      'Feature diagnostics',
      'Malicious-class Probability',
    ]) {
      expect(screen.queryByText(gone), gone).not.toBeInTheDocument()
    }
  })

  it('labels a Batch refusal as unsupported language, not an inference error', () => {
    renderPanel({
      ...workspaceFor({
        file_type: 'script',
        model_name: null,
        ml_inference_status: 'unsupported_language',
        ml_error:
          'PowerShell AI inference skipped: unsupported_language ' +
          '(detected language: batch)',
      }),
      ml_declined: true,
      not_validated_message:
        'ML classification is not currently validated for this format/subtype.',
    })

    expect(screen.getByText('Unsupported language')).toBeInTheDocument()
    expect(screen.queryByText('Inference error')).not.toBeInTheDocument()
    expect(screen.getByText(/validated for PowerShell only/)).toBeInTheDocument()
    expect(screen.queryByText(/not validated for/)).not.toBeInTheDocument()
  })

  it('keeps a real execution failure labelled as an inference error', () => {
    renderPanel(
      workspaceFor({
        file_type: 'script',
        model_name: null,
        ml_inference_status: 'inference_error',
        ml_error: 'RuntimeError: worker unavailable',
      }),
    )

    expect(screen.getByText('Inference error')).toBeInTheDocument()
    expect(screen.queryByText('Unsupported language')).not.toBeInTheDocument()
  })

  it('labels a withheld run as withheld, not an inference error', () => {
    renderPanel(
      workspaceFor({
        file_type: 'script',
        model_name: null,
        ml_inference_status: 'withheld',
        ml_error: 'the selected PowerShell candidate is not active; ML withheld',
      }),
    )

    expect(screen.getByText('Withheld')).toBeInTheDocument()
    expect(screen.queryByText('Inference error')).not.toBeInTheDocument()
  })

  it('does not guess a class when the advisory prediction was not recorded', () => {
    renderPanel(
      workspaceFor({
        ml_prediction: 0,
        ml_predicted_class: null,
        ml_prediction_status: 'advisory',
        ml_confidence: 0.9,
      }),
    )

    expect(rowText('Prediction')).toContain('Not available')
    expect(rowText('Prediction status')).toContain('Advisory')
    expect(screen.queryByText(/benign/i)).not.toBeInTheDocument()
    expect(screen.queryByText(/malicious$/i)).not.toBeInTheDocument()
  })
})
