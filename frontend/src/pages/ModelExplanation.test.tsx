import { fireEvent, render, screen, within } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import type { AnalysisWorkspace } from '@/lib/types'
import ModelExplanationPage from './ModelExplanation'

const WORKSPACE = {
  result: {
    analysis_id: 'a1',
    file_name: 'deck.ppt',
    file_type: 'legacy_office',
    sha256: 'c'.repeat(64),
    model_name: 'legacy_powerpoint_xgboost',
    model_version: '1.0.0',
    schema_id: 'schema1',
    feature_schema_id: 'names1',
    ml_predicted_class: 'malicious',
    ml_stored_prediction: 0,
    ml_prediction_status: 'advisory',
    ml_confidence: 0.7618,
    ml_threshold: 0.5,
    ml_threshold_source: 'sidecar.threshold',
    ml_calibration_status: 'not_recorded',
    ml_enforcement_eligible: false,
    ml_enforcement_reason: 'model is declared report_only',
    ml_effective_enforcement_mode: 'report_only',
    risk_score: 0,
    risk_level: 'low',
    verdict: 'low_risk',
    breakdown: [],
  },
  security_intelligence: null,
  top_features: { ppt_entropy_mean: 0.4 },
  local_explanation: {
    available: true,
    method: 'shap',
    scope: 'local',
    unit: 'log_odds',
    baseline: 'zero-feature reference row',
    base_value: 1.8143,
    reference_output: 2.5701,
    total_contribution: 0.7558,
    additivity_error: 1e-9,
    verified: true,
    omitted: 0,
    contributions: [
      { feature: 'ppt_entropy_mean', contribution: 2.1795 },
      { feature: 'ppt_stream_count', contribution: -1.4237 },
    ],
    feature_values: [{ feature: 'ppt_entropy_mean', value: 7.6124 }],
    feature_provenance: [
      {
        feature: 'ppt_entropy_mean',
        position: 0,
        value: 7.6124,
        value_type: 'float64',
        measurement_status: 'measured',
        transform: 'none',
        schema_id: 'schema1',
      },
      {
        feature: 'ppt_stream_count',
        position: 3,
        value: 2.0794,
        value_type: 'float64',
        measurement_status: 'policy_default_zero',
        transform: 'none',
        schema_id: 'schema1',
      },
    ],
    reason: null,
  },
  explanation_state: { state: 'local', available: true, reason: 'verified' },
  model_schema: {
    schema_id: 'schema1',
    names_id: 'names1',
    label: 'powerpoint_ppt_legacy_0.1.0',
    schema_version: '0.1.0',
    feature_count: 45,
    dtype: 'float64',
    extractor: 'malguard.ml.powerpoint_features.extract_ppt_features',
    extractor_version: '0.1.0',
    preprocessing: 'none',
    missing_value_policy: 'every expected key is required',
  },
  feature_definitions: { ppt_entropy_mean: 'Mean Shannon entropy (bits/byte).' },
  capability: {},
  evidence_capability: null,
  capability_label: '',
  pe_subtype_label: '',
  ml_declined: false,
  not_validated_message: '',
} as unknown as AnalysisWorkspace

const analysis = vi.fn()

vi.mock('@/lib/api', () => ({
  api: { analysis: (...args: unknown[]) => analysis(...args) },
}))

vi.mock('@/animations/motion-provider', () => ({
  useMotionPreference: () => ({ reduced: true }),
}))

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={['/dashboard/analysis/a1/model-explanation']}>
        <Routes>
          <Route path="/dashboard/analysis/:id/model-explanation" element={<ModelExplanationPage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('ModelExplanation', () => {
  it('shows each contribution beside the exact value it was computed from', async () => {
    analysis.mockResolvedValue(WORKSPACE)
    renderPage()

    expect((await screen.findAllByText('ppt_entropy_mean')).length).toBeGreaterThan(0)
    expect(screen.getByText(/report-only placeholder/)).toBeInTheDocument()
    expect(screen.getAllByText('7.6124').length).toBeGreaterThan(0)
    expect(screen.getByText('+2.1795')).toBeInTheDocument()
    expect(screen.getByText('-1.4237')).toBeInTheDocument()
  })

  it('does not call an advisory APK answer a report-only placeholder', async () => {
    analysis.mockResolvedValue({
      ...WORKSPACE,
      result: {
        ...WORKSPACE.result,
        file_type: 'apk',
        ml_predicted_class: 'benign',
        ml_stored_prediction: 0,
        ml_prediction_status: 'advisory',
        ml_enforcement_eligible: false,
      },
    })
    renderPage()

    await screen.findByText('benign')
    expect(screen.queryByText(/report-only placeholder/)).not.toBeInTheDocument()
  })

  it('marks a contribution whose input value was never stored as unavailable', async () => {
    analysis.mockResolvedValue(WORKSPACE)
    renderPage()

    await screen.findByText('ppt_stream_count')
    expect(screen.getByText('Unavailable')).toBeInTheDocument()
  })

  it('states the reason instead of inventing contributions when none were recorded', async () => {
    analysis.mockResolvedValue({
      ...WORKSPACE,
      local_explanation: {
        ...WORKSPACE.local_explanation!,
        available: false,
        contributions: [],
        feature_values: [],
        reason: 'no verified local explanation was produced for this prediction',
      },
      explanation_state: { state: 'global', available: false, reason: 'global importance only' },
    })
    renderPage()

    expect(
      await screen.findByText(/no verified local explanation was produced/i),
    ).toBeInTheDocument()
    expect(screen.queryByRole('table')).not.toBeInTheDocument()
  })

  it('inspects a feature row on demand', async () => {
    analysis.mockResolvedValue(WORKSPACE)
    renderPage()

    await screen.findAllByText('ppt_entropy_mean')
    fireEvent.click(screen.getAllByRole('button', { name: 'Inspect' })[0])

    expect(screen.getByText(/Mean Shannon entropy/)).toBeInTheDocument()
    expect(screen.getAllByText(/extract_ppt_features/).length).toBeGreaterThan(0)
    expect(screen.getByText('#0')).toBeInTheDocument()
    expect(screen.getByText('measured')).toBeInTheDocument()
  })

  it('filters the contribution table by feature name', async () => {
    analysis.mockResolvedValue(WORKSPACE)
    renderPage()

    await screen.findAllByText('ppt_entropy_mean')
    fireEvent.change(screen.getByLabelText('Search feature names'), {
      target: { value: 'stream' },
    })

    const table = screen.getByRole('table')
    expect(within(table).queryByText('ppt_entropy_mean')).not.toBeInTheDocument()
    expect(within(table).getByText('ppt_stream_count')).toBeInTheDocument()
  })
})
