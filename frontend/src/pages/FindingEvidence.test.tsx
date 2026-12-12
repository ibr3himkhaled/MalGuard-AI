import { render, screen } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import FindingEvidencePage from './FindingEvidence'

const RECORDED = {
  analysis_id: 'a1',
  finding_id: 'f_test',
  factor_name: 'High Entropy',
  description: 'High entropy observed.',
  category: 'structural',
  severity: 'high',
  evidence_kind: 'static_indicator',
  contribution: 10,
  score_before: 0,
  score_after: 10,
  score_basis: 'static analysis indicators only',
  recorded: true,
  unavailable_reason: null,
  evidence: [
    {
      evidence_id: 'ev_test',
      kind: 'extracted_feature',
      label: 'entropy',
      source: 'analyzer_feature',
      feature: 'entropy',
      fields: { value: 7.5 },
      limitations: 'whole-file Shannon entropy',
    },
  ],
  limitations: ['static observations at analysis time'],
  provenance: { analyzer: 'malguard.analyzers.pe' },
  capability: null,
}

const evidence = vi.fn()

vi.mock('@/lib/api', () => ({
  api: { findingEvidence: (...args: unknown[]) => evidence(...args) },
}))

vi.mock('@/animations/motion-provider', () => ({
  useMotionPreference: () => ({ reduced: true }),
}))

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={['/dashboard/analysis/a1/findings/f_test']}>
        <Routes>
          <Route
            path="/dashboard/analysis/:id/findings/:findingId"
            element={<FindingEvidencePage />}
          />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('FindingEvidence', () => {
  it('shows the recorded observation and its scoring contribution', async () => {
    evidence.mockResolvedValue(RECORDED)
    renderPage()

    expect(await screen.findByText('High Entropy')).toBeInTheDocument()
    expect(screen.getByText('+10.0')).toBeInTheDocument()
    expect(screen.getByText('0.0 → 10.0')).toBeInTheDocument()
    expect(screen.getByText('7.5')).toBeInTheDocument()
    expect(evidence).toHaveBeenCalledWith('a1', 'f_test')
  })

  it('does not pretend a historical finding has empty evidence', async () => {    evidence.mockResolvedValue({
      ...RECORDED,
      recorded: false,
      unavailable_reason: 'per-finding evidence was not recorded for this analysis',
      evidence: [],
      score_before: null,
      score_after: null,
    })
    renderPage()

    expect(
      await screen.findByText(/per-finding evidence was not recorded/i),
    ).toBeInTheDocument()
    expect(screen.getByText('not recorded')).toBeInTheDocument()
  })

  it('states when no capability row covers the extension instead of hiding the panel', async () => {
    evidence.mockResolvedValue(RECORDED)
    renderPage()

    expect(
      await screen.findByText(/no capability row is recorded for this extension/i),
    ).toBeInTheDocument()
  })
})
