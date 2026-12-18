import { render, screen } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import Dashboard from './Dashboard'

vi.mock('@/lib/api', () => ({
  api: {
    dashboard: vi.fn().mockResolvedValue({
      stats: {
        total: 1,
        malicious: 0,
        suspicious: 0,
        low_risk: 0,
        benign: 1,
        inconclusive: 0,
        failed: 0,
      },
      avg_confidence: 0.9,
      confidence_sample: 1,
      recent_scope: 'Recent analyses',
      recent: [
        {
          id: 'a1',
          file_name: 'sample.exe',
          file_type: 'pe',
          verdict: 'benign',
          risk_level: 'low',
          risk_score: 0.1,
          confidence: 0.9,
          is_scored: true,
        },
      ],
      trend: { labels: [], total: [], malware: [], scope: 'No data' },
      risk: { values: { low: 1, medium: 0, high: 0, critical: 0 }, scope: 'No data' },
    }),
  },
  ApiError: class ApiError extends Error {},
}))

vi.mock('@/animations/motion-provider', () => ({
  useMotionPreference: () => ({ reduced: true }),
}))

vi.mock('@/components/charts/DashboardCharts', () => ({
  TrendChart: () => <div data-testid="trend-chart" />,
  RiskChart: () => <div data-testid="risk-chart" />,
}))

function renderDashboard() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>
    </QueryClientProvider>,
  )
  return client
}

describe('Dashboard', () => {
  it('uses the app-level QueryClient cache', async () => {
    const client = renderDashboard()

    expect(await screen.findByText('Threat overview')).toBeInTheDocument()
    expect(client.getQueryCache().find({ queryKey: ['dashboard'] })).toBeTruthy()
  })

  it('puts the ledger above the charts', async () => {
    renderDashboard()

    const ledger = await screen.findByRole('heading', { name: 'Recent analyses' })
    const history = screen.getByText('Signal history')
    expect(
      ledger.compareDocumentPosition(history) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy()
  })

  it('does not repeat the cluster figures as prose below it', async () => {
    renderDashboard()

    await screen.findByRole('heading', { name: 'Recent analyses' })
    expect(screen.queryByText('Signal basis')).not.toBeInTheDocument()
    expect(screen.queryByText(/Average confidence/)).not.toBeInTheDocument()
    expect(screen.queryByText(/Confidence sample/)).not.toBeInTheDocument()
    // The cluster itself still carries both figures.
    expect(screen.getByText('Mean malicious-class score')).toBeInTheDocument()
    expect(screen.getByText('Scored by a model')).toBeInTheDocument()
  })
})
