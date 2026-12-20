import { render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import Analyses from './Analyses'
import type { HistoryPageData } from '@/lib/types'

const history = vi.fn()

vi.mock('@/lib/api', () => ({
  api: {
    history: (...args: unknown[]) => history(...args),
    summaryReportUrl: () => '/api/v1/reports/summary',
    reportUrl: (id: string) => `/api/v1/reports/${id}/download`,
  },
  ApiError: class ApiError extends Error {
    constructor(public status: number, public detail: string) {
      super(detail)
      this.name = 'ApiError'
    }
  },
}))

vi.mock('@/animations/motion-provider', () => ({
  useMotionPreference: () => ({ reduced: true }),
}))

function page(overrides: Partial<HistoryPageData> = {}): HistoryPageData {
  return {
    items: [],
    total: 0,
    page: 1,
    page_size: 25,
    page_count: 1,
    has_next: false,
    has_previous: false,
    first_item_number: 0,
    last_item_number: 0,
    verdict_counts: {},
    applied_filters: {},
    ...overrides,
  } as HistoryPageData
}

function row(overrides: Record<string, unknown> = {}) {
  return {
    analysis_id: 'a1',
    file_name: 'invoice.exe',
    file_type: 'pe',
    file_size: 16,
    sha256: 'a'.repeat(64),
    verdict: 'malicious',
    is_malicious: true,
    status: 'completed',
    risk_score: 82.5,
    is_scored: true,
    risk_level: 'high',
    risk_score_basis: 'model output',
    ml_available: true,
    model_name: 'xgboost',
    model_version: '1.0',
    ml_error: null,
    started_at: '2026-12-19T10:00:00Z',
    completed_at: '2026-12-19T10:00:01Z',
    error: null,
    analysis_complete: true,
    core_analysis_status: 'complete',
    core_analysis_label: 'Analysis Complete',
    ...overrides,
  }
}

function renderAt(entry: string) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[entry]}>
        <Routes>
          <Route
            path="/dashboard/analyses"
            element={<Analyses />}
          />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

afterEach(() => {
  history.mockReset()
})

describe('analysis history page', () => {
  it('says an unscored analysis was not scored rather than showing a zero', async () => {
    history.mockResolvedValue(
      page({
        items: [row({ is_scored: false, risk_score: null, risk_score_basis: 'unscored' })],
        total: 1,
        first_item_number: 1,
        last_item_number: 1,
      }),
    )
    renderAt('/dashboard/analyses')

    expect(await screen.findByText('Not scored')).toBeInTheDocument()
    expect(screen.queryByText('0/100')).not.toBeInTheDocument()
  })

  it('distinguishes a filtered empty result from an empty history', async () => {
    history.mockResolvedValue(page())
    const { unmount } = renderAt('/dashboard/analyses?search=nothing-matches-this')
    expect(
      await screen.findByText('No analyses match these filters'),
    ).toBeInTheDocument()
    unmount()

    history.mockResolvedValue(page())
    renderAt('/dashboard/analyses')
    expect(await screen.findByText('No analyses yet')).toBeInTheDocument()
  })

  it('labels the pager and marks the current page for assistive technology', async () => {
    history.mockResolvedValue(
      page({
        items: [row()],
        total: 40,
        page: 2,
        page_size: 10,
        page_count: 4,
        has_next: true,
        has_previous: true,
        first_item_number: 11,
        last_item_number: 20,
      }),
    )
    renderAt('/dashboard/analyses?page=2&page_size=10')

    const nav = await screen.findByRole('navigation', { name: 'Analyses pagination' })
    expect(nav).toBeInTheDocument()
    expect(nav.querySelector('[aria-current="page"]')?.textContent).toBe('2')
  })

  it('lands a page past the end on the last page instead of an empty table', async () => {
    history.mockImplementation(async (params: { page?: number }) =>
      params.page === 99
        ? page({ items: [], total: 15, page: 99, page_size: 10, page_count: 2 })
        : page({
            items: [row({ analysis_id: 'last', file_name: 'file000.exe' })],
            total: 15,
            page: 2,
            page_size: 10,
            page_count: 2,
            has_previous: true,
            first_item_number: 11,
            last_item_number: 15,
          }),
    )
    renderAt('/dashboard/analyses?page=99&page_size=10')

    expect(await screen.findByText('file000.exe')).toBeInTheDocument()
    // The page re-requested the last page instead of leaving the empty slice up.
    await waitFor(() =>
      expect(history).toHaveBeenLastCalledWith(expect.objectContaining({ page: 2 })),
    )
    expect(history).not.toHaveBeenLastCalledWith(expect.objectContaining({ page: 99 }))
  })

  it('falls back to the default view when a bookmarked filter is rejected', async () => {
    history.mockImplementation(async (params: { verdict?: string }) => {
      if (params.verdict) {
        const { ApiError } = await import('@/lib/api')
        throw new ApiError(400, 'verdict must be one of: malicious, benign')
      }
      return page({
        items: [row({ file_name: 'a.exe' })],
        total: 1,
        first_item_number: 1,
        last_item_number: 1,
      })
    })
    renderAt('/dashboard/analyses?verdict=not-a-verdict')

    // The rejected filter is dropped and the unfiltered view is what renders.
    expect(await screen.findByText('a.exe')).toBeInTheDocument()
    await waitFor(() =>
      expect(history).toHaveBeenLastCalledWith(
        expect.objectContaining({ verdict: undefined }),
      ),
    )
  })
})
