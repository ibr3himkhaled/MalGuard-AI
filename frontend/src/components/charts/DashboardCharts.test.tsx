import { fireEvent, render, screen, within } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { RiskChart, TrendChart } from './DashboardCharts'

// jsdom has no canvas; the chart component itself is exercised by the browser checks.
vi.mock('./EChart', () => ({
  EChart: ({ label }: { label: string }) => <div role="img" aria-label={label} />,
}))

const risk = {
  values: { critical: 2, high: 1, medium: 0, low: 4 },
  scope: '10 most recent',
}

const trend = {
  labels: ['2026-12-16', '2026-12-17'],
  total: [3, 4],
  malware: [1, 2],
  scope: 'last ten days',
}

describe('RiskChart', () => {
  it('states the four risk levels as a table, with no second chart encoding', () => {
    const { container } = render(<RiskChart risk={risk} />)

    expect(screen.getByText('Risk distribution')).toBeInTheDocument()
    expect(screen.getByText('10 most recent')).toBeInTheDocument()
    expect(screen.getByRole('table')).toBeInTheDocument()
    expect(within(screen.getByRole('table')).getByText('Critical')).toBeInTheDocument()
    expect(container.querySelector('[role="img"]')).toBeNull()
  })

  it('says so when no risk level was recorded', () => {
    render(<RiskChart risk={{ values: { low: 0 }, scope: 'none' }} />)

    expect(screen.getByText('No risk data recorded for this period.')).toBeInTheDocument()
    expect(screen.queryByRole('table')).not.toBeInTheDocument()
  })
})

describe('TrendChart', () => {
  it('keeps the chart and puts the daily numbers behind a disclosure', () => {
    render(<TrendChart trend={trend} reducedMotion />)

    expect(screen.getByRole('img', { name: /Analyses and malware per day over 2 days/ })).toBeInTheDocument()
    const toggle = screen.getByRole('button', { name: /Daily counts/ })
    expect(toggle).toHaveAttribute('aria-expanded', 'false')
    expect(screen.queryByText('2026-12-16')).not.toBeInTheDocument()

    fireEvent.click(toggle)
    expect(screen.getByText('2026-12-16')).toBeInTheDocument()
    expect(screen.getByText('2026-12-17')).toBeInTheDocument()
  })

  it('labels the window from the data it was given', () => {
    render(<TrendChart trend={trend} reducedMotion />)

    // The old label said "10-day" no matter what the API returned.
    expect(screen.getByText('2-day analysis trend')).toBeInTheDocument()
    expect(screen.queryByText(/10-day/)).not.toBeInTheDocument()
  })

  it('still states the period totals without opening the table', () => {
    render(<TrendChart trend={trend} reducedMotion />)

    expect(
      screen.getByText(/7 analyses were recorded and 3 were classified as malware/),
    ).toBeInTheDocument()
  })
})
