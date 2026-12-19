import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it } from 'vitest'
import type { RiskFinding } from '@/lib/types'
import { StaticFindings } from './AnalysisDetail'

const FINDING: RiskFinding = {
  factor_name: 'macro_part_count',
  contribution: 30,
  description: 'A VBA macro part is present.',
  severity: 'high',
  category: 'structure',
  evidence: 'observed',
  finding_id: 'f_test',
}

describe('StaticFindings', () => {
  it('renders findings that were actually recorded', () => {
    render(<StaticFindings breakdown={[FINDING]} status="findings" />)

    expect(screen.getByText('macro_part_count')).toBeInTheDocument()
    expect(screen.getByText('observed')).toBeInTheDocument()
    expect(screen.queryByText(/evidence unavailable/i)).not.toBeInTheDocument()
  })

  it('reports a completed extraction with no findings as a valid empty result', () => {
    render(
      <StaticFindings
        breakdown={[]}
        status="completed_empty"
        label="Static analysis completed — no risk findings recorded."
      />,
    )

    expect(screen.getByText(/no risk findings recorded/i)).toBeInTheDocument()
    expect(screen.queryByText(/not recorded/i)).not.toBeInTheDocument()
    expect(screen.queryByText(/unavailable/i)).not.toBeInTheDocument()
  })

  it('reports an incomplete analysis with its reason', () => {
    render(
      <StaticFindings
        breakdown={[]}
        status="incomplete"
        label="Static analysis incomplete"
        reason="feature extraction reported 'partial'"
      />,
    )

    expect(screen.getByText('Static analysis incomplete')).toBeInTheDocument()
    expect(screen.getByText(/partial/)).toBeInTheDocument()
  })

  it('reports an analysis that never ran as not performed', () => {
    render(<StaticFindings breakdown={[]} status="not_performed" />)

    expect(screen.getByText('Static analysis not performed')).toBeInTheDocument()
  })

  it('does not turn missing evidence into a successful empty result', () => {
    render(<StaticFindings breakdown={[]} status="unavailable" />)

    expect(screen.getByText('Static analysis evidence unavailable')).toBeInTheDocument()
    expect(screen.queryByText(/no risk findings recorded/i)).not.toBeInTheDocument()
  })

  it('links each finding to its evidence page when the analysis id is known', () => {
    render(
      <MemoryRouter>
        <StaticFindings breakdown={[FINDING]} status="findings" analysisId="a1" />
      </MemoryRouter>,
    )

    expect(screen.getByRole('link', { name: /open evidence for macro_part_count/i })).toHaveAttribute(
      'href',
      '/dashboard/analysis/a1/findings/f_test',
    )
  })
})

describe('the findings panel names itself by whether a score exists', () => {
  it('calls stored findings a risk breakdown when the analysis was scored', () => {
    render(<StaticFindings breakdown={[FINDING]} status="findings" scored />)

    expect(screen.getByText('Risk breakdown')).toBeInTheDocument()
  })

  it('never presents an unscored analysis findings as a risk breakdown', () => {
    // The regression this guards: findings written before a crash are evidence,
    // not a score, so the panel must not label them as a breakdown.
    render(<StaticFindings breakdown={[FINDING]} status="findings" />)

    expect(screen.queryByText('Risk breakdown')).not.toBeInTheDocument()
    expect(screen.getAllByText('Static findings').length).toBeGreaterThan(0)
  })
})
