import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { StaticFindings } from './AnalysisDetail'

describe('StaticFindings', () => {
  it('reports an empty scored breakdown as no findings, not as unrecorded', () => {
    render(<StaticFindings breakdown={[]} isScored />)

    expect(screen.getByText(/no scoring findings/i)).toBeInTheDocument()
    expect(screen.queryByText(/not recorded/i)).not.toBeInTheDocument()
  })

  it('keeps "not recorded" for an analysis that never scored the file', () => {
    render(<StaticFindings breakdown={[]} isScored={false} />)

    expect(screen.getByText(/not recorded/i)).toBeInTheDocument()
  })
})
