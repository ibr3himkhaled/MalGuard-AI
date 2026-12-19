import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { Panel } from './common'

describe('Panel', () => {
  it('renders its body open by default and offers no toggle', () => {
    render(
      <Panel title="Static findings" eyebrow="Risk breakdown">
        <p>body content</p>
      </Panel>,
    )

    expect(screen.getByText('body content')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Static findings/ })).not.toBeInTheDocument()
  })

  it('folds the body behind the title while keeping the header note visible', () => {
    render(
      <Panel
        title="Format capability"
        eyebrow="Capability matrix"
        note="PDF · document · parser available"
        collapsible
        defaultOpen={false}
      >
        <p>format detail</p>
      </Panel>,
    )

    const toggle = screen.getByRole('button', { name: /Format capability/ })
    expect(toggle).toHaveAttribute('aria-expanded', 'false')
    expect(screen.queryByText('format detail')).not.toBeInTheDocument()
    expect(screen.getByText('PDF · document · parser available')).toBeInTheDocument()
    expect(screen.getByText('Capability matrix')).toBeInTheDocument()
  })

  it('opens and closes on the header trigger', async () => {
    render(
      <Panel title="Top features" collapsible defaultOpen={false}>
        <p>feature list</p>
      </Panel>,
    )

    const toggle = screen.getByRole('button', { name: /Top features/ })
    fireEvent.click(toggle)
    expect(toggle).toHaveAttribute('aria-expanded', 'true')
    expect(screen.getByText('feature list')).toBeInTheDocument()

    fireEvent.click(toggle)
    expect(toggle).toHaveAttribute('aria-expanded', 'false')
    await waitFor(() => expect(screen.queryByText('feature list')).not.toBeInTheDocument())
  })

  it('can start open and still fold', async () => {
    render(
      <Panel title="Identity" collapsible>
        <p>hash</p>
      </Panel>,
    )

    const toggle = screen.getByRole('button', { name: /Identity/ })
    expect(toggle).toHaveAttribute('aria-expanded', 'true')
    expect(screen.getByText('hash')).toBeInTheDocument()
    fireEvent.click(toggle)
    await waitFor(() => expect(screen.queryByText('hash')).not.toBeInTheDocument())
  })
})
