import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { describe, expect, it, vi } from 'vitest'
import Login from './Login'
import Upload from './Upload'

vi.mock('@/lib/auth', () => ({
  useAuth: () => ({ user: null, refresh: vi.fn() }),
}))
vi.mock('@/lib/api', () => ({
  api: {
    bootstrap: vi.fn().mockResolvedValue({
      capabilities: { formats: [], routes: [] },
      signup: { open: false, title: '', explanation: '' },
      runtime: { app_version: 'test' },
      max_upload_mb: 10,
    }),
    capabilities: vi.fn().mockResolvedValue({ formats: [] }),
    upload: vi.fn(),
    analysis: vi.fn(),
  },
  ApiError: class ApiError extends Error {},
}))

function wrap(ui: React.ReactElement) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return (
    <QueryClientProvider client={client}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>
  )
}

describe('basic a11y smoke', () => {
  it('login form has labeled controls and submit button', async () => {
    render(wrap(<Login />))
    expect(await screen.findByLabelText(/username/i)).toBeInTheDocument()
    expect(screen.getByLabelText(/^password$/i)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /sign in/i })).toBeInTheDocument()
  })

  it('upload page exposes file input and analyze control', async () => {
    const { container } = render(wrap(<Upload />))
    expect(await screen.findByRole('button', { name: /analyze file/i })).toBeInTheDocument()
    expect(container.querySelector('#fileInput')).toBeTruthy()
  })
})
