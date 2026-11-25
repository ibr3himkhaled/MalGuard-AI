import { afterEach, describe, expect, it, vi } from 'vitest'
import { apiFetch, readCookie } from './api'

afterEach(() => {
  vi.restoreAllMocks()
  document.cookie = 'malguard_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/'
})

describe('API client', () => {
  it('reads the readable CSRF cookie', () => {
    document.cookie = 'malguard_csrf=abc123; path=/'
    expect(readCookie('malguard_csrf')).toBe('abc123')
  })

  it('attaches the CSRF header only to state-changing requests', async () => {
    document.cookie = 'malguard_csrf=abc123; path=/'
    const fetchMock = vi.fn().mockImplementation(async () =>
      new Response(JSON.stringify({ ok: true }), { status: 200 }),
    )
    vi.stubGlobal('fetch', fetchMock)

    await apiFetch('/api/v1/test', { method: 'POST', body: '{}' })
    const unsafe = fetchMock.mock.calls[0][1] as RequestInit
    expect(new Headers(unsafe.headers).get('X-CSRF-Token')).toBe('abc123')
    expect(unsafe.credentials).toBe('same-origin')

    await apiFetch('/api/v1/test')
    const safe = fetchMock.mock.calls[1][1] as RequestInit
    expect(new Headers(safe.headers).get('X-CSRF-Token')).toBeNull()
  })

  it('uses the server detail for errors', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ detail: 'file_type_not_supported' }), { status: 422 }),
      ),
    )
    await expect(apiFetch('/api/v1/test')).rejects.toThrow('file_type_not_supported')
  })
})
