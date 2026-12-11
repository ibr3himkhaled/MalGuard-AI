import type {
  AnalysisWorkspace,
  AuthMe,
  Bootstrap,
  DashboardSummary,
  FindingEvidence,
  GraphResponse,
  HistoryPageData,
  HistoryQueryParams,
  PivotResponse,
  SimilarClustersResponse,
  SimilarMatchesResponse,
  UploadResponse,
} from './types'

export class ApiError extends Error {
  constructor(
    public status: number,
    public detail: string,
    public code?: string,
  ) {
    super(detail)
    this.name = 'ApiError'
  }
}

export function readCookie(name: string): string | null {
  const prefix = `${name}=`
  const entry = document.cookie.split('; ').find((item) => item.startsWith(prefix))
  return entry ? decodeURIComponent(entry.slice(prefix.length)) : null
}

let csrfBootstrap: Promise<unknown> | null = null

async function ensureCsrf(): Promise<void> {
  if (readCookie('malguard_csrf')) return
  csrfBootstrap ??= apiFetch('/api/v1/auth/csrf').finally(() => {
    csrfBootstrap = null
  })
  await csrfBootstrap
}

function csrfHeaders(): Record<string, string> {
  const token = readCookie('malguard_csrf')
  return token ? { 'X-CSRF-Token': token } : {}
}

export async function apiFetch<T>(
  path: string,
  init: RequestInit = {},
): Promise<T> {
  const method = (init.method ?? 'GET').toUpperCase()
  const unsafe = !['GET', 'HEAD', 'OPTIONS'].includes(method)
  const headers = new Headers(init.headers)
  if (!headers.has('Accept')) headers.set('Accept', 'application/json')
  if (init.body && !(init.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }
  if (unsafe) {
    await ensureCsrf()
    for (const [key, value] of Object.entries(csrfHeaders())) headers.set(key, value)
  }

  const response = await fetch(path, {
    ...init,
    method,
    headers,
    credentials: 'same-origin',
    cache: 'no-store',
  })
  if (!response.ok) {
    let detail = `Request failed (${response.status})`
    let code: string | undefined
    try {
      const payload = (await response.json()) as { detail?: string; error?: string }
      detail = payload.detail ?? detail
      code = payload.error
    } catch {
      /* Non-JSON error responses still carry a status. */
    }
    // A 401 from the identity probe is the normal "not signed in" answer;
    // treating it as session loss would trap the login page in a self-redirect.
    if (response.status === 401 && path !== '/api/v1/auth/me') {
      window.dispatchEvent(new CustomEvent('malguard:unauthorized'))
    }
    throw new ApiError(response.status, detail, code)
  }
  if (response.status === 204) return undefined as T
  return (await response.json()) as T
}

export const api = {
  auth: {
    me: () => apiFetch<AuthMe>('/api/v1/auth/me'),
    csrf: () => apiFetch<{ csrf_token: string; cookie_name: string }>('/api/v1/auth/csrf'),
    login: (username: string, password: string) =>
      apiFetch<{ user: AuthMe['user']; csrf_token: string; session_expires_in: number }>(
        '/api/v1/auth/login',
        { method: 'POST', body: JSON.stringify({ username, password }) },
      ),
    signup: (username: string, password: string) =>
      apiFetch<{ user: AuthMe['user'] }>('/api/v1/auth/setup', {
        method: 'POST',
        body: JSON.stringify({ username, password }),
      }),
    logout: () =>
      apiFetch<{ status: string; sessions_revoked: number }>('/api/v1/auth/logout', {
        method: 'POST',
      }),
  },
  bootstrap: () => apiFetch<Bootstrap>('/api/v1/ui/bootstrap'),
  dashboard: () => apiFetch<DashboardSummary>('/api/v1/ui/dashboard'),
  history: (params: HistoryQueryParams) => {
    const query = new URLSearchParams()
    for (const [key, value] of Object.entries(params)) {
      if (value !== undefined && value !== null && value !== '') query.set(key, String(value))
    }
    const suffix = query.toString()
    return apiFetch<HistoryPageData>(`/api/v1/analyze${suffix ? `?${suffix}` : ''}`)
  },
  analysis: (id: string) => apiFetch<AnalysisWorkspace>(`/api/v1/ui/analysis/${encodeURIComponent(id)}`),
  findingEvidence: (analysisId: string, findingId: string) =>
    apiFetch<FindingEvidence>(
      `/api/v1/analyze/${encodeURIComponent(analysisId)}/findings/${encodeURIComponent(findingId)}/evidence`,
    ),
  analysisStatus: (id: string) =>
    apiFetch<{ analysis_id: string; status: string; error?: string | null; ml_error?: string | null }>(
      `/api/v1/analyze/${encodeURIComponent(id)}`,
    ),
  upload: (file: File, signal?: AbortSignal) => {
    const body = new FormData()
    body.append('file', file)
    return apiFetch<UploadResponse>('/api/v1/analyze/upload', { method: 'POST', body, signal })
  },
  analyze: (file: File, signal?: AbortSignal) => {
    const body = new FormData()
    body.append('file', file)
    return apiFetch<AnalysisWorkspace['result']>('/api/v1/analyze/analyze', {
      method: 'POST',
      body,
      signal,
    })
  },
  reportUrl: (id: string) => `/api/v1/reports/${encodeURIComponent(id)}/download`,
  summaryReportUrl: () => '/api/v1/reports/summary/download',
  models: {
    selectAlgorithm: (route: string, algorithm: string, reason?: string) =>
      apiFetch<{
        selection: Record<string, unknown>
        algorithm: string
        candidate: string
        version: string
        enforcement_mode: string
      }>(`/api/v1/models/selection/${encodeURIComponent(route)}/algorithm`, {
        method: 'POST',
        body: JSON.stringify({ algorithm, reason: reason ?? null }),
      }),
    verifyCandidate: (name: string, version: string) =>
      apiFetch<{
        name: string
        version: string
        loadable: boolean
        feature_count: number
        estimator_feature_count: number | null
        schema_matches: boolean
        report_only: boolean
      }>(
        `/api/v1/models/candidates/${encodeURIComponent(name)}/${encodeURIComponent(version)}/verify`,
      ),
  },
  threatIntel: {
    pivot: (params: {
      indicator_type: string
      value: string
      page?: number
      page_size?: number
    }) => {
      const query = new URLSearchParams()
      query.set('indicator_type', params.indicator_type)
      query.set('value', params.value)
      if (params.page !== undefined) query.set('page', String(params.page))
      if (params.page_size !== undefined) query.set('page_size', String(params.page_size))
      return apiFetch<PivotResponse>(`/api/v1/threat-intel/pivot?${query.toString()}`)
    },
    graph: (params: {
      analysis_id?: string
      case_id?: string
      indicator_type?: string
      value?: string
      max_nodes?: number
      max_depth?: number
    }) => {
      const query = new URLSearchParams()
      if (params.analysis_id !== undefined) query.set('analysis_id', params.analysis_id)
      if (params.case_id !== undefined) query.set('case_id', params.case_id)
      if (params.indicator_type !== undefined)
        query.set('indicator_type', params.indicator_type)
      if (params.value !== undefined) query.set('value', params.value)
      if (params.max_nodes !== undefined) query.set('max_nodes', String(params.max_nodes))
      if (params.max_depth !== undefined) query.set('max_depth', String(params.max_depth))
      return apiFetch<GraphResponse>(`/api/v1/threat-intel/graph?${query.toString()}`)
    },
  },
  similarity: {
    similar: (params: {
      sample_sha256: string
      algorithm?: string
      file_type?: string
      limit?: number
      offset?: number
    }) => {
      const query = new URLSearchParams()
      query.set('sample_sha256', params.sample_sha256)
      if (params.algorithm !== undefined) query.set('algorithm', params.algorithm)
      if (params.file_type !== undefined) query.set('file_type', params.file_type)
      if (params.limit !== undefined) query.set('limit', String(params.limit))
      if (params.offset !== undefined) query.set('offset', String(params.offset))
      return apiFetch<SimilarMatchesResponse>(
        `/api/v1/similarity/samples/${encodeURIComponent(params.sample_sha256)}/similar?${query.toString()}`
      )
    },
    clusters: (params: {
      file_type?: string
      min_cluster_size?: number
      limit?: number
    }) => {
      const query = new URLSearchParams()
      if (params.file_type !== undefined) query.set('file_type', params.file_type)
      if (params.min_cluster_size !== undefined)
        query.set('min_cluster_size', String(params.min_cluster_size))
      if (params.limit !== undefined) query.set('limit', String(params.limit))
      return apiFetch<SimilarClustersResponse>(
        `/api/v1/similarity/clusters?${query.toString()}`
      )
    },
  },
  attackCoverage: {
    report: (params: Record<string, string | number | boolean | undefined> = {}) => {
      const query = new URLSearchParams()
      for (const [k, v] of Object.entries(params)) {
        if (v !== undefined && v !== '') query.set(k, String(v))
      }
      const suffix = query.toString()
      return apiFetch<import('./types').AttackCoverageReport>(
        `/api/v1/security-intelligence/attck/coverage${suffix ? `?${suffix}` : ''}`
      )
    },
    techniques: (params: Record<string, string | number | boolean | undefined> = {}) => {
      const query = new URLSearchParams()
      for (const [k, v] of Object.entries(params)) {
        if (v !== undefined && v !== '') query.set(k, String(v))
      }
      const suffix = query.toString()
      return apiFetch<{ techniques: import('./types').AttackCoverageTechnique[]; metrics: import('./types').AttackCoverageMetrics }>(
        `/api/v1/security-intelligence/attck/coverage/techniques${suffix ? `?${suffix}` : ''}`
      )
    },
    gaps: (params: Record<string, string | number | boolean | undefined> = {}) => {
      const query = new URLSearchParams()
      for (const [k, v] of Object.entries(params)) {
        if (v !== undefined && v !== '') query.set(k, String(v))
      }
      const suffix = query.toString()
      return apiFetch<{ gaps: import('./types').AttackCoverageTechnique[]; recommendations: import('./types').AttackGapRecommendation[]; metrics: import('./types').AttackCoverageMetrics; limitations: string[] }>(
        `/api/v1/security-intelligence/attck/coverage/gaps${suffix ? `?${suffix}` : ''}`
      )
    },
    mappings: (params: Record<string, string | number | boolean | undefined> = {}) => {
      const query = new URLSearchParams()
      for (const [k, v] of Object.entries(params)) {
        if (v !== undefined && v !== '') query.set(k, String(v))
      }
      const suffix = query.toString()
      return apiFetch<{ mappings: import('./types').AttackDetectorMapping[]; mapping_count: number }>(
        `/api/v1/security-intelligence/attck/coverage/mappings${suffix ? `?${suffix}` : ''}`
      )
    },
    export: (params: Record<string, string | number | boolean | undefined> = {}) => {
      const query = new URLSearchParams()
      for (const [k, v] of Object.entries(params)) {
        if (v !== undefined && v !== '') query.set(k, String(v))
      }
      const suffix = query.toString()
      return apiFetch<import('./types').AttackCoverageExport>(
        `/api/v1/security-intelligence/attck/coverage/export${suffix ? `?${suffix}` : ''}`
      )
    },
  },
  attribution: {
    get: (analysisId: string, refresh = false) =>
      apiFetch<import('./types').AttributionResponse>(
        `/api/v1/analyze/${encodeURIComponent(analysisId)}/attribution${refresh ? '?refresh=true' : ''}`
      ),
    review: (analysisId: string, attributionId: string, body: { decision: string; corrected_name?: string; corrected_kind?: string; notes?: string }) =>
      apiFetch<import('./types').AttributionReview>(
        `/api/v1/analyze/${encodeURIComponent(analysisId)}/attribution/${encodeURIComponent(attributionId)}/review`,
        { method: 'POST', body: JSON.stringify(body) }
      ),
    families: (params: Record<string, string | number | undefined> = {}) => {
      const query = new URLSearchParams()
      for (const [k, v] of Object.entries(params)) if (v !== undefined) query.set(k, String(v))
      const suffix = query.toString()
      return apiFetch<import('./types').AttributionList>(
        `/api/v1/attribution/families${suffix ? `?${suffix}` : ''}`
      )
    },
    campaigns: (params: Record<string, string | number | undefined> = {}) => {
      const query = new URLSearchParams()
      for (const [k, v] of Object.entries(params)) if (v !== undefined) query.set(k, String(v))
      const suffix = query.toString()
      return apiFetch<import('./types').AttributionList>(
        `/api/v1/attribution/campaigns${suffix ? `?${suffix}` : ''}`
      )
    },
  },
  rescan: {
    config: () => apiFetch<Record<string, unknown>>('/api/v1/rescan/config'),
    eligibility: (params: Record<string, string | undefined> = {}) => {
      const query = new URLSearchParams()
      for (const [k, v] of Object.entries(params)) if (v) query.set(k, v)
      return apiFetch<import('./types').RescanPreview>(`/api/v1/rescan/eligibility?${query.toString()}`)
    },
    createJob: (body: { criteria_type: string; criteria?: Record<string, unknown>; job_type?: string }) =>
      apiFetch<import('./types').RescanJob>('/api/v1/rescan/jobs', { method: 'POST', body: JSON.stringify(body) }),
    jobs: (limit = 50, offset = 0) =>
      apiFetch<import('./types').RescanJobList>(`/api/v1/rescan/jobs?limit=${limit}&offset=${offset}`),
    job: (id: string) => apiFetch<import('./types').RescanJob>(`/api/v1/rescan/jobs/${encodeURIComponent(id)}`),
    cancel: (id: string) => apiFetch<import('./types').RescanJob>(`/api/v1/rescan/jobs/${encodeURIComponent(id)}/cancel`, { method: 'POST' }),
    records: (id: string, limit = 100, offset = 0) =>
      apiFetch<import('./types').RescanRecords>(`/api/v1/rescan/jobs/${encodeURIComponent(id)}/records?limit=${limit}&offset=${offset}`),
    analysisHistory: (analysisId: string) =>
      apiFetch<import('./types').RescanRecords>(`/api/v1/analyses/${encodeURIComponent(analysisId)}/rescans`),
    schedules: () => apiFetch<import('./types').RescanSchedule[]>('/api/v1/rescan/schedules'),
    createSchedule: (body: Record<string, unknown>) =>
      apiFetch<import('./types').RescanSchedule>('/api/v1/rescan/schedules', { method: 'POST', body: JSON.stringify(body) }),
    updateSchedule: (id: string, body: Record<string, unknown>) =>
      apiFetch<import('./types').RescanSchedule>(`/api/v1/rescan/schedules/${encodeURIComponent(id)}`, { method: 'PUT', body: JSON.stringify(body) }),
  },
}
