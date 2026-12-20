import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Download } from 'lucide-react'
import { api, ApiError } from '@/lib/api'
import type { HistoryQueryParams } from '@/lib/types'
import { Button, buttonVariants } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  CopyButton,
  EmptyState,
  ErrorState,
  LoadingBlock,
  PageHeader,
  Panel,
  RiskMeter,
  StatusBadge,
  verdictLabel,
  verdictTone,
} from '@/components/common'
import { cn, formatDate } from '@/lib/utils'

const PAGE_SIZE_DEFAULT = 25
const VERDICTS = ['malicious', 'suspicious', 'benign', 'inconclusive', 'failed'] as const

function toPageInt(value: string | null, fallback: number): number {
  const parsed = Number(value)
  return Number.isFinite(parsed) && parsed >= 1 ? parsed : fallback
}

function pageWindow(pageCount: number, page: number): number[] {
  const last = Math.max(1, pageCount)
  if (last <= 7) return Array.from({ length: last }, (_, index) => index + 1)
  const start = Math.max(1, Math.min(page - 3, last - 6))
  return Array.from({ length: 6 }, (_, index) => start + index)
}

/** One list of analyses. Search, filters and pagination all run on the server. */
export default function Analyses() {
  const [searchParams, setSearchParams] = useSearchParams()
  const committedSearch = searchParams.get('search') ?? ''
  // The URL holds the committed filter; the field keeps its own text so a
  // keystroke is never overwritten by the parameter it just wrote.
  const [searchDraft, setSearchDraft] = useState(committedSearch)

  const params = useMemo<HistoryQueryParams>(() => ({
    page: toPageInt(searchParams.get('page'), 1),
    page_size: toPageInt(searchParams.get('page_size'), PAGE_SIZE_DEFAULT),
    search: searchParams.get('search') || undefined,
    verdict: searchParams.get('verdict') || undefined,
    file_type: searchParams.get('file_type') || undefined,
    date_from: searchParams.get('date_from') || undefined,
    date_to: searchParams.get('date_to') || undefined,
  }), [searchParams])

  const { data, error, refetch } = useQuery({
    queryKey: ['history', params],
    queryFn: () => api.history(params),
  })

  const hasFilters = Boolean(
    params.search || params.verdict || params.file_type || params.date_from || params.date_to,
  )

  const updateFilter = useCallback((name: string, value: string) => {
    const next = new URLSearchParams(searchParams)
    if (value === '') next.delete(name)
    else next.set(name, value)
    if (name !== 'page') next.set('page', '1')
    setSearchParams(next, { replace: true })
  }, [searchParams, setSearchParams])

  const clearAll = useCallback(() => setSearchParams('', { replace: true }), [setSearchParams])

  // Follow the URL when it changes from somewhere else (a cleared filter, the
  // back button), never while the field is being typed into.
  useEffect(() => {
    setSearchDraft(committedSearch)
  }, [committedSearch])

  // Push the draft to the URL once typing pauses.
  useEffect(() => {
    if (searchDraft === committedSearch) return
    const timer = window.setTimeout(() => updateFilter('search', searchDraft), 300)
    return () => window.clearTimeout(timer)
  }, [searchDraft, committedSearch, updateFilter])

  // A stale bookmark is not an error: a page past the end falls back to the last
  // page rather than showing an empty table. The API answers such a page with an
  // empty slice plus the real page count, which is what a client clamps with.
  useEffect(() => {
    if (!data) return
    const last = Math.max(1, data.page_count)
    if (data.page > last) {
      const next = new URLSearchParams(searchParams)
      next.set('page', String(last))
      setSearchParams(next, { replace: true })
    }
  }, [data, searchParams, setSearchParams])

  // A rejected filter is also not an error: the API refuses a value it cannot
  // honour (400, naming the field) instead of silently widening the query, so a
  // bookmarked bad filter falls back to the unfiltered view instead of a dead
  // page.
  useEffect(() => {
    if (!(error instanceof ApiError) || error.status !== 400) return
    if (!searchParams.toString()) return
    setSearchParams('', { replace: true })
  }, [error, searchParams, setSearchParams])

  const pageHref = useCallback((page: number) => {
    const next = new URLSearchParams(searchParams)
    next.set('page', String(page))
    return `?${next.toString()}`
  }, [searchParams])

  return (
    <div>
      <PageHeader
        eyebrow="Records"
        title="Analyses"
        lede="Every analysis this instance has recorded. Filters and pagination run on the server; each row links to its report and its evidence."
        actions={
          <Link
            to={api.summaryReportUrl()}
            target="_blank"
            rel="noopener noreferrer"
            title="Download summary report"
            className={cn(buttonVariants({ variant: 'outline', size: 'sm' }), 'gap-2')}
          >
            <Download className="size-3.5 shrink-0" aria-hidden="true" /> PDF summary
          </Link>
        }
      />

      {error ? (
        <ErrorState
          message={error instanceof ApiError ? error.detail : error.message}
          onRetry={refetch}
        />
      ) : !data ? (
        <LoadingBlock rows={3} label="Loading analyses" />
      ) : (
        <>
          <Panel title="Filters" note="Changing any filter returns to the first page.">
            <form
              onSubmit={(event) => {
                event.preventDefault()
                if (searchDraft !== committedSearch) updateFilter('search', searchDraft)
              }}
            >
              <div className="grid items-end gap-3 sm:grid-cols-2 lg:grid-cols-12">
                <div className="lg:col-span-4">
                  <Label htmlFor="analyses-search">Search</Label>
                  <Input
                    id="analyses-search"
                    type="search"
                    maxLength={128}
                    placeholder="File name or SHA-256"
                    value={searchDraft}
                    onChange={(event) => setSearchDraft(event.target.value)}
                  />
                </div>
                <div className="lg:col-span-2">
                  <Label htmlFor="analyses-verdict">Verdict</Label>
                  <select
                    id="analyses-verdict"
                    value={params.verdict ?? ''}
                    onChange={(event) => updateFilter('verdict', event.target.value)}
                    className="mg-select"
                  >
                    <option value="">All verdicts</option>
                    {VERDICTS.map((verdict) => (
                      <option key={verdict} value={verdict}>{verdictLabel(verdict)}</option>
                    ))}
                  </select>
                </div>
                <div className="lg:col-span-2">
                  <Label htmlFor="analyses-file-type">File type</Label>
                  <Input
                    id="analyses-file-type"
                    type="text"
                    placeholder="e.g. pe"
                    value={params.file_type ?? ''}
                    onChange={(event) => updateFilter('file_type', event.target.value)}
                  />
                </div>
                <div className="lg:col-span-2">
                  <Label htmlFor="analyses-date-from">From</Label>
                  <Input
                    id="analyses-date-from"
                    type="date"
                    value={params.date_from ?? ''}
                    onChange={(event) => updateFilter('date_from', event.target.value)}
                  />
                </div>
                <div className="lg:col-span-2">
                  <Label htmlFor="analyses-date-to">To</Label>
                  <Input
                    id="analyses-date-to"
                    type="date"
                    value={params.date_to ?? ''}
                    onChange={(event) => updateFilter('date_to', event.target.value)}
                  />
                </div>
              </div>
              <div className="mt-3 flex flex-wrap items-center gap-3">
                <Button variant="outline" size="sm" onClick={clearAll}>Clear all</Button>
                <span className="text-[12px] text-ink-3">
                  {data.total > 0
                    ? `Showing ${data.first_item_number}–${data.last_item_number} of ${data.total}`
                    : '0 analyses'}
                </span>
                <span className="ml-auto flex flex-wrap items-center gap-2">
                  {VERDICTS.filter((verdict) => (data.verdict_counts[verdict] ?? 0) > 0).map((verdict) => (
                    <span key={verdict} className="inline-flex items-center gap-2 text-[12px] text-ink-3">
                      <StatusBadge tone={verdictTone(verdict)}>{verdictLabel(verdict)}</StatusBadge>
                      <span className="mg-num text-ink-2">{data.verdict_counts[verdict] ?? 0}</span>
                    </span>
                  ))}
                </span>
              </div>
            </form>
          </Panel>

          <div className="mg-section">
            <Panel title="Analysis records" note={`Page ${data.page} of ${Math.max(1, data.page_count)}`} flush>
              {data.total === 0 ? (
                <EmptyState
                  title={hasFilters ? 'No analyses match these filters' : 'No analyses yet'}
                  body={
                    hasFilters
                      ? 'Clear the filters to return to the complete record.'
                      : 'Upload a file to create the first analysis.'
                  }
                  action={
                    hasFilters ? (
                      <Button size="sm" onClick={clearAll}>Clear all filters</Button>
                    ) : (
                      <Link to="/dashboard/upload" className={buttonVariants({ size: 'sm' })}>Upload a file</Link>
                    )
                  }
                />
              ) : (
                <>
                  <div className="mg-table-wrap mg-table-wrap--actions">
                    <table className="mg-table">
                      <thead>
                        <tr>
                          <th scope="col">File</th>
                          <th scope="col">SHA-256</th>
                          <th scope="col">Verdict</th>
                          <th scope="col">Core analysis</th>
                          <th scope="col">Risk</th>
                          <th scope="col" className="text-right">Recorded</th>
                          <th scope="col" className="text-right">Report</th>
                        </tr>
                      </thead>
                      <tbody>
                        {data.items.map((item) => (
                          <tr key={item.analysis_id}>
                            <td className="max-w-[300px]">
                              <Link
                                to={`/dashboard/analysis/${item.analysis_id}`}
                                title={item.file_name}
                                className="block truncate font-medium text-ink no-underline hover:text-signal"
                              >
                                {item.file_name}
                              </Link>
                              <span className="text-[12px] text-ink-3">{item.file_type}</span>
                            </td>
                            <td className="whitespace-nowrap">
                              <span className="mg-mono text-ink-3">
                                {item.sha256.slice(0, 8)}
                              </span>{' '}
                              <CopyButton value={item.sha256} label="Copy SHA-256" />
                            </td>
                            <td>
                              <StatusBadge tone={verdictTone(item.verdict)}>{verdictLabel(item.verdict)}</StatusBadge>
                            </td>
                            <td>
                              {item.core_analysis_label ? (
                                <div className="space-y-1">
                                  <StatusBadge tone={item.analysis_complete ? 'success' : 'neutral'}>
                                    {item.core_analysis_label}
                                  </StatusBadge>
                                  {item.optional_enrichment_label && (
                                    <div className="text-[12px] text-ink-3">{item.optional_enrichment_label}</div>
                                  )}
                                </div>
                              ) : (
                                <span className="text-ink-3">Not recorded</span>
                              )}
                            </td>
                            <td>
                              {item.is_scored && item.risk_score !== null ? (
                                <RiskMeter level={item.risk_level} score={item.risk_score} />
                              ) : (
                                <span className="text-ink-3">Not scored</span>
                              )}
                            </td>
                            <td className="whitespace-nowrap text-right text-ink-2">{formatDate(item.started_at)}</td>
                            <td className="text-right">
                              <span className="inline-flex items-center gap-2">
                                <Link
                                  to={`/dashboard/analysis/${item.analysis_id}`}
                                  className="mg-btn mg-btn-link mg-btn-sm"
                                  aria-label={`View analysis ${item.file_name}`}
                                >
                                  View
                                </Link>
                                <a
                                  href={api.reportUrl(item.analysis_id)}
                                  aria-label={`Download PDF report for ${item.file_name}`}
                                  download
                                  className="mg-btn mg-btn-link mg-btn-sm"
                                >
                                  PDF
                                </a>
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>

                  {data.page_count > 1 && (
                    <nav aria-label="Analyses pagination" className="flex flex-wrap items-center justify-between gap-2 border-t border-line px-4 py-3">
                      <Link
                        to={data.has_previous ? pageHref(data.page - 1) : '#'}
                        aria-disabled={!data.has_previous}
                        className={cn(buttonVariants({ size: 'sm', variant: 'ghost' }), !data.has_previous && 'pointer-events-none opacity-50')}
                      >
                        Previous
                      </Link>
                      <div className="flex items-center gap-1">
                        {pageWindow(data.page_count, data.page).map((number) => (
                          <Link
                            key={number}
                            to={pageHref(number)}
                            aria-current={number === data.page ? 'page' : undefined}
                            className={buttonVariants({ size: 'sm', variant: number === data.page ? 'default' : 'ghost' })}
                          >
                            {number}
                          </Link>
                        ))}
                      </div>
                      <Link
                        to={data.has_next ? pageHref(data.page + 1) : '#'}
                        aria-disabled={!data.has_next}
                        className={cn(buttonVariants({ size: 'sm', variant: 'ghost' }), !data.has_next && 'pointer-events-none opacity-50')}
                      >
                        Next
                      </Link>
                    </nav>
                  )}
                </>
              )}
            </Panel>
          </div>
        </>
      )}
    </div>
  )
}
