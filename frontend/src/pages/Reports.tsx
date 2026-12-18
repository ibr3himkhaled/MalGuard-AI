"use client"

import { useCallback, useMemo } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Download } from 'lucide-react'
import { api, ApiError } from '@/lib/api'
import type { HistoryQueryParams } from '@/lib/types'
import { Button, buttonVariants } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Table,
  TableBody,
  TableCaption,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import {
  CopyButton,
  EmptyState,
  ErrorState,
  LoadingBlock,
  PageHeader,
  Panel,
  StatusBadge,
  toneForRisk,
  toneForVerdict,
  verdictLabel,
} from '@/components/common'
import { Stagger } from '@/components/motion/Primitives'
import { cn } from '@/lib/utils'

const PAGE_SIZE_DEFAULT = 25
const VERDICTS = ['malicious', 'benign', 'inconclusive', 'failed'] as const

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

export function HistoryList({ variant }: { variant: 'reports' | 'history' }) {
  const [searchParams, setSearchParams] = useSearchParams()
  const isReports = variant === 'reports'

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

  const pageHref = useCallback((page: number) => {
    const next = new URLSearchParams(searchParams)
    next.set('page', String(page))
    return `?${next.toString()}`
  }, [searchParams])

  const eyebrow = isReports ? 'Analysis reports' : 'Analysis history'
  const title = isReports ? 'Reports' : 'History'
  const lede = isReports
    ? 'Server-side search, filters, and pagination for analyses, with per-analysis PDF reports.'
    : 'Server-side search, filters, and pagination for the analyses stored by the running service.'

  return (
    <Stagger>
      <PageHeader
        index={isReports ? '03' : '04'}
        eyebrow={eyebrow}
        title={title}
        lede={lede}
        actions={
          <Link
            to={api.summaryReportUrl()}
            target="_blank"
            rel="noopener noreferrer"
            title="Download summary report"
            className={cn(buttonVariants({ variant: 'link', size: 'sm' }), 'gap-1.5')}
          >
            <Download className="size-3.5 shrink-0" aria-hidden="true" /> Download PDF summary
          </Link>
        }
      />
      {error ? (
        <ErrorState
          message={error instanceof ApiError ? error.detail : error.message}
          onRetry={refetch}
        />
      ) : !data ? (
        <LoadingBlock rows={3} label="Loading history" />
      ) : (
        <>
          <p className="text-[12px] text-text-subtle">
            {data.total > 0
              ? `Showing ${data.first_item_number}–${data.last_item_number} of ${data.total} scan${
                  data.total === 1 ? '' : 's'
                }`
              : '0 scans in history'}
          </p>

          <Panel
            eyebrow="Filters"
            title="Analysis filters"
            note="Every filter runs on the server; changing a filter returns to page 1."
          >
            <form onSubmit={(event) => event.preventDefault()}>
              <div className="grid gap-3 items-end sm:grid-cols-4 lg:grid-cols-6">
                <div className="lg:col-span-2">
                  <Label htmlFor="reports-search">Search</Label>
                  <Input
                    id="reports-search"
                    type="search"
                    maxLength={128}
                    placeholder="File name or SHA-256"
                    value={params.search ?? ''}
                    onChange={(event) => updateFilter('search', event.target.value)}
                  />
                </div>
                <div>
                  <Label htmlFor="reports-verdict">Verdict</Label>
                  <select
                    id="reports-verdict"
                    value={params.verdict ?? ''}
                    onChange={(event) => updateFilter('verdict', event.target.value)}
                    className="h-9 w-full min-w-0 rounded-md border border-input bg-background/30 px-2.5 py-1 text-sm transition-colors outline-none focus-visible:border-ring focus-visible:ring-1 focus-visible:ring-ring disabled:pointer-events-none disabled:cursor-not-allowed disabled:bg-input/50 disabled:opacity-50 dark:bg-input/30 dark:disabled:bg-input/80 dark:aria-invalid:border-destructive/50 dark:aria-invalid:ring-destructive/40"
                  >
                    <option value="">All verdicts</option>
                    {VERDICTS.map((verdict) => (
                      <option key={verdict} value={verdict}>
                        {verdictLabel(verdict)}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <Label htmlFor="reports-file-type">File type</Label>
                  <Input
                    id="reports-file-type"
                    type="text"
                    placeholder="e.g. pe"
                    value={params.file_type ?? ''}
                    onChange={(event) => updateFilter('file_type', event.target.value)}
                  />
                </div>
                <div>
                  <Label htmlFor="reports-date-from">From</Label>
                  <Input
                    id="reports-date-from"
                    type="date"
                    value={params.date_from ?? ''}
                    onChange={(event) => updateFilter('date_from', event.target.value)}
                  />
                </div>
                <div>
                  <Label htmlFor="reports-date-to">To</Label>
                  <Input
                    id="reports-date-to"
                    type="date"
                    value={params.date_to ?? ''}
                    onChange={(event) => updateFilter('date_to', event.target.value)}
                  />
                </div>
                <div className="flex items-end gap-2">
                  <Button variant="outline" size="xs" onClick={clearAll}>
                    Clear all
                  </Button>
                </div>
              </div>
            </form>
          </Panel>

          {data.total > 0 && (
            <Panel eyebrow="Verdicts" title="Verdicts in this result">
              <div className="flex flex-wrap gap-4 text-[12px] text-text-subtle">
                {VERDICTS.map((verdict) => (
                  <span key={verdict} className="flex items-center gap-1">
                    <span className="font-mono font-semibold">{data.verdict_counts[verdict] ?? 0}</span>{' '}
                    {verdictLabel(verdict)}
                  </span>
                ))}
              </div>
            </Panel>
          )}

          <Panel title="Analysis records">
            {data.total === 0 ? (
              <EmptyState
                title={hasFilters ? 'No analyses match these filters.' : 'No reports yet.'}
                body={
                  hasFilters
                    ? 'Clear the filters to return to the complete history.'
                    : 'Upload a file to create the first analysis report.'
                }
                action={
                  hasFilters ? (
                    <Button size="sm" onClick={clearAll}>
                      Clear all filters
                    </Button>
                  ) : (
                    <Link to="/dashboard/upload" className={buttonVariants({ size: 'sm' })}>
                      Upload a file
                    </Link>
                  )
                }
              />
            ) : (
              <>
                <div className="overflow-x-auto">
                  <Table>
                    <TableCaption>
                      Analysis history, page {data.page} of {data.page_count}
                    </TableCaption>
                    <TableHeader>
                      <TableRow>
                        <TableHead className="sticky top-0 z-20 bg-background/80">File name</TableHead>
                        <TableHead className="sticky top-0 z-20 bg-background/80">Hash</TableHead>
                        <TableHead className="sticky top-0 z-20 bg-background/80">Verdict</TableHead>
                        <TableHead className="sticky top-0 z-20 bg-background/80">Core analysis</TableHead>
                        <TableHead className="sticky top-0 z-20 bg-background/80">Risk score</TableHead>
                        <TableHead className="sticky top-0 z-20 bg-background/80">Date</TableHead>
                        <TableHead className="sticky top-0 z-20 bg-background/80">Actions</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {data.items.map((item) => (
                        <TableRow key={item.analysis_id}>
                          <TableCell className="min-w-0">
                            <Link
                              to={`/dashboard/analysis/${item.analysis_id}`}
                              title={item.file_name}
                              className="text-[12px] font-medium truncate"
                            >
                              {item.file_name}
                            </Link>
                          </TableCell>
                          <TableCell className="mg-mono text-text-subtle">
                            {item.sha256.slice(0, 8)}…{item.sha256.slice(-4)}{' '}
                            <CopyButton value={item.sha256} label="Copy SHA-256" />
                          </TableCell>
                          <TableCell>
                            <StatusBadge tone={toneForVerdict(item.verdict)}>
                              {verdictLabel(item.verdict)}
                            </StatusBadge>
                          </TableCell>
                          <TableCell>
                            {item.core_analysis_label ? (
                              <div className="space-y-1">
                                <StatusBadge
                                  tone={item.analysis_complete ? 'success' : 'neutral'}
                                >
                                  {item.core_analysis_label}
                                </StatusBadge>
                                {item.optional_enrichment_label && (
                                  <div className="text-[10.5px] text-text-subtle">
                                    {item.optional_enrichment_label}
                                  </div>
                                )}
                              </div>
                            ) : (
                              <span className="text-text-subtle">Not recorded</span>
                            )}
                          </TableCell>
                          <TableCell>
                            {item.is_scored && item.risk_score !== null ? (
                              <>
                                <span className="font-semibold">{item.risk_score}/100</span>{' '}
                                <StatusBadge tone={toneForRisk(item.risk_level)}>
                                  {item.risk_level.charAt(0).toUpperCase() + item.risk_level.slice(1)}
                                </StatusBadge>
                              </>
                            ) : (
                              <span className="text-text-subtle">Not scored</span>
                            )}
                          </TableCell>
                          <TableCell className="mg-mono text-text-subtle">
                            {item.started_at}
                          </TableCell>
                          <TableCell>
                            <div className="flex items-center gap-2">
                              <Link
                                to={`/dashboard/analysis/${item.analysis_id}`}
                                title={`View ${item.file_name}`}
                                className="text-[12px] underline-offset-2 hover:underline"
                              >
                                View
                              </Link>
                              <a
                                href={api.reportUrl(item.analysis_id)}
                                aria-label={`Download PDF report for ${item.file_name}`}
                                download
                                className={buttonVariants({ size: 'xs', variant: 'ghost' })}
                              >
                                PDF
                              </a>
                            </div>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>

                {data.page_count > 1 && (
                  <nav aria-label="History pagination" className="mt-4 flex flex-wrap items-center justify-between gap-2">
                    <Link
                      to={data.has_previous ? pageHref(data.page - 1) : '#'}
                      aria-disabled={!data.has_previous}
                      className={cn(
                        buttonVariants({ size: 'sm', variant: 'ghost' }),
                        !data.has_previous && 'pointer-events-none opacity-50',
                      )}
                    >
                      Previous
                    </Link>
                    <div className="flex items-center gap-1">
                      {pageWindow(data.page_count, data.page).map((number) => (
                        <Link
                          key={number}
                          to={pageHref(number)}
                          aria-current={number === data.page ? 'page' : undefined}
                          className={buttonVariants({
                            size: 'sm',
                            variant: number === data.page ? 'default' : 'ghost',
                          })}
                        >
                          {number}
                        </Link>
                      ))}
                    </div>
                    <Link
                      to={data.has_next ? pageHref(data.page + 1) : '#'}
                      aria-disabled={!data.has_next}
                      className={cn(
                        buttonVariants({ size: 'sm', variant: 'ghost' }),
                        !data.has_next && 'pointer-events-none opacity-50',
                      )}
                    >
                      Next
                    </Link>
                  </nav>
                )}
              </>
            )}
          </Panel>
        </>
      )}
    </Stagger>
  )
}

export default function ReportsPage() {
  return <HistoryList variant="reports" />
}
