import { Link, useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { ArrowUpRight } from 'lucide-react'
import { api, ApiError } from '@/lib/api'
import { Button } from '@/components/ui/button'
import {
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
import { RiskChart, TrendChart } from '@/components/charts/DashboardCharts'
import { useMotionPreference } from '@/animations/motion-provider'
import { formatDate, formatPercent } from '@/lib/utils'

const toneVar: Record<string, string> = {
  neutral: 'var(--text-3)',
  success: 'var(--success)',
  warning: 'var(--warning)',
  high: 'var(--high)',
  critical: 'var(--critical)',
}

function DashboardContent() {
  const navigate = useNavigate()
  const { reduced } = useMotionPreference()
  const query = useQuery({ queryKey: ['dashboard'], queryFn: api.dashboard })

  if (query.error) {
    const message = query.error instanceof ApiError ? query.error.detail : String(query.error ?? 'Failed to load the dashboard')
    return <ErrorState message={message} onRetry={() => void query.refetch()} />
  }
  if (query.isPending || !query.data) {
    return <LoadingBlock rows={3} label="Loading dashboard" />
  }

  const data = query.data
  const { stats, recent, recent_scope, trend, risk } = data

  if (recent.length === 0) {
    return (
      <EmptyState
        title="No analyses yet"
        body="Upload a file to start. Completed analyses appear here with their verdict, risk, and confidence."
        action={<Button onClick={() => navigate('/dashboard/upload')}>Upload a file</Button>}
      />
    )
  }

  const segments = [
    { label: 'Malicious', value: stats.malicious, tone: 'critical' },
    { label: 'Suspicious', value: stats.suspicious, tone: 'warning' },
    { label: 'Benign', value: stats.benign, tone: 'success' },
    { label: 'Low risk', value: stats.low_risk, tone: 'neutral' },
    { label: 'Inconclusive', value: stats.inconclusive, tone: 'neutral' },
    { label: 'Failed', value: stats.failed, tone: 'high' },
  ]
  const total = stats.total || 1

  return (
    <div>
      <PageHeader
        eyebrow="Posture"
        title="Threat overview"
        lede={recent_scope}
        actions={
          <Button variant="outline" size="sm" onClick={() => navigate('/dashboard/upload')}>
            New analysis <ArrowUpRight className="size-3.5" aria-hidden="true" />
          </Button>
        }
      />

      <section className="mg-panel grid grid-cols-1 lg:grid-cols-12" aria-label="Verdict distribution">
        <div className="border-b border-line p-6 lg:col-span-4 lg:border-b-0 lg:border-r">
          <div className="mg-eyebrow">Total analyses</div>
          <div className="mg-num mt-3 text-[32px] font-semibold leading-none text-ink">{stats.total}</div>
          <div className="mt-4 space-y-4 border-t border-line pt-4">
            <div>
              <div className="mg-num text-[22px] font-semibold leading-none text-ink">{formatPercent(data.avg_confidence)}</div>
              <div className="mt-1 text-[12px] text-ink-3">Mean malicious-class score</div>
            </div>
            <div>
              <div className="mg-num text-[22px] font-semibold leading-none text-ink">{data.confidence_sample}</div>
              <div className="mt-1 text-[12px] text-ink-3">Scored by a model</div>
            </div>
          </div>
        </div>

        <div className="p-6 lg:col-span-8">
          <div className="mg-eyebrow mb-4">Verdict distribution</div>
          <div className="flex h-3 w-full overflow-hidden rounded" role="presentation">
            {segments.map((segment) => (
              <div
                key={segment.label}
                style={{
                  width: `${(segment.value / total) * 100}%`,
                  background: toneVar[segment.tone],
                  opacity: segment.value === 0 ? 0 : 1,
                }}
              />
            ))}
          </div>
          <dl className="mt-5 grid grid-cols-2 gap-x-8 gap-y-4 sm:grid-cols-3">
            {segments.map((segment) => (
              <div key={segment.label} className="flex items-baseline justify-between gap-3 border-b border-line pb-2">
                <dt className="flex items-center gap-2 text-[14px] text-ink-2">
                  <span
                    aria-hidden="true"
                    className="inline-block size-2 rounded-[2px]"
                    style={{ background: toneVar[segment.tone] }}
                  />
                  {segment.label}
                </dt>
                <dd className="mg-num text-[16px] font-semibold text-ink">{segment.value}</dd>
              </div>
            ))}
          </dl>
        </div>
      </section>

      <div className="mg-section">
        <Panel
          title="Recent analyses"
          note={`${recent.length} most recent of ${stats.total} recorded`}
          actions={<Link to="/dashboard/analyses" className="mg-btn mg-btn-ghost mg-btn-sm">All analyses</Link>}
          flush
        >
          <div className="mg-table-wrap mg-table-wrap--actions">
            <table className="mg-table">
              <thead>
                <tr>
                  <th scope="col">File</th>
                  <th scope="col">Type</th>
                  <th scope="col">Verdict</th>
                  <th scope="col">Core analysis</th>
                  <th scope="col">Risk</th>
                  <th scope="col" className="text-right">Score</th>
                  <th scope="col" className="text-right">Recorded</th>
                  <th scope="col" className="text-right">Detail</th>
                </tr>
              </thead>
              <tbody>
                {recent.slice(0, 10).map((analysis) => (
                  <tr key={analysis.id}>
                    <td className="max-w-[280px]">
                      <div className="truncate" title={analysis.file_name}>{analysis.file_name}</div>
                    </td>
                    <td className="text-ink-3">{analysis.file_type}</td>
                    <td>
                      <StatusBadge tone={verdictTone(analysis.verdict)}>{verdictLabel(analysis.verdict)}</StatusBadge>
                    </td>
                    <td>
                      {analysis.core_analysis_label ? (
                        <StatusBadge tone={analysis.analysis_complete ? 'success' : 'neutral'}>
                          {analysis.core_analysis_label}
                        </StatusBadge>
                      ) : (
                        <span className="text-ink-3">Not recorded</span>
                      )}
                    </td>
                    <td><RiskMeter level={analysis.risk_level} /></td>
                    <td className="text-right">{formatPercent(analysis.confidence)}</td>
                    <td className="whitespace-nowrap text-right text-ink-3">{formatDate(analysis.created_at)}</td>
                    <td className="text-right">
                      <Link
                        to={`/dashboard/analysis/${analysis.id}`}
                        className="mg-btn mg-btn-link mg-btn-sm"
                        aria-label={`View analysis ${analysis.file_name}`}
                      >
                        View
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      </div>

      <section className="mg-section">
        <div className="mg-section-head">
          <h2 className="mg-section-title">Signal history</h2>
          <span className="text-[12px] text-ink-3">Aggregated from completed analyses</span>
        </div>
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <TrendChart trend={trend} reducedMotion={reduced} />
          <RiskChart risk={risk} />
        </div>
      </section>
    </div>
  )
}

export default function Dashboard() {
  return <DashboardContent />
}
