import { Link, useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { motion } from 'motion/react'
import { ArrowUpRight } from 'lucide-react'
import { api, ApiError } from '@/lib/api'
import { Button } from '@/components/ui/button'
import {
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
import { RiskChart, TrendChart } from '@/components/charts/DashboardCharts'
import { PanelReveal, Reveal, Stagger } from '@/components/motion/Primitives'
import { useMotionPreference } from '@/animations/motion-provider'
import { cn, formatPercent } from '@/lib/utils'

type Tone = 'neutral' | 'success' | 'warning' | 'high' | 'critical'

const toneVar: Record<Tone, string> = {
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

  const segments: Array<{ label: string; value: number; tone: Tone }> = [
    { label: 'Malicious', value: stats.malicious, tone: 'critical' },
    { label: 'Suspicious', value: stats.suspicious, tone: 'warning' },
    { label: 'Low Risk', value: stats.low_risk, tone: 'neutral' },
    { label: 'Benign', value: stats.benign, tone: 'success' },
    { label: 'Inconclusive', value: stats.inconclusive, tone: 'warning' },
    { label: 'Failed', value: stats.failed, tone: 'high' },
  ]
  const total = stats.total || 1

  return (
    <Stagger>
      <PageHeader
        index="01"
        eyebrow="Posture / live"
        title="Threat overview"
        lede={recent_scope}
        actions={
          <Button variant="outline" size="sm" onClick={() => navigate('/dashboard/upload')}>
            New analysis <ArrowUpRight className="size-3" aria-hidden="true" />
          </Button>
        }
      />

      {/* Instrument cluster: one dominant figure, verdict distribution, scorings */}
      <Reveal>
        <section className="mg-panel grid grid-cols-1 lg:grid-cols-12">
          <div className="border-b border-line p-6 lg:col-span-5 lg:border-b-0 lg:border-r">
            <div className="mg-eyebrow">Total analyses</div>
            <div className="mg-num mt-3 text-[68px] font-semibold leading-none tracking-[-0.06em] text-ink">
              {stats.total}
            </div>
            <div className="mt-3 flex items-center gap-2 text-[11px] text-ink-2">
              <span className="mg-live-dot" /> Recorded in this scope
            </div>
          </div>

          <div className="p-6 lg:col-span-4 lg:border-r">
            <div className="mg-eyebrow mb-4">Verdict distribution</div>
            <div className="space-y-3">
              {segments.map((segment) => (
                <div key={segment.label}>
                  <div className="mb-1 flex items-baseline justify-between font-mono text-[10px]">
                    <span className="text-ink-2">{segment.label}</span>
                    <span style={{ color: toneVar[segment.tone] }}>{segment.value}</span>
                  </div>
                  <div className="h-[3px] w-full bg-surface-3">
                    <motion.div
                      className="h-full"
                      style={{ background: toneVar[segment.tone] }}
                      initial={{ width: 0 }}
                      animate={{ width: `${(segment.value / total) * 100}%` }}
                      transition={{ duration: reduced ? 0 : 0.6, ease: [0.2, 0.8, 0.2, 1] }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-2 gap-px bg-line p-px lg:col-span-3">
            <div className="bg-surface p-4">
              <div className="mg-num text-[22px] font-semibold leading-none text-ink">{formatPercent(data.avg_confidence)}</div>
              <div className="mt-2 text-[10px] text-ink-3">Avg malicious-class score</div>
            </div>
            <div className="bg-surface p-4">
              <div className="mg-num text-[22px] font-semibold leading-none text-ink">{data.confidence_sample}</div>
              <div className="mt-2 text-[10px] text-ink-3">Scored sample</div>
            </div>
            <div className="col-span-2 bg-surface p-4">
              <div className="mg-eyebrow mb-1">Signal basis</div>
              <p className="text-[10.5px] leading-relaxed text-ink-2">
                Static analysis and route-specific models. No external calls, no fabricated findings.
              </p>
            </div>
          </div>
        </section>
      </Reveal>

      {/* Trend / risk */}
      <section className="mg-section">
        <div className="mg-section-head">
          <h2 className="mg-section-title">Signal history</h2>
          <span className="mg-eyebrow">Aggregated from completed analyses</span>
        </div>
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
          <PanelReveal><TrendChart trend={trend} reducedMotion={reduced} /></PanelReveal>
          <PanelReveal><RiskChart risk={risk} reducedMotion={reduced} /></PanelReveal>
        </div>
      </section>

      <PanelReveal>
        <Panel
          eyebrow="Ledger"
          title="Recent analyses"
          note={`Confidence sample: n = ${data.confidence_sample}`}
          actions={<Link to="/dashboard/history" className="mg-btn mg-btn-ghost mg-btn-sm">Full history →</Link>}
          flush
        >
          <div className="mg-table-wrap">
            <table className="mg-table">
              <thead>
                <tr>
                  <th scope="col">File</th>
                  <th scope="col">Type</th>
                  <th scope="col">Verdict</th>
                  <th scope="col">Core analysis</th>
                  <th scope="col">Risk</th>
                  <th scope="col" className="text-right">Malicious-class score</th>
                  <th scope="col" className="text-right w-20">Detail</th>
                </tr>
              </thead>
              <tbody>
                {/* Backend returns up to 100 rows; the scope label promises 10, and full history is linked. */}
                {recent.slice(0, 10).map((analysis) => (
                  <tr key={analysis.id}>
                    <td className="min-w-0">
                      <div className="max-w-[240px] truncate font-mono text-[11.5px]" title={analysis.file_name}>
                        {analysis.file_name}
                      </div>
                    </td>
                    <td className="font-mono text-[10.5px] text-ink-3">{analysis.file_type}</td>
                    <td>
                      <StatusBadge tone={toneForVerdict(analysis.verdict)}>
                        {verdictLabel(analysis.verdict)}
                      </StatusBadge>
                    </td>
                    <td>
                      {analysis.core_analysis_label ? (
                        <StatusBadge tone={analysis.analysis_complete ? 'success' : 'neutral'}>
                          {analysis.core_analysis_label}
                        </StatusBadge>
                      ) : (
                        <span className="text-[10.5px] text-ink-3">Not recorded</span>
                      )}
                    </td>
                    <td className="min-w-0">
                      <div className="flex items-center gap-1.5">
                        <StatusBadge tone={toneForRisk(analysis.risk_level)}>
                          {analysis.risk_level.charAt(0).toUpperCase() + analysis.risk_level.slice(1)}
                        </StatusBadge>
                        <span className={cn('mg-num text-[10.5px] text-ink-3', !analysis.is_scored && 'opacity-40')}>
                          {analysis.is_scored && analysis.risk_score != null ? analysis.risk_score.toFixed(2) : '—'}
                        </span>
                      </div>
                    </td>
                    <td className="text-right">
                      <span className="mg-num text-[11.5px]">{formatPercent(analysis.confidence)}</span>
                    </td>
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
          <p className="border-t border-line px-4 py-3 text-[10.5px] text-ink-3">
            Average confidence {formatPercent(data.avg_confidence)} across {data.confidence_sample} scored analyses.
          </p>
        </Panel>
      </PanelReveal>
    </Stagger>
  )
}

export default function Dashboard() {
  return <DashboardContent />
}
