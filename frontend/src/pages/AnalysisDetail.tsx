"use client"

import { useParams } from 'react-router-dom'
import { useMemo } from 'react'
import { useQuery } from '@tanstack/react-query'
import { motion } from 'motion/react'
import { Download, Network } from 'lucide-react'
import { api } from '@/lib/api'
import type { AnalysisWorkspace, IndicatorType, RiskFinding } from '@/lib/types'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  TableCaption,
} from '@/components/ui/table'
import {
  CopyButton,
  ErrorState,
  LoadingBlock,
  PageHeader,
  Panel,
  StatusBadge,
  DefinitionList,
  toneForRisk,
  toneForVerdict,
  toneColor,
} from '@/components/common'
import { IdentityPanel } from '@/components/analysis/IdentityPanel'
import { VerdictRiskPanel } from '@/components/analysis/VerdictRiskPanel'
import { MlStatusPanel } from '@/components/analysis/MlStatusPanel'
import { ExplanationPanel } from '@/components/analysis/ExplanationPanel'
import { NotRecorded } from '@/components/analysis/NotRecorded'
import { Disclosure, PanelReveal, Stagger } from '@/components/motion/Primitives'
import { capitalize, formatBytes, formatPercent } from '@/lib/utils'

type ExplanationLocal = {
  base_value: number
  total_contribution: number
  reference_output: number
  additivity_error: number
  method: string
  unit: string
  verified: boolean
  omitted: number
  contributions: Array<{ feature?: string; contribution?: number }>
  reason?: string | null
}

function signed(value: number): string {
  return `${value >= 0 ? '+' : ''}${value}`
}

function VerdictHero({ workspace }: { workspace: AnalysisWorkspace }) {
  const { result } = workspace
  const tone = toneForVerdict(result.verdict)
  const color = toneColor(tone)
  const confidence = result.ml_confidence
  return (
    <motion.section
      className="mg-verdict"
      style={{ ['--verdict-tone' as string]: color }}
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.3 }}
    >
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="lg:col-span-5">
          <div className="mg-eyebrow" style={{ color }}>Detection outcome</div>
          <div className="mg-verdict-word mt-2">{result.verdict}</div>
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <StatusBadge tone={toneForRisk(result.risk_level)}>
              {capitalize(result.risk_level)} risk
            </StatusBadge>
            <span className="mg-mono text-[10.5px] text-ink-2">
              Score {result.is_scored && result.risk_score != null ? result.risk_score.toFixed(3) : '—'}
            </span>
          </div>
        </div>
        <div className="lg:col-span-4">
          <div className="mg-eyebrow mb-2">Model confidence</div>
          <div className="mb-2 flex items-baseline justify-between">
            <span className="mg-num text-[22px] font-semibold text-ink">
              {confidence != null ? formatPercent(confidence) : '—'}
            </span>
            <span className="mg-mono text-[10px] text-ink-3">{result.model_name ?? 'no model'}</span>
          </div>
          <div className="mg-gauge">
            <motion.span
              initial={{ width: 0 }}
              animate={{ width: confidence != null ? `${Math.round(confidence * 100)}%` : '0%' }}
              transition={{ duration: 0.6, ease: [0.2, 0.8, 0.2, 1] }}
            />
          </div>
          <p className="mt-2 text-[10px] leading-relaxed text-ink-3">{result.risk_score_basis}</p>
        </div>
        <div className="lg:col-span-3 border-t border-line pt-4 lg:border-l lg:border-t-0 lg:pl-6 lg:pt-0">
          <div className="mg-eyebrow mb-3">Fingerprint</div>
          <div className="mg-mono truncate text-[11px] text-ink-2" title={result.sha256}>
            {result.sha256.slice(0, 22)}…
          </div>
          <div className="mg-mono mt-1.5 text-[10.5px] text-ink-3">
            {result.file_type.toUpperCase()} · {formatBytes(result.file_size)}
          </div>
          <div className="mg-mono mt-1.5 text-[10.5px] text-ink-3">
            {result.created_at.slice(0, 16).replace('T', ' ')}
          </div>
        </div>
      </div>
    </motion.section>
  )
}

function StaticFindings({ breakdown }: { breakdown: RiskFinding[] }) {
  if (!breakdown || breakdown.length === 0) {
    return <NotRecorded integration="Static findings" />
  }
  return (
    <Panel title="Static findings" eyebrow="Risk breakdown">
      <div className="mg-table-wrap">
        <Table>
          <TableCaption>Risk factors contributing to the verdict</TableCaption>
          <TableHeader>
            <TableRow>
              <TableHead>Factor</TableHead>
              <TableHead className="w-20">Category</TableHead>
              <TableHead className="text-right w-24">Contribution</TableHead>
              <TableHead className="w-20">Severity</TableHead>
              <TableHead>Evidence</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {breakdown.map((finding) => (
              <TableRow key={finding.factor_name}>
                <TableCell className="mg-mono">{finding.factor_name}</TableCell>
                <TableCell className="font-mono text-[10.5px] text-ink-3">{finding.category}</TableCell>
                <TableCell className="mg-mono text-right">{signed(finding.contribution)}</TableCell>
                <TableCell>
                  <StatusBadge tone={toneForRisk(finding.severity)}>
                    {capitalize(finding.severity)}
                  </StatusBadge>
                </TableCell>
                <TableCell className="text-[11px] text-ink-2">{finding.evidence}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
    </Panel>
  )
}

function TopFeatures({ features }: { features: Record<string, number> }) {
  const entries = Object.entries(features).sort((a, b) => b[1] - a[1])
  if (entries.length === 0) return <NotRecorded integration="Top features" />
  const max = Math.abs(entries[0]?.[1] ?? 1) || 1
  return (
    <Panel title="Top features" eyebrow="Feature importance">
      <div className="space-y-2.5">
        {entries.slice(0, 12).map(([name, value]) => (
          <div key={name} className="grid grid-cols-[minmax(0,1fr)_120px_56px] items-center gap-3">
            <span className="mg-mono truncate text-[11px] text-ink-2" title={name}>{name}</span>
            <div className="h-[3px] bg-surface-3">
              <div className="h-full bg-signal" style={{ width: `${(Math.abs(value) / max) * 100}%` }} />
            </div>
            <span className="mg-num text-right text-[10.5px] text-ink">{value.toFixed(4)}</span>
          </div>
        ))}
      </div>
    </Panel>
  )
}

function RecordValue({ value }: { value: unknown }) {
  if (value === null || value === undefined) return <span className="text-ink-3">—</span>
  if (typeof value === 'object') return <span className="mg-mono break-all">{JSON.stringify(value)}</span>
  return <span className="mg-mono">{String(value)}</span>
}

function EvidenceDisclosure({
  title,
  eyebrow,
  integration,
  record,
}: {
  title: string
  eyebrow: string
  integration: string
  record: Record<string, unknown> | null
}) {
  if (!record || Object.keys(record).length === 0) return <NotRecorded integration={integration} />
  return (
    <Disclosure title={title} meta={eyebrow}>
      <DefinitionList
        items={Object.entries(record).map(([key, value]) => ({
          label: key,
          value: <RecordValue value={value} />,
          mono: true,
        }))}
      />
    </Disclosure>
  )
}

function RelatedSamples({
  analysisId,
}: {
  analysisId: string
}) {
  const { data, isPending, error, refetch } = useQuery({
    queryKey: ['similar', analysisId],
    queryFn: () => api.similarity.similar({ sample_sha256: analysisId, limit: 10 }),
  })

  if (isPending) return <LoadingBlock rows={3} label="Loading similar samples" />
  if (error) return <ErrorState message="Failed to load similar samples" onRetry={refetch} />

  const matches = data?.matches ?? []
  if (matches.length === 0) {
    return (
      <Panel eyebrow="Related Samples" title="No similar samples found">
        No other analyses share fingerprints with this sample.
      </Panel>
    )
  }

  return (
    <Panel eyebrow="Related Samples" title="Similar samples">
      <div className="space-y-3">
        {matches.length > 0 ? matches.slice(0, 8).map((m) => (
              <div key={m.sample_sha256} className="flex items-center justify-between py-2 border-b border-surface-1 last:border-0">
                <div>
                  <div className="font-mono text-[11px] text-ink-2 truncate" title={m.sha256 ?? ''}>
                    {m.sha256?.slice(0, 16)}…
                  </div>
                  <div className="text-[10px] text-text-subtle">
                    {m.file_type?.toUpperCase()}{m.file_subtype ? ` · ${m.file_subtype}` : ''}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <a
                    href={`/dashboard/analysis/${encodeURIComponent(m.analysis_id || '')}`}
                    className="text-xs text-brand-600 hover:text-brand-800 underline"
                  >
                    View analysis
                  </a>
                  <span className="text-xs font-mono text-ink-2">
                    {((m.similarity ?? 0) * 100).toFixed(0)}% match
                  </span>
                </div>
              </div>
            ))
          : null}
      </div>
    </Panel>
  )
}

function AnalysisDetailContent() {
  const { id } = useParams<{ id: string }>()
  const query = useQuery({
    queryKey: ['analysis', id],
    queryFn: () => api.analysis(id ?? ''),
  })

  if (query.error) {
    const message = query.error instanceof Error ? query.error.message : String(query.error)
    return <ErrorState message={message} onRetry={() => void query.refetch()} />
  }
  if (query.isPending || !query.data) return <LoadingBlock rows={4} label="Loading analysis" />

  const workspace: AnalysisWorkspace = query.data
  const { result } = workspace
  const analysisId = result.analysis_id
  const downloadUrl = api.reportUrl(id ?? analysisId)

  // The first network indicator (domain / IP / URL) recorded for this analysis,
  // used to seed the cross-analysis threat-intel pivot.
  const pivotIndicator = useMemo(() => {
    const evidence = workspace.security_intelligence?.evidence as
      | { evidence: Array<{ indicator_type?: string; indicator_value?: string }> }
      | undefined
    const items = evidence?.evidence ?? []
    const types = new Set(['domain', 'ipv4', 'ipv6', 'url'])
    for (const item of items) {
      if (item.indicator_type && types.has(item.indicator_type as IndicatorType) && item.indicator_value) {
        return { type: item.indicator_type as IndicatorType, value: item.indicator_value }
      }
    }
    return null
  }, [workspace.security_intelligence])

  return (
    <Stagger>
      <PageHeader
        index="↳"
        eyebrow="Investigation"
        title={analysisId}
        lede={result.file_name}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <CopyButton value={analysisId} label="Copy analysis ID" />
            <a href={downloadUrl} download className="mg-btn mg-btn-outline mg-btn-sm" aria-label={`Download report for ${result.file_name ?? analysisId}`}>
              <Download className="size-3.5" aria-hidden="true" />
              Download report
            </a>
            {pivotIndicator && (
              <a
                href={`/dashboard/threat-intel?indicator_type=${encodeURIComponent(pivotIndicator.type)}&value=${encodeURIComponent(pivotIndicator.value)}`}
                className="mg-btn mg-btn-outline mg-btn-sm"
                aria-label={`Explore related indicators for ${pivotIndicator.value}`}
              >
                <Network className="size-3.5" aria-hidden="true" />
                Explore related indicators
              </a>
            )}
          </div>
        }
      />

      <VerdictHero workspace={workspace} />

      <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="space-y-4 lg:col-span-4">
          <PanelReveal><VerdictRiskPanel result={result} /></PanelReveal>
          <PanelReveal><IdentityPanel result={result} peSubtypeLabel={workspace.pe_subtype_label} /></PanelReveal>
          <PanelReveal><MlStatusPanel workspace={workspace} /></PanelReveal>
          <PanelReveal>
            <ExplanationPanel
              state={workspace.explanation_state}
              local={workspace.local_explanation as unknown as ExplanationLocal | null}
            />
          </PanelReveal>
        </div>
        <div className="space-y-4 lg:col-span-8">
          <PanelReveal><StaticFindings breakdown={result.breakdown} /></PanelReveal>
          <PanelReveal><TopFeatures features={workspace.top_features} /></PanelReveal>
          <div className="mg-section-head pt-2">
            <h2 className="mg-section-title">Evidence record</h2>
            <span className="mg-eyebrow">Expand to inspect</span>
          </div>
          <EvidenceDisclosure title="Security intelligence" eyebrow="Threat intel" integration="Security intelligence" record={workspace.security_intelligence} />
          <EvidenceDisclosure title="Decision trace" eyebrow="Model reasoning" integration="Decision trace" record={result.decision_trace} />
          <EvidenceDisclosure title="Feature diagnostics" eyebrow="Input validation" integration="Feature diagnostics" record={result.feature_diagnostics} />
          <EvidenceDisclosure title="Consistency report" eyebrow="Cross-checks" integration="Consistency report" record={result.consistency_report} />
          <RelatedSamples analysisId={analysisId} />
        </div>
      </div>
    </Stagger>
  )
}

export default function AnalysisDetail() {
  return <AnalysisDetailContent />
}
