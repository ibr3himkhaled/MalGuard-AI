"use client"

import { Link, useParams } from 'react-router-dom'
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { motion } from 'motion/react'
import { Download, Network, ShieldQuestion } from 'lucide-react'
import { api } from '@/lib/api'
import type { AnalysisResult, AnalysisWorkspace, AttributionRecord, IndicatorType, RiskFinding } from '@/lib/types'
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
  verdictLabel,
} from '@/components/common'
import { IdentityPanel } from '@/components/analysis/IdentityPanel'
import { VerdictRiskPanel } from '@/components/analysis/VerdictRiskPanel'
import { MlStatusPanel } from '@/components/analysis/MlStatusPanel'
import { ExplanationPanel } from '@/components/analysis/ExplanationPanel'
import { FormatCapabilityPanel } from '@/components/analysis/FormatCapabilityPanel'
import { AuthenticodePanel } from '@/components/analysis/AuthenticodePanel'
import { NotRecorded } from '@/components/analysis/NotRecorded'
import { Disclosure, PanelReveal, Stagger } from '@/components/motion/Primitives'
import { capitalize, formatBytes, formatPercent, isCalibratedStatus } from '@/lib/utils'

const PIVOT_TYPES = new Set<IndicatorType>(['domain', 'ipv4', 'ipv6', 'url'])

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
          <div className="mg-verdict-word mt-2">{verdictLabel(result.verdict)}</div>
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
          <div className="mg-eyebrow mb-2">Malicious-class score</div>
          <div className="mb-2 flex items-baseline justify-between">
            <span className="mg-num text-[22px] font-semibold text-ink" title={result.ml_confidence_semantics ?? undefined}>
              {confidence != null ? formatPercent(confidence) : '—'}
            </span>
            <span className="mg-mono text-[10px] text-ink-3">{result.model_name ?? 'no model'}</span>
          </div>
          <div className="mb-2 flex items-center justify-between text-[10px] text-ink-3">
            <span>
              model prediction: {result.ml_predicted_class ?? 'not available'}
              {result.ml_prediction_status ? ` (${result.ml_prediction_status})` : ''}
            </span>
            <span>
              {isCalibratedStatus(result.ml_calibration_status) ? 'calibrated' : 'uncalibrated score'}
            </span>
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

const STATIC_STATE_FALLBACK: Record<string, string> = {
  completed_empty: 'Static analysis completed — no risk findings recorded.',
  incomplete: 'Static analysis incomplete',
  not_performed: 'Static analysis not performed',
  unavailable: 'Static analysis evidence unavailable',
}

export function StaticFindings({
  breakdown,
  status,
  label,
  reason,
  analysisId,
}: {
  breakdown: RiskFinding[]
  status?: string | null
  label?: string | null
  reason?: string | null
  analysisId?: string
}) {
  if (breakdown && breakdown.length > 0) {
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
                  <TableCell className="mg-mono">
                    {analysisId ? (
                      <Link
                        to={`/dashboard/analysis/${encodeURIComponent(analysisId)}/findings/${encodeURIComponent(finding.finding_id)}`}
                        className="underline decoration-dotted underline-offset-2 hover:text-signal"
                        aria-label={`Open evidence for ${finding.factor_name}`}
                      >
                        {finding.factor_name}
                      </Link>
                    ) : (
                      finding.factor_name
                    )}
                  </TableCell>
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
  const message = label ?? STATIC_STATE_FALLBACK[status ?? 'unavailable']
  return (
    <Panel title="Static findings" eyebrow="Risk breakdown">
      <p className="text-[12px] text-text-subtle">{message}</p>
      {status === 'incomplete' && reason && (
        <p className="mt-1 text-[11px] text-text-subtle">{reason}</p>
      )}
    </Panel>
  )
}

/**
 * The Evidence Explorer entry for a model explanation when the static side is
 * empty. The ML prediction is advisory; this entry never becomes a static
 * finding, it only makes the stored per-prediction explanation reachable.
 */
function MlExplanationEntry({ workspace }: { workspace: AnalysisWorkspace }) {
  const local = workspace.local_explanation
  if (
    workspace.explanation_state.state !== 'local' ||
    !local ||
    !local.available ||
    workspace.result.breakdown.length > 0
  ) {
    return null
  }
  const outcome = local.verified ? 'a verified' : 'an unverified'
  return (
    <Panel title="Model explanation" eyebrow="Advisory prediction">
      <p className="text-[12px] text-text-subtle">
        Static analysis did not produce risk findings. The ML model produced an advisory
        prediction with {outcome} per-prediction feature explanation. Its contributions are
        not static findings and are not included in the risk score.
      </p>
      <Link
        to={`/dashboard/analysis/${encodeURIComponent(workspace.result.analysis_id)}/model-explanation`}
        className="mg-btn mg-btn-outline mg-btn-sm mt-3 inline-flex"
        aria-label="Explore contributing features for this advisory prediction"
      >
        Explore contributing features
      </Link>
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

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null
}

function numeric(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null
}

function stringList(value: unknown): string[] {
  return Array.isArray(value) ? value.map(String) : []
}

/** What bounded package inspection established, or "not recorded". */
export function StructuralValidationPanel({
  evidence,
}: {
  evidence?: Record<string, unknown> | null
}) {
  const sections = asRecord(evidence?.sections)
  const structural = asRecord(sections?.structural)
  if (!structural || structural.recorded !== true) {
    return <NotRecorded integration="Structural validation" />
  }
  const content = asRecord(structural.content) ?? {}
  const status = String(content.status ?? 'unknown')
  const reason = typeof content.reason === 'string' && content.reason ? content.reason : null
  const checks = (Array.isArray(content.checks) ? content.checks : [])
    .map(asRecord)
    .filter((check): check is Record<string, unknown> => check !== null)
  const tone = status === 'validated' ? 'success' : status === 'invalid' ? 'critical' : 'warning'
  return (
    <Panel title="Structural validation" eyebrow="Format integrity">
      <DefinitionList
        items={[
          {
            label: 'Status',
            value: <StatusBadge tone={tone}>{capitalize(status)}</StatusBadge>,
          },
          {
            label: 'Complete',
            value: <span className="mg-mono">{String(content.complete ?? 'unknown')}</span>,
          },
        ]}
      />
      {reason && <p className="mt-2 text-[11px] text-text-subtle">{reason}</p>}
      {checks.length > 0 && (
        <ul className="mt-2 space-y-1 text-[11px] text-text-subtle">
          {checks.map((check, index) => (
            <li key={index} className="flex items-start gap-2">
              <StatusBadge tone={check.passed === true ? 'success' : 'critical'}>
                {check.passed === true ? 'Passed' : 'Failed'}
              </StatusBadge>
              <span>
                <span className="mg-mono">{String(check.name ?? 'check')}</span>
                {typeof check.evidence === 'string' && check.evidence ? `: ${check.evidence}` : ''}
              </span>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  )
}

/** Office macro evidence: never a guessed language. */
export function MacroEvidencePanel({ result }: { result: AnalysisResult }) {
  const office = result.file_type === 'ooxml' || result.file_type === 'legacy_office'
  if (!office) return null
  const deob = result.deobfuscation
  if (!deob) return <NotRecorded integration="Macro evidence" />
  const language = typeof deob.detected_language === 'string' ? deob.detected_language : null
  const status = String(deob.status ?? '')
  const errors = stringList(deob.errors)
  const confirmed = language === 'vba'
  const incomplete = !confirmed && status === 'failed'
  const text = confirmed ? 'VBA project confirmed' : incomplete ? 'VBA inspection incomplete' : 'No VBA project found'
  const tone = confirmed ? 'success' : incomplete ? 'warning' : 'neutral'
  return (
    <Panel title="Macro evidence" eyebrow="Deobfuscation">
      <DefinitionList
        items={[
          { label: 'Macro evidence', value: <StatusBadge tone={tone}>{text}</StatusBadge> },
          ...(status
            ? [{ label: 'Inspection status', value: <span className="mg-mono">{capitalize(status)}</span> }]
            : []),
        ]}
      />
      {errors.length > 0 && <p className="mt-2 text-[11px] text-text-subtle">{errors[0]}</p>}
    </Panel>
  )
}

/** Counts and the affected feature names, not just a warning keyword. */
export function FeatureDiagnosticsPanel({
  diagnostics,
}: {
  diagnostics?: Record<string, unknown> | null
}) {
  if (!diagnostics || Object.keys(diagnostics).length === 0) {
    return <NotRecorded integration="Feature diagnostics" />
  }
  const measured = numeric(diagnostics.measured_count)
  const observed = numeric(diagnostics.observed_count) ?? 0
  const expected = numeric(diagnostics.expected_count) ?? 0
  const warnings = stringList(diagnostics.warnings)
  const modelInput =
    typeof diagnostics.model_input_status === 'string' && diagnostics.model_input_status
      ? diagnostics.model_input_status
      : null
  const groups = [
    { label: 'missing', values: stringList(diagnostics.missing_required_names) },
    { label: 'unexpected', values: stringList(diagnostics.unexpected_names) },
    { label: 'policy-filled', values: stringList(diagnostics.policy_filled_names) },
    { label: 'type mismatch', values: stringList(diagnostics.type_mismatch_names) },
  ].filter((group) => group.values.length > 0)
  return (
    <Panel title="Feature diagnostics" eyebrow="Input validation">
      <p className="text-[12px] text-text-subtle">
        {measured !== null ? `${measured} of ${expected} measured` : `${observed} observed names`},{' '}
        {numeric(diagnostics.policy_filled_count) ?? 0} policy-filled,{' '}
        {numeric(diagnostics.unexpected_count) ?? 0} unexpected,{' '}
        {numeric(diagnostics.missing_required_count) ?? 0} missing; model input{' '}
        {modelInput ?? 'not recorded'}, {warnings.length} warning(s)
      </p>
      {warnings.length > 0 && (
        <ul className="mt-2 space-y-1 text-[11px] text-warning">
          {warnings.map((warning) => (
            <li key={warning}>{warning}</li>
          ))}
        </ul>
      )}
      {groups.map((group) => (
        <p key={group.label} className="mt-2 text-[11px] text-text-subtle">
          <span className="font-medium">
            {group.label} ({group.values.length}):
          </span>{' '}
          <span className="mg-mono">{group.values.join(', ')}</span>
        </p>
      ))}
      <p className="mt-2 text-[11px] text-text-subtle">
        Heuristic software diagnostics; they do not change this verdict.
      </p>
    </Panel>
  )
}

function statusLabel(status?: string | null) {  const s = (status || 'unknown').toLowerCase()
  if (s === 'attributed') return 'Attributed'
  if (s === 'candidate') return 'Candidate'
  if (s === 'inconclusive') return 'Inconclusive'
  return 'Unknown'
}

function attributionTone(status?: string | null) {
  const s = (status || 'unknown').toLowerCase()
  if (s === 'attributed') return 'info' as const
  if (s === 'candidate') return 'warning' as const
  if (s === 'inconclusive') return 'high' as const
  return 'neutral' as const
}

function AttributionRecordCard({ record, analysisId }: { record: AttributionRecord | null; analysisId: string }) {
  const qc = useQueryClient()
  const [notes, setNotes] = useState('')
  const [correctedName, setCorrectedName] = useState('')
  const review = useMutation({
    mutationFn: (body: { decision: string; corrected_name?: string; corrected_kind?: string; notes?: string }) =>
      api.attribution.review(analysisId, record?.id || '', body),
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ['attribution', analysisId] }) },
  })
  if (!record) return <div className="text-sm text-ink-3">Unknown. No evidence-backed attribution available.</div>
  const label = statusLabel(record.status)
  return (
    <div className="space-y-2 border border-line p-3">
      <div className="flex flex-wrap items-center gap-2">
        <StatusBadge tone={attributionTone(record.status)}>{label}</StatusBadge>
        <span className="font-mono text-[11px] text-ink-2">{record.name || 'Unknown'}</span>
        <span className="text-[11px] text-ink-3">confidence: {record.confidence_level} ({Number(record.confidence_score ?? 0).toFixed(2)}, ordering only)</span>
      </div>
      <p className="text-xs text-ink-2">{record.confidence_explanation || 'No explanation available.'}</p>
      <div className="text-[11px] text-ink-3">Method: {record.method || 'unknown'} {record.method_version || ''} · Sources: {(record.source_types || []).join(', ') || 'none'}</div>
      {record.supporting_evidence?.length ? <div className="text-[11px] text-ink-2"><span className="text-ink-3">Supporting:</span> {record.supporting_evidence.slice(0,4).map(e => e.detail || e.source_type).join('; ')}</div> : null}
      {record.conflicting_evidence?.length ? <div className="text-[11px] text-danger"><span>Conflicting:</span> {record.conflicting_evidence.slice(0,4).map(e => e.detail || e.source_type).join('; ')}</div> : null}
      {record.related_techniques?.length ? <div className="text-[11px] text-ink-3">ATT&CK: {record.related_techniques.slice(0,8).join(', ')}</div> : null}
      {record.id && record.is_current !== false ? (
        <div className="space-y-2 border-t border-line pt-2">
          <div className="text-[11px] text-ink-3">Analyst review (preserves original machine attribution)</div>
          <div className="flex flex-wrap gap-2">
            {['accept','reject','inconclusive'].map(d => (
              <button key={d} className="mg-btn mg-btn-outline mg-btn-xs" disabled={review.isPending} onClick={() => review.mutate({ decision: d, notes })}>{d}</button>
            ))}
          </div>
          <div className="flex flex-wrap gap-2">
            <input className="mg-input h-8 text-xs" placeholder="Corrected name (analyst verified)" value={correctedName} onChange={e => setCorrectedName(e.target.value)} />
            <select className="mg-input h-8 text-xs" defaultValue={record.kind} id={`corr-kind-${record.id}`}>
              <option value="family">family</option>
              <option value="campaign">campaign</option>
            </select>
            <button className="mg-btn mg-btn-outline mg-btn-xs" disabled={review.isPending || !correctedName.trim()} onClick={() => {
              const kind = (document.getElementById(`corr-kind-${record.id}`) as HTMLSelectElement | null)?.value || record.kind
              review.mutate({ decision: 'correct', corrected_name: correctedName.trim(), corrected_kind: kind, notes })
            }}>Correct</button>
          </div>
          <input className="mg-input h-8 text-xs w-full" placeholder="Review notes (optional)" value={notes} onChange={e => setNotes(e.target.value)} />
          {review.error ? <div className="text-[11px] text-danger">Review failed.</div> : null}
        </div>
      ) : null}
    </div>
  )
}

function AttributionPanel({ analysisId }: { analysisId: string }) {
  const { data, isPending, error, refetch } = useQuery({
    queryKey: ['attribution', analysisId],
    queryFn: () => api.attribution.get(analysisId),
  })
  if (isPending) return <LoadingBlock rows={3} label="Loading attribution" />
  if (error) return <ErrorState message="Failed to load attribution" onRetry={refetch} />
  return (
    <Panel eyebrow="Attribution" title="Family and campaign attribution" actions={<ShieldQuestion className="size-4 text-ink-3" />}>
      <div className="space-y-4">
        <p className="text-xs text-ink-3">Deterministic, evidence-based. Candidate/Inconclusive/Unknown are not confirmed identities. Confidence is explainable ordering, not calibrated probability.</p>
        <div className="grid gap-3 md:grid-cols-2">
          <div><div className="mb-1 text-[11px] font-mono uppercase text-ink-3">Family</div><AttributionRecordCard record={data?.family ?? null} analysisId={analysisId} /></div>
          <div><div className="mb-1 text-[11px] font-mono uppercase text-ink-3">Campaign</div><AttributionRecordCard record={data?.campaign ?? null} analysisId={analysisId} /></div>
        </div>
        {data?.reviews?.length ? (
          <div className="text-[11px] text-ink-3">Review history: {data.reviews.slice(0,3).map(r => `${r.decision} by ${r.reviewer}`).join(' · ')}</div>
        ) : <div className="text-[11px] text-ink-3">No analyst reviews yet.</div>}
      </div>
    </Panel>
  )
}


function RescanHistory({ analysisId }: { analysisId: string }) {
  const { data, isPending, error, refetch } = useQuery({
    queryKey: ['rescans', analysisId],
    queryFn: () => api.rescan.analysisHistory(analysisId),
  })
  return (
    <Panel eyebrow="Retro-Hunt" title="Rescan history" actions={<span className="mg-eyebrow">Immutable</span>}>
      {isPending ? <LoadingBlock rows={3} label="Loading rescan history" /> : null}
      {error ? <ErrorState message="Failed to load rescan history" onRetry={refetch} /> : null}
      {data && data.items.length === 0 ? <div className="text-sm text-ink-3">No rescan records for this analysis.</div> : null}
      {data && data.items.length > 0 ? (
        <Table>
          <TableHeader><TableRow><TableHead>When</TableHead><TableHead>Status</TableHead><TableHead>Change</TableHead><TableHead>Verdict</TableHead><TableHead>Risk</TableHead></TableRow></TableHeader>
          <TableBody>
            {data.items.map((r) => (
              <TableRow key={r.id}>
                <TableCell className="font-mono text-[11px]">{r.completed_at || r.created_at || "—"}</TableCell>
                <TableCell className="font-mono text-[11px]">{r.status}</TableCell>
                <TableCell className="font-mono text-[11px]">{r.change_classification}</TableCell>
                <TableCell className="font-mono text-[11px]">{`${r.original_verdict ? verdictLabel(r.original_verdict) : "?"} -> ${r.rescan_verdict ? verdictLabel(r.rescan_verdict) : "?"}`}</TableCell>
                <TableCell className="font-mono text-[11px]">{`${r.original_risk_score ?? "?"} -> ${r.rescan_risk_score ?? "?"}`}</TableCell>
              </TableRow>
            ))}
          </TableBody>
          <TableCaption>Original analysis remains immutable; rescan records are separate.</TableCaption>
        </Table>
      ) : null}
    </Panel>
  )
}
function RelatedSamples({
  sampleSha256,
}: {
  sampleSha256: string
}) {
  const { data, isPending, error, refetch } = useQuery({
    queryKey: ['similar', sampleSha256],
    queryFn: () => api.similarity.similar({ sample_sha256: sampleSha256, limit: 10 }),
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
  // used to seed the cross-analysis threat-intel pivot. Not memoized: this runs
  // after the early returns above, where a hook would change hook order.
  const evidence = workspace.security_intelligence?.evidence as
    | { evidence?: Array<{ indicator_type?: string; indicator_value?: string }> }
    | undefined
  const pivotItem = (evidence?.evidence ?? []).find(
    (item) =>
      item.indicator_type &&
      PIVOT_TYPES.has(item.indicator_type as IndicatorType) &&
      item.indicator_value,
  )
  const pivotIndicator = pivotItem
    ? {
        type: pivotItem.indicator_type as IndicatorType,
        value: pivotItem.indicator_value as string,
      }
    : null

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
          {result.file_type === 'pe' ? (
            <PanelReveal><AuthenticodePanel record={result.authenticode ?? null} /></PanelReveal>
          ) : null}
          <PanelReveal><MlStatusPanel workspace={workspace} /></PanelReveal>
          <PanelReveal>
            <ExplanationPanel
              state={workspace.explanation_state}
              local={workspace.local_explanation}
              analysisId={analysisId}
            />
          </PanelReveal>
        </div>
        <div className="space-y-4 lg:col-span-8">
          <PanelReveal><StaticFindings breakdown={result.breakdown} status={result.static_analysis_status} label={result.static_analysis_label} reason={result.static_analysis_reason} analysisId={analysisId} /></PanelReveal>
          <PanelReveal><MlExplanationEntry workspace={workspace} /></PanelReveal>
          <PanelReveal><StructuralValidationPanel evidence={result.evidence} /></PanelReveal>
          <PanelReveal><MacroEvidencePanel result={result} /></PanelReveal>
          <PanelReveal><FeatureDiagnosticsPanel diagnostics={result.feature_diagnostics} /></PanelReveal>
          <PanelReveal>
            <FormatCapabilityPanel
              capability={workspace.evidence_capability}
              fileName={result.file_name}
            />
          </PanelReveal>
          <PanelReveal><TopFeatures features={workspace.top_features} /></PanelReveal>
          <PanelReveal><AttributionPanel analysisId={analysisId} /></PanelReveal>
          <PanelReveal><RescanHistory analysisId={analysisId} /></PanelReveal>
          <div className="mg-section-head pt-2">
            <h2 className="mg-section-title">Evidence record</h2>
            <span className="mg-eyebrow">Expand to inspect</span>
          </div>
          <EvidenceDisclosure title="Security intelligence" eyebrow="Threat intel" integration="Security intelligence" record={workspace.security_intelligence} />
          <EvidenceDisclosure title="Decision trace" eyebrow="Model reasoning" integration="Decision trace" record={result.decision_trace} />
          <EvidenceDisclosure title="Consistency report" eyebrow="Cross-checks" integration="Consistency report" record={result.consistency_report} />
          <RelatedSamples sampleSha256={result.sha256} />
        </div>
      </div>
    </Stagger>
  )
}

export default function AnalysisDetail() {
  return <AnalysisDetailContent />
}
