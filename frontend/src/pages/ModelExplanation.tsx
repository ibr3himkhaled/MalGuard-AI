"use client"

import { useMemo, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import type {
  AnalysisWorkspace,
  FeatureProvenance,
  LocalExplanation,
  ModelSchemaMetadata,
} from '@/lib/types'
import {
  ErrorState,
  LoadingBlock,
  PageHeader,
  Panel,
  StatusBadge,
  toneForRisk,
  verdictLabel,
} from '@/components/common'
import { PanelReveal, Stagger } from '@/components/motion/Primitives'
import { formatPercent, isCalibratedStatus } from '@/lib/utils'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'

type Direction = 'all' | 'positive' | 'negative'

type FeatureRow = {
  feature: string
  contribution: number
  value: number | undefined
  provenance?: FeatureProvenance
}

function signed(value: number, digits = 4): string {
  return `${value >= 0 ? '+' : ''}${value.toFixed(digits)}`
}

function valueText(value: number | undefined): string {
  if (value === undefined) return 'Unavailable'
  if (Number.isInteger(value)) return String(value)
  return String(Number(value.toFixed(6)))
}

/** Value type derived from the extractor's declared measurement, not guessed. */
function valueType(feature: string): string {
  if (feature.startsWith('ppt_has_')) return 'boolean (0/1)'
  if (feature.endsWith('_log1p')) return 'log1p(count)'
  if (feature.endsWith('_ratio')) return 'ratio (0-1)'
  if (feature.endsWith('_mean')) return 'arithmetic mean'
  if (feature.endsWith('_max')) return 'maximum'
  if (feature.endsWith('_count')) return 'count'
  if (feature.includes('_present') || feature.includes('_valid')) return 'boolean (0/1)'
  return 'numeric'
}

function explanationRows(local: LocalExplanation): FeatureRow[] {
  const values = new Map((local.feature_values ?? []).map((row) => [row.feature, row.value]))
  const provenance = new Map(
    (local.feature_provenance ?? []).map((row) => [row.feature, row]),
  )
  const rows: FeatureRow[] = []
  for (const item of local.contributions) {
    if (!item.feature || typeof item.contribution !== 'number') continue
    rows.push({
      feature: item.feature,
      contribution: item.contribution,
      value: values.get(item.feature),
      provenance: provenance.get(item.feature),
    })
  }
  return rows.sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution))
}

function IdentityPanel({
  workspace,
  schema,
}: {
  workspace: AnalysisWorkspace
  schema: ModelSchemaMetadata | null
}) {
  const { result } = workspace
  return (
    <Panel title="Model identity" eyebrow="What produced this prediction">
      <dl className="space-y-2 text-[11px]">
        {[
          ['Model', `${result.model_name ?? '—'} v${result.model_version ?? '—'}`],
          ['Analysis ID', result.analysis_id],
          ['File', result.file_name ?? '—'],
          ['Format family', result.file_type.toUpperCase()],
          ['SHA-256', result.sha256],
          ['Model schema ID', result.schema_id ?? 'not recorded'],
          ['Feature schema ID', result.feature_schema_id ?? 'not recorded'],
          ['Contract', schema?.label ?? 'not registered for this model'],
          ['Extractor', schema ? `${schema.extractor} (v${schema.extractor_version})` : 'not recorded'],
        ].map(([label, value]) => (
          <div key={label} className="flex gap-2">
            <dt className="w-36 shrink-0 text-ink-3">{label}</dt>
            <dd className="mg-mono break-all text-ink-2">{value}</dd>
          </div>
        ))}
      </dl>
    </Panel>
  )
}

function PredictionPanel({ workspace }: { workspace: AnalysisWorkspace }) {
  const { result } = workspace
  const calibrated = isCalibratedStatus(result.ml_calibration_status)
  const advisory =
    result.ml_prediction_status === 'advisory' || result.ml_enforcement_eligible === false
  return (
    <Panel title="Prediction" eyebrow="Advisory model output">
      <dl className="space-y-2 text-[11px]">
        {[
          ['Predicted class', result.ml_predicted_class ?? 'not available'],
          [
            'Stored prediction',
            // Report-only serving stores 0 while the model's answer is
            // malicious. An advisory APK candidate is not report-only: its
            // stored value is the model's own answer and must not be labelled
            // a placeholder.
            result.ml_prediction_status === 'advisory' &&
            result.ml_predicted_class === 'malicious' &&
            result.ml_stored_prediction === 0
              ? `${result.ml_stored_prediction} (report-only placeholder)`
              : (result.ml_stored_prediction ?? 'not recorded'),
          ],
          ['Malicious-class score', formatPercent(result.ml_confidence)],
          [
            'Decision threshold',
            result.ml_threshold != null
              ? `${formatPercent(result.ml_threshold)}${result.ml_threshold_source ? ` (${result.ml_threshold_source})` : ''}`
              : 'not recorded',
          ],
          ['Calibration', calibrated ? 'calibrated' : 'not calibrated'],
          ['Enforcement mode', result.ml_effective_enforcement_mode ?? result.ml_configured_enforcement_mode ?? 'not recorded'],
          ['Prediction status', result.ml_prediction_status ?? 'not recorded'],
          ['Static risk score', result.risk_score != null ? result.risk_score.toFixed(3) : 'not scored'],
          ['Static verdict', verdictLabel(result.verdict)],
        ].map(([label, value]) => (
          <div key={label} className="flex gap-2">
            <dt className="w-36 shrink-0 text-ink-3">{label}</dt>
            <dd className="mg-mono break-all text-ink-2">{value}</dd>
          </div>
        ))}
      </dl>
      {!calibrated && (
        <p className="mt-3 rounded-md border border-warning/30 bg-warning/10 p-3 text-[11px] text-warning">
          This score is uncalibrated: it is the model's own positive-class output, not a
          real-world probability of malware.
        </p>
      )}
      {advisory && (
        <p className="mt-3 rounded-md border border-warning/30 bg-warning/10 p-3 text-[11px] text-warning">
          Advisory prediction only. {result.ml_enforcement_reason ?? 'It could not set the system verdict.'}
        </p>
      )}
    </Panel>
  )
}

function IntegrityPanel({ local }: { local: LocalExplanation }) {
  return (
    <Panel title="Explanation integrity" eyebrow="How this explanation was verified">
      <dl className="space-y-2 text-[11px]">
        {[
          ['Method', local.method],
          ['Scope', local.scope],
          ['Unit', local.unit],
          ['Base value', local.base_value.toFixed(4)],
          ['Total contribution', signed(local.total_contribution)],
          ['Reference output', local.reference_output.toFixed(4)],
          ['Additivity error', local.additivity_error.toExponential(2)],
          ['Verified', String(local.verified)],
          ['Omitted features', String(local.omitted)],
        ].map(([label, value]) => (
          <div key={label} className="flex gap-2">
            <dt className="w-36 shrink-0 text-ink-3">{label}</dt>
            <dd className="mg-mono break-all text-ink-2">{value}</dd>
          </div>
        ))}
      </dl>
      <p className="mt-3 text-[11px] leading-relaxed text-text-subtle">
        The base value plus the signed contributions reconstructs the reference output in
        {' '}{local.unit}. A positive contribution moved the model toward the malicious
        class; a negative contribution moved it away. Neither is a static malware finding
        and neither changes the static risk score.
      </p>
      {!local.verified && (
        <p className="mt-3 text-[11px] text-warning">
          The additivity check did not pass, so these numbers do not reconstruct the
          prediction reliably.
        </p>
      )}
    </Panel>
  )
}

function FeatureDetail({
  row,
  local,
  schema,
  definitions,
  valuesRetained,
}: {
  row: FeatureRow
  local: LocalExplanation
  schema: ModelSchemaMetadata | null
  definitions: Record<string, string>
  valuesRetained: boolean
}) {
  const definition = definitions[row.feature]
  const positive = row.contribution >= 0
  const provenance = row.provenance
  return (
    <div className="space-y-2 bg-surface-1 p-3 text-[11px]">
      <div>
        <span className="text-ink-3">Definition: </span>
        <span className="text-ink-2">
          {definition ?? 'No stored definition for this feature; the extractor below produced it.'}
        </span>
      </div>
      <div>
        <span className="text-ink-3">Measured value: </span>
        <span className="mg-mono text-ink">
          {valueText(row.value)}
          {row.value !== undefined
            ? ` (${provenance?.value_type || valueType(row.feature)})`
            : ''}
        </span>
        {row.value === undefined && (
          <span className="text-text-subtle">
            {' '}
            — {valuesRetained
              ? 'the explanation did not retain a value for this feature'
              : 'this historical analysis predates feature-value capture'}
          </span>
        )}
      </div>
      <div>
        <span className="text-ink-3">Model input position: </span>
        <span className="mg-mono text-ink-2">
          {provenance ? `#${provenance.position}` : 'not recorded'}
        </span>
        {!provenance && valuesRetained && (
          <span className="text-text-subtle"> — value kept, input position was not</span>
        )}
      </div>
      <div>
        <span className="text-ink-3">Measurement status: </span>
        <span className="mg-mono text-ink-2">
          {provenance?.measurement_status ?? 'not recorded'}
        </span>
        {provenance?.measurement_status === 'policy_default_zero' && (
          <span className="text-text-subtle">
            {' '}— the extractor omitted this key, so the engine's optional-key policy filled 0
          </span>
        )}
      </div>
      <div>
        <span className="text-ink-3">Transform: </span>
        <span className="mg-mono text-ink-2">{provenance?.transform ?? 'not recorded'}</span>
      </div>
      <div>
        <span className="text-ink-3">Contribution: </span>
        <span className={`mg-mono ${positive ? 'text-high' : 'text-success'}`}>
          {signed(row.contribution)} {local.unit}
        </span>{' '}
        <span className="text-text-subtle">
          ({positive ? 'toward malicious' : 'away from malicious'})
        </span>
      </div>
      <div>
        <span className="text-ink-3">Extractor: </span>
        <span className="mg-mono text-ink-2">
          {schema?.extractor ?? 'not recorded'} {schema ? `v${schema.extractor_version}` : ''}
        </span>
      </div>
      <div>
        <span className="text-ink-3">Contract: </span>
        <span className="mg-mono text-ink-2">
          {schema ? `${schema.label} (${schema.schema_id})` : 'not registered for this model'}
        </span>
      </div>
      {schema && (
        <div className="text-text-subtle">
          Value type {schema.dtype}; missing-value policy: {schema.missing_value_policy}
        </div>
      )}
      <div className="text-text-subtle">
        Source: the model input vector{provenance ? `, position #${provenance.position}` : ''}.
        This feature may aggregate several streams or regions; the per-region breakdown was
        not stored for this analysis, so none is shown.
      </div>
    </div>
  )
}

function FeatureTable({
  rows,
  local,
  schema,
  definitions,
}: {
  rows: FeatureRow[]
  local: LocalExplanation
  schema: ModelSchemaMetadata | null
  definitions: Record<string, string>
}) {
  const [filter, setFilter] = useState<Direction>('all')
  const [search, setSearch] = useState('')
  const [expanded, setExpanded] = useState<string | null>(null)
  const valuesRetained = (local.feature_values?.length ?? 0) > 0
  const query = search.trim().toLowerCase()
  const visible = useMemo(
    () =>
      rows.filter((row) => {
        const matchesDirection =
          filter === 'all' ? true : filter === 'positive' ? row.contribution >= 0 : row.contribution < 0
        return matchesDirection && (!query || row.feature.toLowerCase().includes(query))
      }),
    [rows, filter, query],
  )

  return (
    <Panel
      title="Contributing features"
      eyebrow="Per-prediction feature contributions"
      actions={
        <div className="flex gap-1" role="group" aria-label="Filter contributions by direction">
          {(['all', 'positive', 'negative'] as Direction[]).map((option) => (
            <button
              key={option}
              type="button"
              onClick={() => setFilter(option)}
              aria-pressed={filter === option}
              className={`mg-btn mg-btn-sm ${filter === option ? 'mg-btn-outline' : 'mg-btn-ghost'}`}
            >
              {option === 'all' ? 'All' : option === 'positive' ? 'Toward malicious' : 'Away from malicious'}
            </button>
          ))}
        </div>
      }
    >
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <input
          type="search"
          value={search}
          onChange={(event) => setSearch(event.target.value)}
          placeholder="Search feature names"
          aria-label="Search feature names"
          className="mg-input w-56 py-1 text-[11px]"
        />
        <p className="text-[11px] text-text-subtle">
          {visible.length} of {rows.length} persisted contribution(s); sorted by absolute
          contribution. Click a feature to inspect its exact input value and provenance.
        </p>
      </div>
      <div className="mg-table-wrap">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-12">Rank</TableHead>
              <TableHead>Feature</TableHead>
              <TableHead className="text-right w-28">Input value</TableHead>
              <TableHead className="text-right w-24">Contribution</TableHead>
              <TableHead className="w-32">Direction</TableHead>
              <TableHead className="w-16">Details</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {visible.map((row, index) => (
              <TableRow key={row.feature}>
                <TableCell className="mg-mono text-[10.5px] text-ink-3">{index + 1}</TableCell>
                <TableCell className="mg-mono text-[11px]">{row.feature}</TableCell>
                <TableCell className="mg-mono text-right text-[11px]">
                  {valueText(row.value)}
                </TableCell>
                <TableCell className="mg-mono text-right text-[11px]">
                  <span className={row.contribution >= 0 ? 'text-high' : 'text-success'}>
                    {signed(row.contribution)}
                  </span>
                </TableCell>
                <TableCell className="text-[11px] text-text-subtle">
                  {row.contribution >= 0 ? 'Toward malicious' : 'Away from malicious'}
                </TableCell>
                <TableCell>
                  <button
                    type="button"
                    className="mg-btn mg-btn-ghost mg-btn-sm"
                    aria-expanded={expanded === row.feature}
                    onClick={() => setExpanded(expanded === row.feature ? null : row.feature)}
                  >
                    {expanded === row.feature ? 'Hide' : 'Inspect'}
                  </button>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
      {expanded && rows.some((row) => row.feature === expanded) && (
        <div className="mt-3 border border-line">
          <FeatureDetail
            row={rows.find((row) => row.feature === expanded)!}
            local={local}
            schema={schema}
            definitions={definitions}
            valuesRetained={valuesRetained}
          />
        </div>
      )}
      {visible.length === 0 && (
        <p className="text-[12px] text-text-subtle">No contribution matches this filter.</p>
      )}
    </Panel>
  )
}

function GlobalImportance({ features }: { features: Record<string, number> }) {
  const entries = Object.entries(features).sort((a, b) => b[1] - a[1])
  if (entries.length === 0) {
    return (
      <Panel title="Global model importance" eyebrow="Model behaviour">
        <p className="text-[12px] text-text-subtle">
          No model-level importance was recorded for this model.
        </p>
      </Panel>
    )
  }
  const max = Math.abs(entries[0]?.[1] ?? 1) || 1
  return (
    <Panel title="Global model importance" eyebrow="Model behaviour">
      <p className="mb-3 text-[11px] text-text-subtle">
        Model-level importance across the training population. It is not this file's
        explanation and was not used to explain this prediction; the per-prediction
        contributions above are the explanation.
      </p>
      <div className="space-y-2">
        {entries.slice(0, 15).map(([name, value]) => (
          <div key={name} className="grid grid-cols-[minmax(0,1fr)_120px_64px] items-center gap-3">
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

export default function ModelExplanationPage() {
  const { id = '' } = useParams<{ id: string }>()
  const query = useQuery({
    queryKey: ['analysis', id],
    queryFn: () => api.analysis(id),
  })

  if (query.error) {
    const message = query.error instanceof Error ? query.error.message : String(query.error)
    return <ErrorState message={message} onRetry={() => void query.refetch()} />
  }
  if (query.isPending || !query.data) {
    return <LoadingBlock rows={4} label="Loading model explanation" />
  }

  const workspace: AnalysisWorkspace = query.data
  const { result } = workspace
  const local = workspace.local_explanation
  const schema = workspace.model_schema
  const rows = local && local.available && local.verified ? explanationRows(local) : []
  const backTo = `/dashboard/analysis/${encodeURIComponent(result.analysis_id || id)}`

  return (
    <Stagger>
      <PageHeader
        index="↳"
        eyebrow="Model explanation"
        title={result.model_name ? `${result.model_name} v${result.model_version}` : 'No model'}
        lede={`Per-prediction feature contributions for ${result.file_name ?? result.analysis_id}`}
        actions={
          <Link to={backTo} className="mg-btn mg-btn-outline mg-btn-sm">
            Back to analysis
          </Link>
        }
      />

      <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="space-y-4 lg:col-span-4">
          <PanelReveal><IdentityPanel workspace={workspace} schema={schema} /></PanelReveal>
          <PanelReveal><PredictionPanel workspace={workspace} /></PanelReveal>
          {local && local.available && (
            <PanelReveal><IntegrityPanel local={local} /></PanelReveal>
          )}
          <PanelReveal>
            <Panel title="Risk and verdict" eyebrow="Unchanged by this explanation">
              <div className="flex flex-wrap items-center gap-2">
                <StatusBadge tone={toneForRisk(result.risk_level)}>
                  {result.risk_level} risk
                </StatusBadge>
                <span className="mg-mono text-[11px] text-ink-2">
                  static score {result.risk_score != null ? result.risk_score.toFixed(3) : 'not scored'}
                </span>
              </div>
              <p className="mt-2 text-[11px] text-text-subtle">
                Static findings: {result.breakdown.length}. The model prediction above is
                advisory; feature contributions never become static risk findings.
              </p>
            </Panel>
          </PanelReveal>
        </div>

        <div className="space-y-4 lg:col-span-8">
          {local && local.available && local.verified ? (
            <PanelReveal>
              <FeatureTable
                rows={rows}
                local={local}
                schema={schema}
                definitions={workspace.feature_definitions ?? {}}
              />
            </PanelReveal>
          ) : (
            <PanelReveal>
              <Panel title="Per-prediction explanation" eyebrow="Contributing features">
                <p className="text-[12px] text-text-subtle">
                  {local?.reason ||
                    workspace.explanation_state.reason ||
                    'No per-prediction explanation was recorded for this analysis.'}
                </p>
                <p className="mt-2 text-[11px] text-text-subtle">
                  The model prediction and its global importance remain visible, but neither
                  is a per-file explanation and no contribution is invented to fill this gap.
                </p>
              </Panel>
            </PanelReveal>
          )}
          <PanelReveal><GlobalImportance features={workspace.top_features} /></PanelReveal>
        </div>
      </div>
    </Stagger>
  )
}
