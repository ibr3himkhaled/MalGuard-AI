"use client"

import { Link, useParams } from 'react-router-dom'
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'

import { Download, Network, ShieldQuestion } from 'lucide-react'
import { api } from '@/lib/api'
import type { AnalysisResult, AnalysisWorkspace, AttributionRecord, CompletionSummary, IndicatorType, RiskFinding } from '@/lib/types'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import {
  CopyButton,
  Drawer,
  ErrorState,
  LoadingBlock,
  MetaRail,
  PageHeader,
  Panel,
  RiskBadge,
  RiskMeter,
  StatusBadge,
  TabWorkspace,
  VerdictBand,
  DefinitionList,
  toneForVerdict,
  verdictLabel,
} from '@/components/common'
import { IdentityPanel } from '@/components/analysis/IdentityPanel'
import { MlStatusPanel } from '@/components/analysis/MlStatusPanel'
import { ExplanationPanel } from '@/components/analysis/ExplanationPanel'
import { FormatCapabilityPanel } from '@/components/analysis/FormatCapabilityPanel'
import { AuthenticodePanel } from '@/components/analysis/AuthenticodePanel'
import { NotRecorded } from '@/components/analysis/NotRecorded'
import { Disclosure } from '@/components/motion/Primitives'
import { capitalize, formatBytes, formatDate, formatPercent, isCalibratedStatus } from '@/lib/utils'

const PIVOT_TYPES = new Set<IndicatorType>(['domain', 'ipv4', 'ipv6', 'url'])

function signed(value: number): string {
  return `${value >= 0 ? '+' : ''}${value}`
}

function coreStatusTone(status: string | undefined): 'success' | 'warning' | 'neutral' {
  if (status === 'complete') return 'success'
  if (status === 'partial') return 'warning'
  return 'neutral'
}

function VerdictHero({ workspace }: { workspace: AnalysisWorkspace }) {
  const { result } = workspace
  const tone = toneForVerdict(result.verdict)
  const confidence = result.ml_confidence
  const core = result.completion?.core_analysis
  const coreStatus = core?.status ?? (result.completion?.analysis_complete ? 'complete' : undefined)
  const coreLabel =
    core?.label ??
    (result.completion
      ? result.completion.analysis_complete
        ? 'Analysis complete'
        : 'Analysis incomplete'
      : null)

  return (
    <div>
      <VerdictBand
        verdict={verdictLabel(result.verdict)}
        label="Detection outcome"
        tone={tone}
        score={result.is_scored && result.risk_score != null ? result.risk_score.toFixed(1) : null}
        scoreLabel="Risk score"
        basis={result.verdict_reason}
        marker={
          result.verdict_basis === 'static_only' ? 'Static analysis only' : undefined
        }
      >
        <div className="mt-5 flex flex-wrap items-center gap-x-6 gap-y-3 border-t border-line pt-4">
          <RiskMeter level={result.risk_level} score={result.risk_score} />
          {coreLabel && <StatusBadge tone={coreStatusTone(coreStatus)}>{coreLabel}</StatusBadge>}
          <span className="flex items-center gap-2">
            <span className="text-[12px] text-ink-3">Malicious-class score</span>
            <span className="mg-num text-[16px] text-ink" title={result.ml_confidence_semantics ?? undefined}>
              {confidence != null ? formatPercent(confidence) : '—'}
            </span>
            <span className="mg-gauge w-32">
              <span style={{ width: confidence != null ? `${Math.round(confidence * 100)}%` : '0%' }} />
            </span>
          </span>
          <span className="text-[12px] text-ink-3">
            {result.model_name ?? 'no model'} · {isCalibratedStatus(result.ml_calibration_status) ? 'calibrated' : 'uncalibrated'}
          </span>
        </div>
      </VerdictBand>
      <MetaRail
        items={[
          { label: 'File', value: <span className="mg-trunc" title={result.file_name}>{result.file_name}</span> },
          { label: 'Type', value: result.file_type.toUpperCase() },
          { label: 'Size', value: formatBytes(result.file_size) },
          {
            label: 'Analysed',
            value: (
              <span className="mg-trunc" title={formatDate(result.completed_at ?? result.created_at)}>
                {formatDate(result.completed_at ?? result.created_at)}
              </span>
            ),
          },
          {
            label: 'Model',
            value: (
              <span className="mg-trunc" title={result.model_name ? `${result.model_name} ${result.model_version ?? ''}`.trim() : 'None'}>
                {result.model_name ? `${result.model_name} ${result.model_version ?? ''}`.trim() : 'None'}
              </span>
            ),
          },
          {
            label: 'SHA-256',
            value: (
              <span className="flex min-w-0 items-center gap-1">
                <span className="mg-mono mg-trunc" title={result.sha256}>{result.sha256.slice(0, 16)}…</span>
                <span className="shrink-0"><CopyButton value={result.sha256} label="Copy SHA-256" /></span>
              </span>
            ),
          },
          { label: 'Analysis ID', value: <span className="mg-mono">{result.analysis_id}</span> },
        ]}
      />
    </div>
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
  onInspect,
  scored = false,
}: {
  breakdown: RiskFinding[]
  status?: string | null
  label?: string | null
  reason?: string | null
  analysisId?: string
  onInspect?: (finding: RiskFinding) => void
  /**
   * Whether the analysis carries a risk score. Stored findings are evidence
   * either way, but only a scored analysis may present them as a risk
   * breakdown: findings written before a crash are not a score.
   */
  scored?: boolean
}) {
  if (breakdown && breakdown.length > 0) {
    return (
      <Panel
        title="Static findings"
        eyebrow={scored ? 'Risk breakdown' : 'Static findings'}
      >
        <div className="mg-table-wrap">
          <Table>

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
                  <TableCell className="font-mono text-[12px] text-ink-3">{finding.category}</TableCell>
                  <TableCell className="mg-mono text-right">{signed(finding.contribution)}</TableCell>
                  <TableCell>
                    <RiskBadge level={finding.severity} />
                  </TableCell>
                  <TableCell>
                    <div className="flex items-center gap-3">
                      <span className="text-ink-2">{finding.evidence}</span>
                      {onInspect && (
                        <button
                          type="button"
                          className="mg-btn mg-btn-link mg-btn-sm shrink-0"
                          onClick={() => onInspect(finding)}
                          aria-label={`Inspect evidence for ${finding.factor_name}`}
                        >
                          Inspect
                        </button>
                      )}
                    </div>
                  </TableCell>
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
    <Panel
      title="Static findings"
      eyebrow={scored ? 'Risk breakdown' : 'Static findings'}
    >
      <p className="text-[12px] text-text-subtle">{message}</p>
      {status === 'incomplete' && reason && (
        <p className="mt-1 text-[12px] text-text-subtle">{reason}</p>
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

function TopFeatures({
  features,
  collapsible = false,
}: {
  features: Record<string, number>
  collapsible?: boolean
}) {
  const entries = Object.entries(features).sort((a, b) => b[1] - a[1])
  if (entries.length === 0) return <NotRecorded integration="Top features" />
  const max = Math.abs(entries[0]?.[1] ?? 1) || 1
  return (
    <Panel
      title="Top features"
      eyebrow="Feature importance"
      note={`${entries.length} features · top ${Math.min(12, entries.length)} shown`}
      collapsible={collapsible}
      defaultOpen={!collapsible}
    >
      <div className="space-y-2.5">
        {entries.slice(0, 12).map(([name, value]) => (
          <div key={name} className="grid grid-cols-[minmax(0,1fr)_120px_56px] items-center gap-3">
            <span className="mg-mono truncate text-[12px] text-ink-2" title={name}>{name}</span>
            <div className="h-[3px] bg-surface-3">
              <div className="h-full bg-signal" style={{ width: `${(Math.abs(value) / max) * 100}%` }} />
            </div>
            <span className="mg-num text-right text-[12px] text-ink">{value.toFixed(4)}</span>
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
  collapsible = false,
}: {
  evidence?: Record<string, unknown> | null
  collapsible?: boolean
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
  const passed = checks.filter((check) => check.passed === true).length
  const summary =
    checks.length > 0
      ? `${capitalize(status)} · ${passed} of ${checks.length} checks passed`
      : `${capitalize(status)} · no checks recorded`
  return (
    <Panel
      title="Structural validation"
      eyebrow="Format integrity"
      note={summary}
      collapsible={collapsible}
      defaultOpen={!collapsible}
    >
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
      {reason && <p className="mt-2 text-[12px] text-text-subtle">{reason}</p>}
      {checks.length > 0 && (
        <ul className="mt-2 space-y-1 text-[12px] text-text-subtle">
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
export function MacroEvidencePanel({
  result,
  collapsible = false,
}: {
  result: AnalysisResult
  collapsible?: boolean
}) {
  const office = result.file_type === 'ooxml' || result.file_type === 'legacy_office'
  if (!office) return null
  const deob = result.deobfuscation
  if (!deob) return <NotRecorded integration="Macro evidence" />
  const language = typeof deob.detected_language === 'string' ? deob.detected_language : null
  const status = String(deob.status ?? '')
  const inspection = typeof deob.vba_inspection === 'string' ? deob.vba_inspection : null
  const errors = stringList(deob.errors)
  const confirmed = language === 'vba'
  const incomplete = !confirmed && status === 'failed'
  const text = confirmed ? 'VBA project confirmed' : incomplete ? 'VBA inspection incomplete' : 'No VBA project found'
  const tone = confirmed ? 'success' : incomplete ? 'warning' : 'neutral'
  return (
    <Panel
      title="Macro evidence"
      eyebrow="Deobfuscation"
      note={`${text} · inspection ${
        inspection === 'parser_unavailable' ? 'parser unavailable' : capitalize(inspection ?? status)
      }`}
      collapsible={collapsible}
      defaultOpen={!collapsible}
    >
      <DefinitionList
        items={[
          { label: 'Macro evidence', value: <StatusBadge tone={tone}>{text}</StatusBadge> },
          ...(status
            ? [
                {
                  label: 'Inspection status',
                  value: (
                    <span className="mg-mono">
                      {inspection === 'parser_unavailable'
                        ? 'Unavailable'
                        : capitalize(inspection ?? status)}
                    </span>
                  ),
                },
              ]
            : []),
        ]}
      />
      {errors.length > 0 && <p className="mt-2 text-[12px] text-text-subtle">{errors[0]}</p>}
    </Panel>
  )
}

/** Why a present model input is not a measurement. */
const FILL_REASONS: Record<string, string> = {
  contract_optional_default:
    "optional key in the routed model's contract; filled with its documented inference default because the analyzer did not observe it",
  extractor_fallback:
    'documented extractor fallback: the input does not carry the source data this key measures',
}

function fillDetail(diagnostics: Record<string, unknown>) {
  const detail = asRecord(diagnostics.policy_filled_detail) ?? {}
  return Object.keys(detail)
    .sort()
    .map((name) => {
      const item = asRecord(detail[name]) ?? {}
      return {
        name,
        reason: typeof item.reason === 'string' ? item.reason : 'unknown',
        value: numeric(item.value),
      }
    })
}

/** Counts and the affected feature names, not just a warning keyword. */
export function FeatureDiagnosticsPanel({
  diagnostics,
  collapsible = false,
}: {
  diagnostics?: Record<string, unknown> | null
  collapsible?: boolean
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
  const fills = fillDetail(diagnostics)
  const groups = [
    { label: 'missing', values: stringList(diagnostics.missing_required_names) },
    { label: 'unexpected', values: stringList(diagnostics.unexpected_names) },
    { label: 'type mismatch', values: stringList(diagnostics.type_mismatch_names) },
  ].filter((group) => group.values.length > 0)
  const contract = [diagnostics.contract_id, diagnostics.contract_version]
    .filter(Boolean)
    .map(String)
    .join(' v')
  const summary = `${
    measured !== null ? `measured ${measured}/${expected}` : `${observed} names`
  } · does not change this verdict`
  return (
    <Panel
      title="Feature diagnostics"
      eyebrow="Input validation"
      note={summary}
      collapsible={collapsible}
      defaultOpen={!collapsible}
    >
      <p className="text-[12px] text-text-subtle">
        {measured !== null ? `${measured} of ${expected} measured` : `${observed} observed names`},{' '}
        {numeric(diagnostics.policy_filled_count) ?? 0} policy-filled,{' '}
        {numeric(diagnostics.unexpected_count) ?? 0} unexpected,{' '}
        {numeric(diagnostics.missing_required_count) ?? 0} missing; model input{' '}
        {modelInput ?? 'not recorded'}, {warnings.length} warning(s)
      </p>
      {contract && (
        <p className="mt-1 text-[12px] text-text-subtle">
          These counts describe the model-input vector for contract {contract}. Static extraction
          provenance is reported separately under Evidence coverage.
        </p>
      )}
      {warnings.length > 0 && (
        <ul className="mt-2 space-y-1 text-[12px] text-warning">
          {warnings.map((warning) => (
            <li key={warning}>{warning}</li>
          ))}
        </ul>
      )}
      {groups.map((group) => (
        <p key={group.label} className="mt-2 text-[12px] text-text-subtle">
          <span className="font-medium">
            {group.label} ({group.values.length}):
          </span>{' '}
          <span className="mg-mono">{group.values.join(', ')}</span>
        </p>
      ))}
      {(fills.length > 0 || stringList(diagnostics.policy_filled_names).length > 0) && (
        <details className="mt-3 border-t border-line pt-3">
          <summary className="cursor-pointer text-[12px] text-ink-2">
            Policy-filled inputs (
            {numeric(diagnostics.policy_filled_count) ?? fills.length}
            {contract ? `, contract ${contract}` : ''}) — not measurements
          </summary>
          <p className="mt-2 text-[12px] leading-relaxed text-text-subtle">
            Each key below was present in the model input vector and was used in inference,
            but its value came from a policy default rather than from the analyzer. None of
            them is evidence about this file; the measured count above excludes all of them.
          </p>
          {fills.length > 0 ? (
            <ul className="mt-2 space-y-1 text-[12px] text-text-subtle">
              {fills.map((fill) => (
                <li key={fill.name}>
                  <span className="mg-mono text-ink-2">{fill.name}</span>
                  {fill.value !== null ? <span className="mg-mono"> = {fill.value}</span> : null}
                  {' — '}
                  {FILL_REASONS[fill.reason] ?? `fill reason ${fill.reason}`}
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-2 mg-mono text-[12px] text-text-subtle">
              {stringList(diagnostics.policy_filled_names).join(', ')}
            </p>
          )}
        </details>
      )}
      <p className="mt-2 text-[12px] text-text-subtle">
        Heuristic software diagnostics; they do not change this verdict.
      </p>
    </Panel>
  )
}

function observationValues(
  evidence?: Record<string, unknown> | null,
): Record<string, unknown> | null {
  const sections = asRecord(evidence?.sections)
  const observations = asRecord(sections?.observations)
  if (!observations || observations.recorded !== true) return null
  return asRecord(asRecord(observations.content)?.values)
}

/**
 * Values the analyzer declared outside the routed model's contract: archive
 * inventory, permission records, signature metadata. These are observations,
 * not risk findings and not model inputs.
 */
export function ExtractionObservationsPanel({
  evidence,
  skip = [],
  collapsible = false,
}: {
  evidence?: Record<string, unknown> | null
  skip?: string[]
  collapsible?: boolean
}) {
  const values = observationValues(evidence)
  const sections = asRecord(evidence?.sections)
  const omitted = stringList(asRecord(asRecord(sections?.observations)?.content)?.omitted_names)
  const declared = stringList(asRecord(asRecord(sections?.extraction)?.content)?.extra_names)
  // A format that declares no non-contract names has nothing to observe yet;
  // do not imply a missing section where none is applicable.
  if (!values && declared.length === 0 && skip.length === 0) return null
  const visible = Object.entries(values ?? {}).filter(([name]) => !skip.includes(name))
  if (!values || visible.length === 0) {
    return skip.length > 0 ? null : <NotRecorded integration="Extraction observations" />
  }
  return (
    <Panel
      title="Extraction observations"
      eyebrow="Analyzer output"
      note={`${visible.length} record group${visible.length === 1 ? '' : 's'}`}
      collapsible={collapsible}
      defaultOpen={!collapsible}
    >
      <div className="space-y-4">
        {visible.map(([name, value]) => {
          const record = asRecord(value)
          const entries = record && Array.isArray(record.entries) ? record.entries : null
          if (record && entries) {
            return (
              <div key={name}>
                <div className="mg-eyebrow mb-2">{name}</div>
                <DefinitionList
                  items={Object.entries(record)
                    .filter(([key]) => key !== 'entries')
                    .map(([key, item]) => ({
                      label: key.replace(/_/g, ' '),
                      value: <RecordValue value={item} />,
                      mono: true,
                    }))}
                />
                <ObservationTable rows={entries} />
              </div>
            )
          }
          if (Array.isArray(value) && value.every((item) => asRecord(item))) {
            return (
              <div key={name}>
                <div className="mg-eyebrow mb-2">
                  {name.replace(/_/g, ' ')} ({value.length})
                </div>
                <ObservationTable rows={value} />
              </div>
            )
          }
          return (
            <div key={name} className="grid grid-cols-[minmax(0,14rem)_minmax(0,1fr)] gap-2 text-[12px]">
              <span className="mg-mono truncate text-ink-2" title={name}>
                {name}
              </span>
              <span className="text-text-subtle">
                <RecordValue value={value} />
              </span>
            </div>
          )
        })}
        {omitted.length > 0 && (
          <p className="text-[12px] text-text-subtle">
            Bounded payload: {omitted.length} observation(s) were not stored (
            {omitted.slice(0, 12).join(', ')}
            {omitted.length > 12 ? ', …' : ''}).
          </p>
        )}
      </div>
    </Panel>
  )
}

function ObservationTable({ rows }: { rows: unknown[] }) {
  const records = rows.map(asRecord).filter((row): row is Record<string, unknown> => row !== null)
  if (records.length === 0) return null
  const columns = Object.keys(records[0]).filter((key) => key !== 'rationale').slice(0, 6)
  return (
    <div className="mg-table-wrap mt-1">
      <Table>
        <TableHeader>
          <TableRow>
            {columns.map((column) => (
              <TableHead key={column}>{column.replace(/_/g, ' ')}</TableHead>
            ))}
          </TableRow>
        </TableHeader>
        <TableBody>
          {records.map((row, index) => (
            <TableRow key={`${String(row.name ?? '')}-${index}`}>
              {columns.map((column) => (
                <TableCell key={column} className="mg-mono text-[12px]">
                  <RecordValue value={row[column]} />
                </TableCell>
              ))}
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  )
}

/** Keys the Android adapter owns; the generic panel would show them raw. */
const APK_OBSERVATION_KEYS = [
  'apk_container_entropy',
  'apk_entropy_basis',
  'permission_manifest_parsed',
  'permission_manifest_reason',
  'permission_details',
  'num_permissions',
  'permission_count',
  'dangerous_permissions',
  'declared_dangerous_count',
  'risk_eligible_dangerous_count',
  'dangerous_permission_unbounded',
  'num_activities',
  'num_services',
  'num_receivers',
  'num_providers',
  'num_intents',
  'num_urls',
  'num_api_calls',
  'suspicious_api_count',
  'has_dex',
  'has_native_code',
  'min_sdk',
  'target_sdk',
]

/**
 * Android adapter: what the bounded manifest parse established, what it did
 * not, and which permissions/containers were observed. Presence of a
 * permission is a manifest request, never a grant or a use.
 */
export function ApkEvidencePanel({
  evidence,
  fileType,
  collapsible = false,
}: {
  evidence?: Record<string, unknown> | null
  fileType?: string | null
  collapsible?: boolean
}) {
  if (fileType !== 'apk') return null
  const values = observationValues(evidence) ?? {}
  const parsed =
    typeof values.permission_manifest_parsed === 'boolean'
      ? values.permission_manifest_parsed
      : null
  const reason =
    typeof values.permission_manifest_reason === 'string' ? values.permission_manifest_reason : null
  const permissions = Array.isArray(values.permission_details)
    ? values.permission_details.map(asRecord).filter((row): row is Record<string, unknown> => row !== null)
    : []
  const counts = [
    'num_permissions',
    'dangerous_permissions',
    'declared_dangerous_count',
    'risk_eligible_dangerous_count',
    'num_activities',
    'num_services',
    'num_receivers',
    'num_providers',
    'num_intents',
    'num_urls',
    'num_api_calls',
    'suspicious_api_count',
    'min_sdk',
    'target_sdk',
  ].filter((key) => values[key] !== undefined && values[key] !== null)
  const manifestText =
    parsed === true
      ? 'Parsed'
      : parsed === false
        ? 'Not parsed'
        : 'Not recorded'
  const tone = parsed === true ? 'success' : parsed === false ? 'warning' : 'neutral'
  const permissionCount = String(values.permission_count ?? values.num_permissions ?? '—')
  return (
    <Panel
      title="Android manifest"
      eyebrow="Format adapter"
      note={`${manifestText} · ${permissionCount} declared permissions`}
      collapsible={collapsible}
      defaultOpen={!collapsible}
    >
      <DefinitionList
        items={[
          {
            label: 'Manifest parse',
            value: (
              <div>
                <StatusBadge tone={tone}>{manifestText}</StatusBadge>
                {reason && <p className="mt-1 text-[12px] text-text-subtle">{reason}</p>}
              </div>
            ),
          },
          {
            label: 'Declared permissions',
            value: (
              <span className="mg-mono">
                {String(values.permission_count ?? values.num_permissions ?? '—')}
                {permissions.length > 0 ? ` read (${permissions.length} unique)` : ''}
              </span>
            ),
          },
          ...counts.map((key) => ({
            label: key.replace(/_/g, ' '),
            value: <RecordValue value={values[key]} />,
            mono: true,
          })),
        ]}
      />
      {permissions.length > 0 && (
        <>
          <p className="mt-3 text-[12px] leading-relaxed text-text-subtle">
            A declared permission is a manifest request. Static analysis cannot observe whether
            the platform granted it or the app used it, so no grant state is shown.
          </p>
          <ObservationTable rows={permissions} />
        </>
      )}
    </Panel>
  )
}

const EXCLUDED_ENGINE_STATES = new Set([
  'unsupported_input',
  'not_applicable',
  'not_configured',
  'disabled',
])

const FAILED_ENGINE_STATES = new Set([
  'error',
  'timeout',
  'external_service_unavailable',
  'partial_analysis',
])

/** Policy-limit skips are neither successes nor execution failures. */
const LIMITED_ENGINE_STATES = new Set(['skipped_size_limit'])

const ENGINE_STATE_LABELS: Record<string, string> = {
  completed_with_findings: 'completed, findings recorded',
  completed_no_findings: 'completed, no findings',
  unsupported_input: 'unsupported input',
  disabled: 'disabled',
  not_configured: 'not configured',
  timeout: 'timed out',
  error: 'failed',
  skipped_dependency_failed: 'skipped (dependency failed)',
  skipped_size_limit: 'skipped (size/resource limit)',
  external_service_unavailable: 'external service unavailable',
  partial_analysis: 'partial analysis',
  not_run: 'not run',
  not_applicable: 'not applicable',
}

function engineStateLabel(state: string): string {
  return ENGINE_STATE_LABELS[state] ?? state.replace(/_/g, ' ')
}

function readEngineStates(value: unknown): Record<string, string> {
  const record = asRecord(value)
  if (!record) return {}
  const states: Record<string, string> = {}
  for (const [engine, entry] of Object.entries(record)) {
    const verdict = asRecord(entry)
    if (typeof verdict?.status === 'string') states[engine] = verdict.status
    else if (typeof entry === 'string') states[engine] = entry
  }
  return states
}

function engineStatesText(
  states: Record<string, string>,
  verdicts: Record<string, unknown>,
): string {
  const parts = Object.entries(states)
    .filter(([, state]) => !EXCLUDED_ENGINE_STATES.has(state))
    .map(([engine, state]) => {
      const error =
        FAILED_ENGINE_STATES.has(state) || LIMITED_ENGINE_STATES.has(state)
          ? asRecord(verdicts[engine])?.error
          : null
      const detail = typeof error === 'string' && error.trim() ? ` — ${error.trim()}` : ''
      return `${engine}: ${engineStateLabel(state)}${detail}`
    })
  return parts.length > 0 ? parts.join(' · ') : 'none applicable and configured'
}

function excludedEnginesText(
  states: Record<string, string>,
  counts: Record<string, number> | undefined,
): string {
  const named = Object.entries(states)
    .filter(([, state]) => EXCLUDED_ENGINE_STATES.has(state))
    .map(([engine, state]) => `${engine}: ${engineStateLabel(state)}`)
  if (named.length > 0) return named.join(' · ')
  return Object.entries(counts ?? {})
    .map(([state, count]) => `${engineStateLabel(state)}: ${count}`)
    .join(' · ')
}

const CORE_ENGINE_NAMES = new Set(['ioc', 'deobfuscator'])
const OPTIONAL_ENGINE_NAMES = new Set(['yara', 'capa', 'attck', 'misp'])

function filterEngineStates(
  states: Record<string, string>,
  names: Set<string>,
): Record<string, string> {
  return Object.fromEntries(Object.entries(states).filter(([engine]) => names.has(engine)))
}

function coreAnalysisView(completion: CompletionSummary | null | undefined) {
  const core = completion?.core_analysis
  const status =
    core?.status ??
    (completion
      ? completion.analysis_complete
        ? 'complete'
        : completion.static_extraction === 'unknown' &&
            completion.structural_validation === 'not_checked'
          ? 'unknown'
          : 'partial'
      : 'unknown')
  const label =
    core?.label ??
    (status === 'complete'
      ? 'Analysis Complete'
      : status === 'partial'
        ? 'Analysis Incomplete'
        : 'Analysis Unknown')
  return {
    status,
    complete: core?.complete ?? completion?.analysis_complete ?? false,
    label,
    basis: core?.basis ?? completion?.analysis_complete_meaning ?? '',
    engineStates: core?.engine_states ?? null,
    enginesCompleted: core?.engines_completed ?? null,
    enginesConfiguredTotal: core?.engines_configured_total ?? null,
    incompleteReasons: core?.incomplete_reasons ?? [],
  }
}

function optionalEnrichmentView(completion: CompletionSummary | null | undefined) {
  const optional = completion?.optional_enrichment
  return {
    status: optional?.status ?? 'unknown',
    complete: optional?.complete ?? false,
    label: optional?.label ?? 'Optional Enrichment Unknown',
    basis: optional?.basis ?? 'Optional enrichment status not recorded.',
    engineExecution: optional?.engine_execution ?? completion?.engine_execution ?? 'unknown',
    enginesCompleted: optional?.engines_completed ?? null,
    enginesConfiguredTotal: optional?.engines_configured_total ?? null,
    engineStates: optional?.engine_states ?? null,
    enginesExcluded: optional?.engines_excluded ?? null,
    enginesExcludedCounts: optional?.engines_excluded_counts ?? (completion?.engines_excluded ?? {}),
    meaning:
      optional?.engine_execution_meaning ??
      'Optional enrichment is reported in its own denominator and never changes core analysis completeness.',
  }
}

function optionalStatusTone(status: string): 'success' | 'info' | 'neutral' {
  if (status === 'complete') return 'success'
  if (status === 'partial') return 'info'
  return 'neutral'
}

/**
 * Coverage is a separate fact from the risk score. Core analysis completeness
 * is shown independently from optional enrichment coverage so an unavailable
 * optional engine never reads as a failed analysis, and successful optional
 * findings stay visible in their own panel.
 */
export function AnalysisCoveragePanel({
  workspace,
  optionalCollapsible = false,
}: {
  workspace: AnalysisWorkspace
  optionalCollapsible?: boolean
}) {
  const { result } = workspace
  const sections = asRecord(asRecord(result.evidence)?.sections) ?? {}
  const structural = asRecord(asRecord(sections.structural)?.content)
  const extraction = asRecord(asRecord(sections.extraction)?.content)
  const security = asRecord(workspace.security_intelligence)
  const verdicts = asRecord(security?.engine_verdicts) ?? {}
  const completion = result.completion
  const verdictStates = readEngineStates(verdicts)
  const completionStates = completion?.engine_states ?? {}
  const engineStates =
    Object.keys(completionStates).length > 0
      ? completionStates
      : Object.keys(verdictStates).length > 0
        ? verdictStates
        : readEngineStates(security?.engine_states)
  const core = coreAnalysisView(completion)
  const optional = optionalEnrichmentView(completion)
  const coreStates = core.engineStates ?? filterEngineStates(engineStates, CORE_ENGINE_NAMES)
  const optionalStates =
    optional.engineStates ?? filterEngineStates(engineStates, OPTIONAL_ENGINE_NAMES)
  const coreEnginesText = engineStatesText(
    Object.fromEntries(
      Object.entries(coreStates).filter(([, state]) => !EXCLUDED_ENGINE_STATES.has(state)),
    ),
    verdicts,
  )
  const optionalEnginesText = engineStatesText(optionalStates, verdicts)
  const optionalExcludedText = excludedEnginesText(
    optionalStates,
    optional.enginesExcludedCounts,
  )
  const diagnostics = result.feature_diagnostics
  const measured = numeric(diagnostics?.measured_count)
  const expected = numeric(diagnostics?.expected_count)
  const modelInputStatus =
    typeof diagnostics?.model_input_status === 'string' && diagnostics.model_input_status
      ? diagnostics.model_input_status
      : null
  const extractionFills = [
    ...new Set([
      ...stringList(extraction?.default_value_names),
      ...stringList(extraction?.contract_default_value_names),
    ]),
  ]
  const coreStatusToneValue: 'success' | 'warning' | 'neutral' =
    core.status === 'complete' ? 'success' : core.status === 'partial' ? 'warning' : 'neutral'
  const optionalStatusLabel = optional.label
  const optionalExecutionText = `${
    optional.enginesCompleted ?? 'unknown'
  } of ${optional.enginesConfiguredTotal ?? 'unknown'} applicable and configured optional engines completed`
  return (
    <div className="space-y-4">
      <Panel
        title="Core analysis coverage"
        eyebrow="Evidence coverage"
        actions={<StatusBadge tone={coreStatusToneValue}>{core.label}</StatusBadge>}
      >
        <DefinitionList
          items={[
            {
              label: 'Workflow status',
              value: (
                <span
                  className="mg-mono"
                  title={completion?.workflow_status_meaning}
                >
                  {completion?.workflow_status ?? result.status}
                </span>
              ),
            },
            {
              label: 'Core analysis',
              value: (
                <span className="mg-mono" title={core.basis}>
                  {core.status}
                  {core.incompleteReasons.length > 0
                    ? ` · ${core.incompleteReasons.join(', ')}`
                    : ''}
                </span>
              ),
            },
            {
              label: 'Static findings',
              value: (
                <span className="mg-mono">
                  {result.breakdown.length}
                  {result.static_analysis_status ? ` (${result.static_analysis_status})` : ''}
                </span>
              ),
            },
            {
              label: 'Structural validation',
              value: (
                <span className="mg-mono">
                  {String(structural?.status ?? completion?.structural_validation ?? 'not recorded')}
                  {structural?.complete === true ? ' (complete)' : ''}
                </span>
              ),
            },
            {
              label: 'Extraction',
              value: (
                <span className="mg-mono">
                  {String(extraction?.status ?? completion?.static_extraction ?? 'not recorded')}
                  {extractionFills.length > 0
                    ? ` · policy-filled: ${extractionFills.join(', ')}`
                    : ''}
                </span>
              ),
            },
            {
              label: 'Model input',
              value: (
                <span className="mg-mono">
                  {measured !== null && expected !== null
                    ? `${measured} of ${expected} measured${
                        modelInputStatus ? ` (${modelInputStatus})` : ''
                      }`
                    : modelInputStatus
                      ? `not recorded (${modelInputStatus})`
                      : completion?.core_analysis?.model_input || 'not recorded'}
                </span>
              ),
            },
            {
              label: 'ML coverage',
              value: (
                <span title={completion?.ml_status_meaning}>
                  {completion?.ml_coverage_label ??
                    completion?.ml_coverage ??
                    completion?.core_analysis?.ml_coverage ??
                    'unknown'}
                  {completion?.ml_status ? ` · ${completion.ml_status}` : ''}
                </span>
              ),
            },
            {
              label: 'Core engines',
              value: (
                <span className="text-[12px] text-text-subtle">
                  {Object.keys(coreStates).length > 0 ? coreEnginesText : 'not recorded'}
                </span>
              ),
            },
            ...(result.file_type === 'archive'
              ? [
                  {
                    label: 'Member contents',
                    value: (
                      <span className="mg-mono">
                        not inspected (metadata-only walk; no recursive unpacking)
                      </span>
                    ),
                  },
                ]
              : []),
            {
              label: 'ML explanation',
              value: <span className="mg-mono">{workspace.explanation_state.state}</span>,
            },
          ]}
        />
        <p className="mt-2 text-[12px] leading-relaxed text-text-subtle">
          Core analysis covers required extraction, structural validation, ML compatibility and
          built-in IOC/deobfuscation only. Unavailable optional engines never make core analysis
          partial. Coverage describes what was observed, not how dangerous the file is: a zero
          risk score over a partial inspection is not a clean result.
        </p>
      </Panel>

      <Panel
        title="Optional enrichment coverage"
        eyebrow="Optional engines"
        note={`${optional.enginesCompleted ?? 'unknown'} of ${
          optional.enginesConfiguredTotal ?? 'unknown'
        } applicable engines completed · own denominator`}
        collapsible={optionalCollapsible}
        defaultOpen={!optionalCollapsible}
        actions={
          <StatusBadge tone={optionalStatusTone(optional.status)}>
            {optionalStatusLabel}
          </StatusBadge>
        }
      >
        <DefinitionList
          items={[
            {
              label: 'Optional status',
              value: (
                <span className="mg-mono" title={optional.basis}>
                  {optional.status}
                </span>
              ),
            },
            {
              label: 'Engine execution',
              value: (
                <span className="mg-mono" title={optional.meaning}>
                  {optional.engineExecution} · {optionalExecutionText}
                </span>
              ),
            },
            {
              label: 'Optional engine states',
              value: (
                <span className="text-[12px] text-text-subtle">
                  {Object.keys(optionalStates).length > 0
                    ? optionalEnginesText
                    : 'not recorded'}
                </span>
              ),
            },
            ...(optionalExcludedText
              ? [
                  {
                    label: 'Optional engines excluded',
                    value: <span className="mg-mono">{optionalExcludedText}</span>,
                  },
                ]
              : []),
            {
              label: 'Dependency',
              value: (
                <span className="text-[12px] text-text-subtle">
                  ATT&amp;CK mapping depends on CAPA capability output; a skipped dependency is
                  not a CAPA failure.
                </span>
              ),
            },
          ]}
        />
        <p className="mt-2 text-[12px] leading-relaxed text-text-subtle">
          Optional enrichment is reported in its own denominator. Disabled, unconfigured,
          unsupported and not-applicable engines are listed separately, never as failures;
          unavailable engines, timeouts, errors, size/resource-limit skips and dependency skips
          stay visible and are never counted as successful no-findings scans. Successful optional
          findings remain visible in the Security intelligence evidence section.
        </p>
      </Panel>
    </div>
  )
}

/** Every limitation the stored evidence actually names, deduplicated. */
export function AnalysisLimitationsPanel({ workspace }: { workspace: AnalysisWorkspace }) {
  const security = asRecord(workspace.security_intelligence)
  const extended = asRecord(security?.extended_risk)
  const securityExplanation = asRecord(security?.security_explanation)
  const diagnostics = workspace.result.feature_diagnostics
  const consistency = asRecord(workspace.result.consistency_report)
  const consistencyWarnings = (Array.isArray(consistency?.findings) ? consistency.findings : [])
    .map(asRecord)
    .filter((item): item is Record<string, unknown> => item !== null)
    .map((item) => `${String(item.code ?? 'finding')}: ${String(item.detail ?? '')}`)
  const items = [
    ...stringList(security?.limitations),
    ...stringList(extended?.limitations),
    ...stringList(securityExplanation?.limitations),
    ...stringList(diagnostics?.extraction_error ? [diagnostics.extraction_error] : []),
    ...consistencyWarnings,
    ...(workspace.explanation_state.available === false
      ? [`Model explanation: ${workspace.explanation_state.reason}`]
      : []),
  ].filter((item) => item.trim().length > 0)
  const unique = [...new Set(items)]
  if (unique.length === 0) {
    return <NotRecorded integration="Analysis limitations" />
  }
  return (
    <Panel title="Analysis limitations" eyebrow="What this result cannot say">
      <ul className="space-y-1 text-[12px] text-text-subtle">
        {unique.map((item) => (
          <li key={item}>{item}</li>
        ))}
      </ul>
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
        <span className="font-mono text-[12px] text-ink-2">{record.name || 'Unknown'}</span>
        <span className="text-[12px] text-ink-3">confidence: {record.confidence_level} ({Number(record.confidence_score ?? 0).toFixed(2)}, ordering only)</span>
      </div>
      <p className="text-xs text-ink-2">{record.confidence_explanation || 'No explanation available.'}</p>
      <div className="text-[12px] text-ink-3">Method: {record.method || 'unknown'} {record.method_version || ''} · Sources: {(record.source_types || []).join(', ') || 'none'}</div>
      {record.supporting_evidence?.length ? <div className="text-[12px] text-ink-2"><span className="text-ink-3">Supporting:</span> {record.supporting_evidence.slice(0,4).map(e => e.detail || e.source_type).join('; ')}</div> : null}
      {record.conflicting_evidence?.length ? <div className="text-[12px] text-danger"><span>Conflicting:</span> {record.conflicting_evidence.slice(0,4).map(e => e.detail || e.source_type).join('; ')}</div> : null}
      {record.related_techniques?.length ? <div className="text-[12px] text-ink-3">ATT&CK: {record.related_techniques.slice(0,8).join(', ')}</div> : null}
      {record.id && record.is_current !== false ? (
        <div className="space-y-2 border-t border-line pt-2">
          <div className="text-[12px] text-ink-3">Analyst review (preserves original machine attribution)</div>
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
          {review.error ? <div className="text-[12px] text-danger">Review failed.</div> : null}
        </div>
      ) : null}
    </div>
  )
}

function AttributionPanel({
  analysisId,
  collapsible = false,
}: {
  analysisId: string
  collapsible?: boolean
}) {
  const { data, isPending, error, refetch } = useQuery({
    queryKey: ['attribution', analysisId],
    queryFn: () => api.attribution.get(analysisId),
  })
  if (isPending) return <LoadingBlock rows={3} label="Loading attribution" />
  if (error) return <ErrorState message="Failed to load attribution" onRetry={refetch} />
  return (
    <Panel
      eyebrow="Attribution"
      title="Family and campaign attribution"
      note={`Family: ${statusLabel(data?.family?.status)} · Campaign: ${statusLabel(data?.campaign?.status)}`}
      collapsible={collapsible}
      defaultOpen={!collapsible}
      actions={<ShieldQuestion className="size-4 text-ink-3" />}
    >
      <div className="space-y-4">
        <p className="text-xs text-ink-3">Deterministic, evidence-based. Candidate/Inconclusive/Unknown are not confirmed identities. Confidence is explainable ordering, not calibrated probability.</p>
        <div className="grid gap-3 md:grid-cols-2">
          <div><div className="mb-1 text-[12px] font-mono uppercase text-ink-3">Family</div><AttributionRecordCard record={data?.family ?? null} analysisId={analysisId} /></div>
          <div><div className="mb-1 text-[12px] font-mono uppercase text-ink-3">Campaign</div><AttributionRecordCard record={data?.campaign ?? null} analysisId={analysisId} /></div>
        </div>
        {data?.reviews?.length ? (
          <div className="text-[12px] text-ink-3">Review history: {data.reviews.slice(0,3).map(r => `${r.decision} by ${r.reviewer}`).join(' · ')}</div>
        ) : <div className="text-[12px] text-ink-3">No analyst reviews yet.</div>}
      </div>
    </Panel>
  )
}


function RescanHistory({
  analysisId,
  collapsible = false,
}: {
  analysisId: string
  collapsible?: boolean
}) {
  const { data, isPending, error, refetch } = useQuery({
    queryKey: ['rescans', analysisId],
    queryFn: () => api.rescan.analysisHistory(analysisId),
  })
  return (
    <Panel
      eyebrow="Retro-Hunt"
      title="Rescan history"
      note={
        data
          ? data.items.length === 0
            ? 'none recorded · immutable'
            : `${data.items.length} record${data.items.length === 1 ? '' : 's'} · immutable`
          : undefined
      }
      collapsible={collapsible}
      defaultOpen={!collapsible}
      actions={<span className="mg-eyebrow">Immutable</span>}
    >
      {isPending ? <LoadingBlock rows={3} label="Loading rescan history" /> : null}
      {error ? <ErrorState message="Failed to load rescan history" onRetry={refetch} /> : null}
      {data && data.items.length === 0 ? <div className="text-sm text-ink-3">No rescan records for this analysis.</div> : null}
      {data && data.items.length > 0 ? (
        <Table>
          <TableHeader><TableRow><TableHead>When</TableHead><TableHead>Status</TableHead><TableHead>Change</TableHead><TableHead>Verdict</TableHead><TableHead>Risk</TableHead></TableRow></TableHeader>
          <TableBody>
            {data.items.map((r) => (
              <TableRow key={r.id}>
                <TableCell className="font-mono text-[12px]">{r.completed_at || r.created_at || "—"}</TableCell>
                <TableCell className="font-mono text-[12px]">{r.status}</TableCell>
                <TableCell className="font-mono text-[12px]">{r.change_classification}</TableCell>
                <TableCell className="font-mono text-[12px]">{`${r.original_verdict ? verdictLabel(r.original_verdict) : "?"} -> ${r.rescan_verdict ? verdictLabel(r.rescan_verdict) : "?"}`}</TableCell>
                <TableCell className="font-mono text-[12px]">{`${r.original_risk_score ?? "?"} -> ${r.rescan_risk_score ?? "?"}`}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      ) : null}
    </Panel>
  )
}
function RelatedSamples({
  sampleSha256,
  collapsible = false,
}: {
  sampleSha256: string
  collapsible?: boolean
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
      <Panel
        eyebrow="Related Samples"
        title="No similar samples found"
        note="no shared fingerprints"
        collapsible={collapsible}
        defaultOpen={!collapsible}
      >
        No other analyses share fingerprints with this sample.
      </Panel>
    )
  }

  return (
    <Panel
      eyebrow="Related Samples"
      title="Similar samples"
      note={`${matches.length} similar sample${matches.length === 1 ? '' : 's'}`}
      collapsible={collapsible}
      defaultOpen={!collapsible}
    >
      <div className="space-y-3">
        {matches.length > 0 ? matches.slice(0, 8).map((m) => (
              <div key={m.sample_sha256} className="flex items-center justify-between py-2 border-b border-surface-1 last:border-0">
                <div>
                  <div className="font-mono text-[12px] text-ink-2 truncate" title={m.sha256 ?? ''}>
                    {m.sha256?.slice(0, 16)}…
                  </div>
                  <div className="text-[12px] text-text-subtle">
                    {m.file_type?.toUpperCase()}{m.file_subtype ? ` · ${m.file_subtype}` : ''}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <Link
                    to={`/dashboard/analysis/${encodeURIComponent(m.analysis_id || '')}`}
                    className="text-xs text-brand-600 hover:text-brand-800 underline"
                  >
                    View analysis
                  </Link>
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

/** The evidence for one finding, opened beside the page it is cited from. */
function EvidenceDrawer({
  analysisId,
  finding,
  onClose,
}: {
  analysisId: string
  finding: RiskFinding | null
  onClose: () => void
}) {
  const query = useQuery({
    queryKey: ['finding-evidence', analysisId, finding?.finding_id],
    queryFn: () => api.findingEvidence(analysisId, finding?.finding_id ?? ''),
    enabled: Boolean(finding),
  })
  const record = query.data

  return (
    <Drawer
      open={Boolean(finding)}
      title={finding?.factor_name ?? 'Evidence'}
      eyebrow="Risk evidence"
      onClose={onClose}
    >
      {finding && (
        <>
          <div className="flex flex-wrap items-center gap-3">
            <RiskBadge level={finding.severity} />
            <span className="mg-num text-[16px] text-ink">{signed(finding.contribution)}</span>
            <span className="text-[12px] text-ink-3">contribution to the risk score</span>
          </div>
          <p className="mt-3 text-[14px] leading-relaxed text-ink-2">{finding.description}</p>
          <dl className="mt-4 border-t border-line pt-4">
            <div className="flex items-baseline justify-between gap-4 py-1">
              <dt className="text-[12px] uppercase tracking-wide text-ink-3">Category</dt>
              <dd className="text-[14px] text-ink">{finding.category}</dd>
            </div>
            <div className="flex items-baseline justify-between gap-4 py-1">
              <dt className="text-[12px] uppercase tracking-wide text-ink-3">Evidence state</dt>
              <dd className="text-[14px] text-ink">{finding.evidence}</dd>
            </div>
            {record && (
              <div className="flex items-baseline justify-between gap-4 py-1">
                <dt className="text-[12px] uppercase tracking-wide text-ink-3">Score change</dt>
                <dd className="mg-num text-[14px] text-ink">
                  {record.score_before != null && record.score_after != null
                    ? `${record.score_before.toFixed(1)} → ${record.score_after.toFixed(1)}`
                    : 'Not recorded'}
                </dd>
              </div>
            )}
          </dl>

          {query.isPending && <p className="mt-4 text-[14px] text-ink-3">Loading recorded evidence…</p>}
          {query.error && <ErrorState message="The recorded evidence for this finding could not be loaded." onRetry={() => void query.refetch()} />}
          {record && record.evidence.length > 0 && (
            <div className="mt-5">
              <div className="mg-eyebrow mb-2">Recorded evidence</div>
              <ul className="space-y-3">
                {record.evidence.map((item) => (
                  <li key={item.evidence_id} className="rounded border border-line bg-surface-2 p-3">
                    <div className="flex items-baseline justify-between gap-3">
                      <span className="text-[14px] font-semibold text-ink">{item.label}</span>
                      <span className="mg-mono text-ink-3">{item.kind}</span>
                    </div>
                    <div className="mg-mono mt-1 text-ink-3">{item.source}</div>
                    <pre className="mt-2 overflow-x-auto text-[12px] text-ink-2">
                      {JSON.stringify(item.fields, null, 2)}
                    </pre>
                    {item.limitations && <p className="mt-2 text-[12px] text-ink-3">{item.limitations}</p>}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {record && record.evidence.length === 0 && (
            <p className="mt-5 text-[14px] text-ink-3">
              {record.unavailable_reason ?? 'No evidence items were recorded for this finding.'}
            </p>
          )}
          {record && record.limitations.length > 0 && (
            <div className="mt-5">
              <div className="mg-eyebrow mb-2">Limitations</div>
              <ul className="list-disc space-y-1 pl-5 text-[14px] text-ink-2">
                {record.limitations.map((line) => <li key={line}>{line}</li>)}
              </ul>
            </div>
          )}
          <Link
            to={`/dashboard/analysis/${encodeURIComponent(analysisId)}/findings/${encodeURIComponent(finding.finding_id)}`}
            className="mg-btn mg-btn-outline mg-btn-sm mt-6 inline-flex"
          >
            Open the full evidence record
          </Link>
        </>
      )}
    </Drawer>
  )
}

function AnalysisDetailContent() {
  const { id } = useParams<{ id: string }>()
  const [inspect, setInspect] = useState<RiskFinding | null>(null)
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

  const sections = (result.evidence as { sections?: Record<string, unknown> } | null)?.sections ?? {}
  const evidenceCount =
    Object.keys(sections).length +
    (result.authenticode ? 1 : 0) +
    (workspace.security_intelligence ? 1 : 0)
  const core = result.completion?.core_analysis
  const coverageState = core?.status === 'complete'
    ? 'Complete'
    : core?.status === 'partial'
      ? 'Partial'
      : result.completion?.analysis_complete
        ? 'Complete'
        : 'Incomplete'
  const modelState = workspace.ml_declined
    ? 'Declined'
    : result.is_scored
      ? 'Scored'
      : 'Not scored'

  return (
    <div>
      <PageHeader
        eyebrow="Investigation"
        title={result.file_name}
        lede={`${result.file_type.toUpperCase()} file analysed on this instance.`}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <a href={downloadUrl} download className="mg-btn mg-btn-outline mg-btn-sm" aria-label={`Download report for ${result.file_name ?? analysisId}`}>
              <Download className="size-3.5" aria-hidden="true" />
              Report
            </a>
            {pivotIndicator && (
              <a
                href={`/dashboard/threat-intel?indicator_type=${encodeURIComponent(pivotIndicator.type)}&value=${encodeURIComponent(pivotIndicator.value)}`}
                className="mg-btn mg-btn-outline mg-btn-sm"
                aria-label={`Explore related indicators for ${pivotIndicator.value}`}
              >
                <Network className="size-3.5" aria-hidden="true" />
                Related indicators
              </a>
            )}
          </div>
        }
      />

      <VerdictHero workspace={workspace} />

      <div className="mt-6">
        <TabWorkspace
          tabs={[
            {
              id: 'findings',
              label: 'Findings',
              count: result.breakdown.length,
              content: (
                <div className="space-y-4">
                  <StaticFindings
                    breakdown={result.breakdown}
                    scored={result.is_scored}
                    status={result.static_analysis_status}
                    label={result.static_analysis_label}
                    reason={result.static_analysis_reason}
                    analysisId={analysisId}
                    onInspect={setInspect}
                  />
                  <MlExplanationEntry workspace={workspace} />
                </div>
              ),
            },
            {
              id: 'coverage',
              label: 'Coverage',
              state: coverageState,
              content: <AnalysisCoveragePanel workspace={workspace} optionalCollapsible />,
            },
            {
              id: 'evidence',
              label: 'Evidence',
              count: evidenceCount,
              content: (
                <div className="space-y-4">
                  <IdentityPanel result={result} peSubtypeLabel={workspace.pe_subtype_label} />
                  {result.file_type === 'pe' ? (
                    <AuthenticodePanel record={result.authenticode ?? null} />
                  ) : null}
                  <StructuralValidationPanel evidence={result.evidence} collapsible />
                  <ApkEvidencePanel evidence={result.evidence} fileType={result.file_type} collapsible />
                  <ExtractionObservationsPanel
                    evidence={result.evidence}
                    skip={result.file_type === 'apk' ? APK_OBSERVATION_KEYS : []}
                    collapsible
                  />
                  <MacroEvidencePanel result={result} collapsible />
                  <EvidenceDisclosure title="Security intelligence" eyebrow="Threat intel" integration="Security intelligence" record={workspace.security_intelligence} />
                  <EvidenceDisclosure title="Decision trace" eyebrow="Model reasoning" integration="Decision trace" record={result.decision_trace} />
                  <EvidenceDisclosure title="Consistency report" eyebrow="Cross-checks" integration="Consistency report" record={result.consistency_report} />
                </div>
              ),
            },
            {
              id: 'model',
              label: 'Model',
              state: modelState,
              content: (
                <div className="space-y-4">
                  <MlStatusPanel workspace={workspace} />
                  <ExplanationPanel
                    state={workspace.explanation_state}
                    local={workspace.local_explanation}
                    analysisId={analysisId}
                    collapsible
                  />
                  <TopFeatures features={workspace.top_features} collapsible />
                  <FeatureDiagnosticsPanel diagnostics={result.feature_diagnostics} collapsible />
                  <FormatCapabilityPanel
                    capability={workspace.evidence_capability}
                    fileName={result.file_name}
                    collapsible
                  />
                </div>
              ),
            },
            {
              id: 'records',
              label: 'Records',
              content: (
                <div className="space-y-4">
                  <AttributionPanel analysisId={analysisId} collapsible />
                  <RescanHistory analysisId={analysisId} collapsible />
                  <RelatedSamples sampleSha256={result.sha256} collapsible />
                  <AnalysisLimitationsPanel workspace={workspace} />
                </div>
              ),
            },
          ]}
        />
      </div>

      <EvidenceDrawer analysisId={analysisId} finding={inspect} onClose={() => setInspect(null)} />
    </div>
  )
}

export default function AnalysisDetail() {
  return <AnalysisDetailContent />
}
