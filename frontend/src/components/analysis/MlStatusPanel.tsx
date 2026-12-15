import type { AnalysisWorkspace } from '@/lib/types'
import { Link } from 'react-router-dom'
import { DefinitionList, Panel, StatusBadge } from '@/components/common'
import { formatPercent, isCalibratedStatus } from '@/lib/utils'
import { enforcementSummary, fallbackSummary } from '@/lib/mlDashboard'

type Tone = 'neutral' | 'success' | 'warning' | 'high' | 'critical' | 'info'

function capitalise(value: string | null): string {
  if (!value) return 'Not available'
  return value.charAt(0).toUpperCase() + value.slice(1)
}

function calibrationLabel(value: string | null): string {
  if (isCalibratedStatus(value)) return 'Calibrated'
  if (!value || value === 'not_recorded') return 'Not recorded'
  return capitalise(value)
}

function enforcementModeLabel(value: string | null): string {
  if (!value) return 'Not available'
  if (value === 'report_only') return 'Report-only'
  if (value === 'full_enforcement') return 'Enforced'
  return value.replace(/_/g, ' ')
}

function inputCount(diagnostics: Record<string, unknown> | null, key: string): string {
  const value = diagnostics?.[key]
  return typeof value === 'number' && Number.isFinite(value) ? String(value) : 'unknown'
}

function inputNumber(diagnostics: Record<string, unknown> | null, key: string): number | null {
  const value = diagnostics?.[key]
  return typeof value === 'number' && Number.isFinite(value) ? value : null
}

function inputNames(diagnostics: Record<string, unknown> | null, key: string): string {
  const value = diagnostics?.[key]
  return Array.isArray(value) ? value.map(String).join(', ') : ''
}

export function MlStatusPanel({ workspace }: { workspace: AnalysisWorkspace }) {
  const { result, ml_declined, not_validated_message, capability_label } = workspace
  const hasModel = Boolean(result.model_name)
  const diagnostics = result.feature_diagnostics
  const inputStatus =
    typeof diagnostics?.model_input_status === 'string' ? diagnostics.model_input_status : null
  const inputDetail = diagnostics
    ? [
        inputNumber(diagnostics, 'measured_count') !== null
          ? `${inputCount(diagnostics, 'measured_count')} of ${inputCount(diagnostics, 'expected_count')} measured`
          : `${inputCount(diagnostics, 'observed_count')} observed names`,
        `${inputCount(diagnostics, 'policy_filled_count')} policy-filled`,
        `${inputCount(diagnostics, 'unexpected_count')} unexpected`,
        `${inputCount(diagnostics, 'missing_required_count')} missing`,
      ].join(', ')
    : null
  const inputNamesTitle = [
    inputNames(diagnostics, 'policy_filled_names'),
    inputNames(diagnostics, 'unexpected_names'),
    inputNames(diagnostics, 'missing_required_names'),
  ]
    .filter(Boolean)
    .join(' | ')
  const candidate = hasModel ? `${result.model_name} v${result.model_version}` : '—'
  const fallback = fallbackSummary(result)

  let statusText: string
  let statusTone: Tone = 'neutral'
  let detail: string | null = null

  if (result.ml_error) {
    // An abstention because the input is outside the model's validated domain
    // is not an inference failure; label it as the deliberate abstention it is.
    const outOfDomain = /validated domain/i.test(result.ml_error)
    statusText = outOfDomain ? 'Out of validated domain' : 'Inference error'
    statusTone = outOfDomain ? 'warning' : 'critical'
    detail = result.ml_error
  } else if (ml_declined) {
    statusText = 'Declined'
    statusTone = 'warning'
  } else if (hasModel) {
    statusText = 'Scored'
    statusTone = 'info'
  } else {
    statusText = 'Not available'
  }

  const detected =
    result.file_type === 'pe' && (result.pe_subtype_label ?? workspace.pe_subtype_label)
      ? `, subtype ${result.pe_subtype_label ?? workspace.pe_subtype_label}`
      : ''
  const selected = result.ml_selected_model
    ? `${result.ml_selected_model}${result.ml_selected_version ? ` v${result.ml_selected_version}` : ''}`
    : 'Not recorded'

  return (
    <Panel title="ML status" eyebrow="Model">
      <DefinitionList
        items={[
          {
            label: 'ML status',
            value: (
              <div>
                <StatusBadge tone={statusTone}>{statusText}</StatusBadge>
                {detail && <p className="mt-1 text-[11px] text-text-subtle">{detail}</p>}
              </div>
            ),
          },
          {
            label: 'Executed candidate identity',
            value: <span className="mg-mono">{candidate}</span>,
          },
          ...(result.file_type === 'pe' || result.file_type === 'apk'
            ? [
                {
                  label: 'Selected candidate',
                  value: <span className="mg-mono">{selected}</span>,
                },
              ]
            : []),
          ...(result.ml_selection_status
            ? [
                {
                  label: 'Selection status',
                  value: (
                    <div>
                      <span className="text-[12px] text-foreground">{result.ml_selection_status}</span>
                      {result.ml_selection_reason && (
                        <p className="mt-1 text-[11px] text-text-subtle">{result.ml_selection_reason}</p>
                      )}
                    </div>
                  ),
                },
              ]
            : []),
          {
            label: 'Capability',
            value: <span className="text-[12px] text-foreground">{capability_label}</span>,
          },
          {
            label: 'Model Prediction',
            value: <span className="mg-mono">{capitalise(result.ml_predicted_class)}</span>,
          },
          {
            label: 'Prediction Status',
            value: <span className="mg-mono">{capitalise(result.ml_prediction_status)}</span>,
          },
          {
            label: 'Enforcement',
            value: <span className="text-[12px] text-foreground">{enforcementSummary(result)}</span>,
          },
          {
            label: 'Effective enforcement mode',
            value: (
              <span className="mg-mono">
                {enforcementModeLabel(result.ml_effective_enforcement_mode)}
              </span>
            ),
          },
          {
            label: 'Malicious-class Probability',
            value: (
              <span className="mg-mono" title={result.ml_confidence_semantics ?? undefined}>
                {formatPercent(result.ml_confidence)}
              </span>
            ),
          },
          {
            label: 'Probability meaning',
            value: (
              <span className="text-[11px] text-text-subtle">
                {result.ml_confidence_semantics ?? 'Which class this score refers to was not recorded.'}
              </span>
            ),
          },
          ...(result.ml_threshold != null
            ? [
                {
                  label: 'Decision Threshold',
                  value: (
                    <span className="mg-mono">
                      {formatPercent(result.ml_threshold)}
                      {result.ml_threshold_source ? ` (${result.ml_threshold_source})` : ''}
                    </span>
                  ),
                },
              ]
            : []),
          {
            label: 'Calibration',
            value: (
              <span className="mg-mono">{calibrationLabel(result.ml_calibration_status)}</span>
            ),
          },
          ...(inputStatus
            ? [
                {
                  label: 'Model input',
                  value: (
                    <span
                      className="text-[11px] text-text-subtle"
                      title={inputNamesTitle || undefined}
                    >
                      {inputStatus}: {inputDetail}
                    </span>
                  ),
                },
              ]
            : []),
        ]}
      />
      {result.ml_enforcement_eligible === false && result.ml_enforcement_reason && (
        <p className="mt-3 rounded-md border border-warning/30 bg-warning/10 p-3 text-[11px] text-warning">
          Advisory prediction: {result.ml_enforcement_reason}
        </p>
      )}
      {workspace.explanation_state.state === 'local' && (
        <Link
          to={`/dashboard/analysis/${encodeURIComponent(result.analysis_id)}/model-explanation`}
          className="mg-btn mg-btn-outline mg-btn-sm mt-3 inline-flex"
          aria-label="Explore contributing features for this prediction"
        >
          Explore contributing features
        </Link>
      )}
      {fallback && (
        <p className="mg-error mt-3" role="note">{fallback}</p>
      )}
      {ml_declined && (
        <p className="mt-3 rounded-md border border-warning/30 bg-warning/10 p-3 text-[11px] text-warning">
          {not_validated_message} Detected: {result.file_type.toUpperCase()}{detected}.
        </p>
      )}
    </Panel>
  )
}
