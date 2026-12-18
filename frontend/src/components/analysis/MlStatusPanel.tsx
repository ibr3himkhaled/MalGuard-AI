import type { AnalysisWorkspace } from '@/lib/types'
import { Link } from 'react-router-dom'
import { DefinitionList, Panel, StatusBadge } from '@/components/common'
import { formatPercent } from '@/lib/utils'
import { enforcementSummary, fallbackSummary } from '@/lib/mlDashboard'
import { isLanguageRefusal, mlStatusView } from '@/lib/mlStatus'

function capitalise(value: string | null): string {
  if (!value) return 'Not available'
  return value.charAt(0).toUpperCase() + value.slice(1)
}

function enforcementModeLabel(value: string | null): string {
  if (!value) return 'Not recorded'
  if (value === 'report_only') return 'Report-only'
  if (value === 'full_enforcement') return 'Full enforcement'
  return value.replace(/_/g, ' ')
}

/**
 * The verdict-facing facts only. The executed and selected candidates, the
 * capability, the calibration and the feature diagnostics are provenance and
 * live in their own panels; repeating them here is what made the page state
 * the same decision three times. Every advisory marker stays: the report-only
 * warning, the declined-model notices, the fallback disclosure and the link to
 * the per-prediction explanation.
 */
export function MlStatusPanel({ workspace }: { workspace: AnalysisWorkspace }) {
  const { result, ml_declined, not_validated_message } = workspace
  const hasModel = Boolean(result.model_name)
  const fallback = fallbackSummary(result)
  const mlStatus = mlStatusView({
    status: result.ml_inference_status,
    error: result.ml_error,
    hasModel,
    declined: ml_declined,
  })
  const { label: statusText, tone: statusTone, detail } = mlStatus

  const detected =
    result.file_type === 'pe' && (result.pe_subtype_label ?? workspace.pe_subtype_label)
      ? `, subtype ${result.pe_subtype_label ?? workspace.pe_subtype_label}`
      : ''

  return (
    <Panel title="ML status" eyebrow="Model" note={enforcementSummary(result)}>
      <DefinitionList
        items={[
          {
            label: 'ML status',
            value: (
              <div>
                <StatusBadge tone={statusTone}>{statusText}</StatusBadge>
                {detail && <p className="mt-1 text-[12px] text-text-subtle">{detail}</p>}
              </div>
            ),
          },
          {
            label: 'Prediction',
            value: <span className="mg-mono">{capitalise(result.ml_predicted_class)}</span>,
          },
          {
            label: 'Prediction status',
            value: <span className="mg-mono">{capitalise(result.ml_prediction_status)}</span>,
          },
          {
            label: 'Malicious-class score',
            value: (
              <span className="mg-mono" title={result.ml_confidence_semantics ?? undefined}>
                {formatPercent(result.ml_confidence)}
              </span>
            ),
          },
          {
            label: 'Configured mode',
            value: (
              <span className="mg-mono">
                {enforcementModeLabel(result.ml_configured_enforcement_mode)}
              </span>
            ),
          },
          {
            label: 'Effective mode',
            value: (
              <span className="mg-mono">
                {enforcementModeLabel(result.ml_effective_enforcement_mode)}
              </span>
            ),
          },
          ...(result.ml_threshold != null
            ? [
                {
                  label: 'Decision threshold',
                  value: (
                    <span className="mg-mono">
                      {formatPercent(result.ml_threshold)}
                      {result.ml_threshold_source ? ` (${result.ml_threshold_source})` : ''}
                    </span>
                  ),
                },
              ]
            : []),
        ]}
      />
      {result.ml_enforcement_eligible === false && result.ml_enforcement_reason && (
        <p className="mt-3 rounded-md border border-warning/30 bg-warning/10 p-3 text-[12px] text-warning">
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
      {ml_declined && isLanguageRefusal(result.ml_inference_status) && (
        <p className="mt-3 rounded-md border border-warning/30 bg-warning/10 p-3 text-[12px] text-warning">
          The selected model is validated for PowerShell only; no model was run for this
          script language. Static analysis and risk scoring are unaffected.
        </p>
      )}
      {ml_declined &&
        (result.ml_inference_status == null ||
          result.ml_inference_status === 'withheld') && (
        <p className="mt-3 rounded-md border border-warning/30 bg-warning/10 p-3 text-[12px] text-warning">
          {not_validated_message} Detected: {result.file_type.toUpperCase()}{detected}.
        </p>
      )}
    </Panel>
  )
}
