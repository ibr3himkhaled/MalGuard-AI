import type { AnalysisWorkspace } from '@/lib/types'
import { DefinitionList, Panel, StatusBadge } from '@/components/common'
import { formatPercent } from '@/lib/utils'
import { enforcementSummary, fallbackSummary } from '@/lib/mlDashboard'

type Tone = 'neutral' | 'success' | 'warning' | 'high' | 'critical' | 'info'

export function MlStatusPanel({ workspace }: { workspace: AnalysisWorkspace }) {
  const { result, ml_declined, not_validated_message, capability_label } = workspace
  const hasModel = Boolean(result.model_name)
  const candidate = hasModel ? `${result.model_name} v${result.model_version}` : '—'
  const fallback = fallbackSummary(result)

  let statusText: string
  let statusTone: Tone = 'neutral'
  let detail: string | null = null

  if (result.ml_error) {
    statusText = 'Inference error'
    statusTone = 'critical'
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
    result.file_type === 'pe' && workspace.pe_subtype_label
      ? `, subtype ${workspace.pe_subtype_label}`
      : ''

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
          {
            label: 'Capability',
            value: <span className="text-[12px] text-foreground">{capability_label}</span>,
          },
          {
            label: 'Enforcement',
            value: <span className="text-[12px] text-foreground">{enforcementSummary(result)}</span>,
          },
          {
            label: 'Confidence',
            value: <span className="mg-mono">{formatPercent(result.ml_confidence)}</span>,
          },
        ]}
      />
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
