import { Link } from 'react-router-dom'
import { DefinitionList, Panel, StatusBadge } from '@/components/common'
import type { LocalExplanation } from '@/lib/types'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  TableCaption,
} from '@/components/ui/table'

type ExplanationState = {
  state: string
  available: boolean
  reason: string
  kind?: string
}

function signed(value: number | null | undefined) {
  const number = value ?? 0
  return `${number >= 0 ? '+' : ''}${number.toFixed(4)}`
}

function valueText(value: number | undefined): string {
  if (value === undefined) return 'Unavailable'
  if (Number.isInteger(value)) return String(value)
  return String(Number(value.toFixed(6)))
}

export function ExplanationPanel({
  state,
  local,
  analysisId,
  collapsible = false,
}: {
  state: ExplanationState
  local: LocalExplanation | null
  analysisId?: string
  collapsible?: boolean
}) {
  const isLocal = state.state === 'local'
  const isGlobal = state.state === 'global'
  const valuesByName = new Map(
    (local?.feature_values ?? []).map((row) => [row.feature, row.value]),
  )

  return (
    <Panel
      title="Explanation state"
      eyebrow="Model explainability"
      note={
        isLocal && local
          ? `local${local.verified ? ' · verified' : ' · unverified'} · ${local.contributions.length} contributions`
          : `${state.state} · model-internal`
      }
      collapsible={collapsible}
      defaultOpen={!collapsible}
    >
      <DefinitionList
        items={[
          {
            label: 'State',
            value: (
              <StatusBadge tone={state.state === 'unavailable' ? 'neutral' : 'info'}>
                {state.state}
              </StatusBadge>
            ),
          },
          {
            label: 'Reason',
            value: <span className="text-[12px] text-text-subtle">{state.reason}</span>,
          },
        ]}
      />

      {isLocal && local && local.verified && (
        <div className="mt-4 border-t border-border pt-4">
          <div className="mg-eyebrow mb-2">Per-prediction contributions</div>
          <DefinitionList
            items={[
              {
                label: 'Base value',
                value: <span className="mg-mono">{local.base_value.toFixed(4)}</span>,
              },
              {
                label: 'Total contribution',
                value: <span className="mg-mono">{signed(local.total_contribution)}</span>,
              },
              {
                label: 'Reference output',
                value: <span className="mg-mono">{local.reference_output.toFixed(4)}</span>,
              },
              {
                label: 'Additivity error',
                value: <span className="mg-mono">{local.additivity_error.toExponential(2)}</span>,
              },
              {
                label: 'Unit',
                value: <span className="mg-mono">{local.unit}</span>,
              },
              {
                label: 'Method',
                value: <span className="mg-mono">{local.method}</span>,
              },
              {
                label: 'Verified',
                value: <span className="mg-mono">{String(local.verified)}</span>,
              },
              {
                label: 'Omitted',
                value: <span className="mg-mono">{String(local.omitted)}</span>,
              },
            ]}
          />
          <p className="mt-3 text-[12px] leading-relaxed text-text-subtle">
            Base value {local.base_value.toFixed(4)} plus{' '}
            {local.total_contribution.toFixed(4)} from all features equals{' '}
            {local.reference_output.toFixed(4)}, the model's own output for this file
            (additivity verified, error {local.additivity_error.toExponential(2)}). These
            are {local.unit} contributions, not risk-score points.
          </p>
          {analysisId && (
            <Link
              to={`/dashboard/analysis/${encodeURIComponent(analysisId)}/model-explanation`}
              className="mg-btn mg-btn-outline mg-btn-sm mt-3 inline-flex"
              aria-label="Explore contributing features for this prediction"
            >
              Explore contributing features
            </Link>
          )}
          {local.contributions.length > 0 && (
            <div className="mt-4">
              <div className="mg-table-wrap">
                <Table>
                  <TableCaption>Signed contributions that reconstruct this prediction</TableCaption>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Feature</TableHead>
                      <TableHead className="text-right w-28">Input value</TableHead>
                      <TableHead className="text-right w-24">Contribution</TableHead>
                      <TableHead className="w-32">Direction</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {local.contributions.map((contribution, index) => {
                      const value = valuesByName.get(contribution.feature)
                      const positive = (contribution.contribution ?? 0) >= 0
                      return (
                        <TableRow key={contribution.feature ?? index}>
                          <TableCell>
                            <span className="mg-mono" title={contribution.feature ?? ''}>
                              {contribution.feature ?? '—'}
                            </span>
                          </TableCell>
                          <TableCell className="mg-mono text-right">
                            {valueText(value)}
                          </TableCell>
                          <TableCell className="mg-mono text-right">
                            <span className={positive ? 'text-high' : 'text-success'}>
                              {signed(contribution.contribution)}
                            </span>
                          </TableCell>
                          <TableCell className="text-[12px] text-text-subtle">
                            {positive ? 'Toward malicious' : 'Away from malicious'}
                          </TableCell>
                        </TableRow>
                      )
                    })}
                  </TableBody>
                </Table>
              </div>
            </div>
          )}
        </div>
      )}

      {isLocal && local && !local.verified && (
        <p className="mt-4 border-t border-border pt-4 text-[12px] text-text-subtle">
          A per-prediction explanation was produced, but its additivity check did not
          pass; no verified attribution is shown.
        </p>
      )}

      {isGlobal && !isLocal && (
        <p className="mt-3 text-[12px] text-text-subtle">
          Model-level importance only — these are not per-prediction contributions and do not
          explain this file.
        </p>
      )}
    </Panel>
  )
}
