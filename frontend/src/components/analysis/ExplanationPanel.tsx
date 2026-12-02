import { DefinitionList, Panel, StatusBadge } from '@/components/common'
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

type LocalExplanation = {
  base_value: number
  total_contribution: number
  reference_output: number
  additivity_error: number
  method: string
  unit: string
  baseline?: string
  verified: boolean
  omitted: number
  contributions: Array<{ feature?: string; contribution?: number }>
  reason?: string | null
}

function signed(value: number | null | undefined) {
  const number = value ?? 0
  return `${number >= 0 ? '+' : ''}${number.toFixed(4)}`
}

export function ExplanationPanel({
  state,
  local,
}: {
  state: ExplanationState
  local: LocalExplanation | null
}) {
  const isLocal = state.state === 'local'
  const isGlobal = state.state === 'global'

  return (
    <Panel title="Explanation state" eyebrow="Model explainability">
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
                label: 'Method',
                value: <span className="mg-mono">{local.method}</span>,
              },
              {
                label: 'Unit',
                value: <span className="mg-mono">{local.unit}</span>,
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
          <p className="mt-3 text-[11px] leading-relaxed text-text-subtle">
            Base value {local.base_value.toFixed(4)} plus{' '}
            {local.total_contribution.toFixed(4)} from all features equals{' '}
            {local.reference_output.toFixed(4)}, the model's own output for this file
            (additivity verified, error {local.additivity_error.toExponential(2)}).{' '}
            {local.omitted > 0
              ? `${local.omitted} further contributing feature(s) are not listed individually.`
              : ''}
          </p>
          {local.contributions.length > 0 && (
            <div className="mt-4">
              <div className="mg-table-wrap">
                <Table>
                  <TableCaption>Signed contributions that reconstruct this prediction</TableCaption>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Feature</TableHead>
                      <TableHead className="text-right w-24">Contribution</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {local.contributions.map((contribution, index) => (
                      <TableRow key={index}>
                        <TableCell>
                          <span className="mg-mono" title={contribution.feature ?? ''}>
                            {contribution.feature ?? '—'}
                          </span>
                        </TableCell>
                        <TableCell className="mg-mono text-right">
                          <span
                            className={
                              (contribution.contribution ?? 0) >= 0
                                ? 'text-high'
                                : 'text-success'
                            }
                          >
                            {signed(contribution.contribution)}
                          </span>
                        </TableCell>
                      </TableRow>
                    ))}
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
