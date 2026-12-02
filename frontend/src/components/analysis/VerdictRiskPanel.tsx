import type { AnalysisResult } from '@/lib/types'
import { DefinitionList, Panel, StatusBadge, verdictLabel, verdictTone } from '@/components/common'
import { formatValue } from '@/lib/utils'

export function VerdictRiskPanel({ result }: { result: AnalysisResult }) {
  const scored = result.is_scored
  return (
    <Panel title="Verdict & risk" eyebrow="Detection outcome">
      <DefinitionList
        items={[
          {
            label: 'Verdict',
            value: (
              <span className="inline-flex items-center gap-1.5">
                <StatusBadge tone={verdictTone(result.verdict)}>
                  {verdictLabel(result.verdict)}
                </StatusBadge>
              </span>
            ),
          },
          {
            label: 'Risk score',
            value: scored ? (
              <span className="mg-mono">{formatValue(result.risk_score)}</span>
            ) : (
              '—'
            ),
          },
          {
            label: 'Risk level',
            value: (
              <StatusBadge tone={result.risk_level === 'critical' ? 'critical' : result.risk_level === 'high' ? 'high' : result.risk_level === 'medium' ? 'warning' : 'success'}>
                {result.risk_level.charAt(0).toUpperCase() + result.risk_level.slice(1)}
              </StatusBadge>
            ),
          },
          {
            label: 'Score basis',
            value: <span className="text-[12px] text-text-subtle">{result.risk_score_basis}</span>,
          },
          ...(result.verdict_reason
            ? [
                {
                  label: 'Verdict reason',
                  value: (
                    <span className="text-[12px] text-text-subtle">{result.verdict_reason}</span>
                  ),
                },
              ]
            : []),
        ]}
      />
    </Panel>
  )
}
