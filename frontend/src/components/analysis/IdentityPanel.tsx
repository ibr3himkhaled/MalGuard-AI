import type { AnalysisResult } from '@/lib/types'
import { CopyButton, DefinitionList, Panel } from '@/components/common'
import { formatBytes } from '@/lib/utils'

function HashCell({ value }: { value: string }) {
  return (
    <div className="flex flex-wrap items-center gap-2">
      <span
        className="min-w-0 truncate font-mono text-[12px] tracking-tight text-foreground"
        title={value}
      >
        {value.slice(0, 16)}…
      </span>
      <CopyButton value={value} label="Copy SHA-256" />
    </div>
  )
}

export function IdentityPanel({
  result,
  peSubtypeLabel,
}: {
  result: AnalysisResult
  peSubtypeLabel: string | null
}) {
  return (
    <Panel
      title="Identity"
      eyebrow="File"
      note="Hashes and IDs are monospace, truncated without wrapping, and copyable."
    >
      <DefinitionList
        items={[
          {
            label: 'Name',
            value: (
              <span className="font-medium text-foreground" title={result.file_name}>
                {result.file_name}
              </span>
            ),
          },
          {
            label: 'Type',
            value: <span className="mg-mono uppercase">{result.file_type}</span>,
          },
          {
            label: 'PE subtype',
            value: result.file_type === 'pe' ? (
              <span className="mg-mono">{peSubtypeLabel ?? '—'}</span>
            ) : (
              '—'
            ),
          },
          {
            label: 'Size',
            value: <span className="mg-mono">{formatBytes(result.file_size)}</span>,
          },
          {
            label: 'SHA-256',
            value: <HashCell value={result.sha256} />,
          },
          {
            label: 'Status',
            value: <span className="mg-mono">{result.status}</span>,
          },
          {
            label: 'Analysed',
            value: (
              <span className="mg-mono" title={result.created_at ?? ''}>
                {result.created_at ? result.created_at.slice(0, 16) : '—'}
              </span>
            ),
          },
        ]}
      />
    </Panel>
  )
}
