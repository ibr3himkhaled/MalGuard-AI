import type { ReactNode } from 'react'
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

/**
 * Language facts stay separate: the file's own content language, interpeters it
 * verifiably invokes, and the language of decoded text that was usable. The
 * stored deobfuscation value is a decoder-table selection, so when it differs
 * from the primary language it is labelled as such instead of being shown as
 * the file's language.
 */
function languageItems(
  result: AnalysisResult,
): Array<{ label: string; value: ReactNode; mono?: boolean }> {
  const meta = result.language_metadata
  if (!meta) return []
  const embedded = meta.embedded_interpreters
  const deob = meta.deobfuscation_detected_language
  const derived = meta.primary_language_source === 'legacy_ml_routing_metadata'
  return [
    {
      label: 'Language',
      value: (
        <span className="mg-mono" title={meta.primary_language_source}>
          {meta.primary_language ?? 'not recorded'}
          {derived ? ' (derived from stored routing metadata)' : ''}
        </span>
      ),
    },
    ...(embedded === null
      ? [{ label: 'Embedded interpreter', value: <span className="mg-mono">not recorded</span> }]
      : embedded.length > 0
        ? [{ label: 'Embedded interpreter', value: <span className="mg-mono">{embedded.join(', ')}</span> }]
        : []),
    ...(meta.decoded_content_language
      ? [
          {
            label: 'Decoded content',
            value: <span className="mg-mono">{meta.decoded_content_language}</span>,
          },
        ]
      : []),
    ...(deob && deob !== meta.primary_language
      ? [
          {
            label: 'Deobfuscation language',
            value: (
              <span className="mg-mono" title={meta.deobfuscation_detected_language_meaning ?? ''}>
                {deob} (decoder selection, not the file language)
              </span>
            ),
          },
        ]
      : []),
  ]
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
          ...languageItems(result),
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
