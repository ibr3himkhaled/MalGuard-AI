import { DefinitionList, Panel } from '@/components/common'

function text(value: unknown): string {
  if (value === null || value === undefined) return '—'
  if (typeof value === 'string') return value
  return String(value)
}

/**
 * What the pipeline can observe for this file's extension, from the static
 * capability matrix. It describes the format, not the analysis: what was
 * actually recorded is stated by the evidence panels, not here.
 */
export function FormatCapabilityPanel({
  capability,
  fileName,
  collapsible = false,
}: {
  capability: Record<string, unknown> | null
  fileName?: string | null
  collapsible?: boolean
}) {
  if (!capability) {
    return (
      <Panel
        title="Format capability"
        eyebrow="Capability matrix"
        note={fileName ? `no capability row for ${fileName}` : 'no capability row'}
        collapsible={collapsible}
        defaultOpen={!collapsible}
      >
        <p className="text-[12px] text-text-subtle">
          No capability row is recorded for this extension
          {fileName ? ` (${fileName})` : ''}. The explorer does not assume an
          analyzer or a model route for a format the matrix does not cover.
        </p>
      </Panel>
    )
  }
  return (
    <Panel
      title="Format capability"
      eyebrow="Capability matrix"
      note={`${text(capability.extension)} · ${text(capability.family)} · parser ${text(capability.parser)}`}
      collapsible={collapsible}
      defaultOpen={!collapsible}
    >
      <DefinitionList
        items={[
          { label: 'Extension', value: text(capability.extension), mono: true },
          { label: 'Family', value: text(capability.family) },
          { label: 'Recognition', value: text(capability.recognition) },
          { label: 'Analyzer', value: text(capability.analyzer), mono: true },
          { label: 'Parser', value: text(capability.parser) },
          {
            label: 'Evidence',
            value: Array.isArray(capability.evidence)
              ? capability.evidence.map(text).join(', ')
              : text(capability.evidence),
          },
          { label: 'ML availability', value: text(capability.ml_availability) },
          { label: 'ML selection', value: text(capability.ml_selection) },
          { label: 'ML enforcement', value: text(capability.ml_enforcement) },
        ]}
      />
    </Panel>
  )
}
