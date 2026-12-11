"use client"

import { Link, useParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import type { FindingEvidenceItem } from '@/lib/types'
import {
  DefinitionList,
  ErrorState,
  LoadingBlock,
  PageHeader,
  Panel,
  StatusBadge,
  toneForRisk,
} from '@/components/common'
import { PanelReveal, Stagger } from '@/components/motion/Primitives'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'

function text(value: unknown): string {
  if (value === null || value === undefined) return '—'
  if (typeof value === 'string') return value
  return String(value)
}

function signed(value: number): string {
  return `${value >= 0 ? '+' : ''}${value.toFixed(1)}`
}

function FieldValue({ fields }: { fields: Record<string, unknown> }) {
  if ('value' in fields) return <span className="mg-mono text-[11px]">{text(fields.value)}</span>
  if (Array.isArray(fields.sample)) {
    return (
      <div className="space-y-1">
        <div className="mg-mono text-[11px] text-ink-2">count: {text(fields.count)}</div>
        <ul className="space-y-0.5 text-[11px] text-ink-2">
          {fields.sample.map((entry, index) => (
            <li key={index} className="mg-mono break-all">
              {typeof entry === 'object' && entry !== null
                ? JSON.stringify(entry)
                : text(entry)}
            </li>
          ))}
        </ul>
      </div>
    )
  }
  return (
    <dl className="space-y-0.5 text-[11px]">
      {Object.entries(fields).map(([key, value]) => (
        <div key={key} className="flex gap-2">
          <dt className="mg-mono shrink-0 text-ink-3">{key}</dt>
          <dd className="mg-mono break-all text-ink-2">
            {typeof value === 'object' && value !== null ? JSON.stringify(value) : text(value)}
          </dd>
        </div>
      ))}
    </dl>
  )
}

function EvidenceTable({ items }: { items: FindingEvidenceItem[] }) {
  return (
    <div className="mg-table-wrap">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Observation</TableHead>
            <TableHead className="w-36">Source</TableHead>
            <TableHead>Recorded value</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {items.map((item) => (
            <TableRow key={item.evidence_id}>
              <TableCell>
                <div className="mg-mono text-[11px] text-ink">{item.label}</div>
                <div className="font-mono text-[10px] text-ink-3">{item.kind}</div>
                {item.limitations && (
                  <p className="mt-1 text-[10.5px] text-text-subtle">{item.limitations}</p>
                )}
              </TableCell>
              <TableCell>
                <div className="mg-mono text-[10.5px] text-ink-2">{item.source}</div>
                {item.feature && (
                  <div className="font-mono text-[10px] text-ink-3">{item.feature}</div>
                )}
              </TableCell>
              <TableCell>
                <FieldValue fields={item.fields} />
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  )
}

function CapabilityPanel({ capability }: { capability: Record<string, unknown> }) {
  return (
    <Panel title="Format capability" eyebrow="Capability matrix" note={text(capability.evidence_note)}>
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

export default function FindingEvidencePage() {
  const { id = '', findingId = '' } = useParams<{ id: string; findingId: string }>()
  const query = useQuery({
    queryKey: ['finding-evidence', id, findingId],
    queryFn: () => api.findingEvidence(id, findingId),
  })

  if (query.error) {
    const message = query.error instanceof Error ? query.error.message : String(query.error)
    return <ErrorState message={message} onRetry={() => void query.refetch()} />
  }
  if (query.isPending || !query.data) return <LoadingBlock rows={4} label="Loading finding evidence" />

  const data = query.data
  const backTo = `/dashboard/analysis/${encodeURIComponent(id)}`

  return (
    <Stagger>
      <PageHeader
        index="↳"
        eyebrow="Risk evidence"
        title={data.factor_name}
        lede={data.description || `Finding ${data.finding_id} in analysis ${id}`}
        actions={
          <Link to={backTo} className="mg-btn mg-btn-outline mg-btn-sm">
            Back to analysis
          </Link>
        }
      />

      <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="space-y-4 lg:col-span-4">
          <PanelReveal>
            <Panel title="Scoring" eyebrow="Contribution">
              <DefinitionList
                items={[
                  { label: 'Contribution', value: signed(data.contribution), mono: true },
                  {
                    label: 'Running score',
                    value:
                      data.score_before === null || data.score_after === null
                        ? 'not recorded'
                        : `${data.score_before.toFixed(1)} → ${data.score_after.toFixed(1)}`,
                    mono: true,
                  },
                  { label: 'Severity', value: <StatusBadge tone={toneForRisk(data.severity)}>{data.severity}</StatusBadge> },
                  { label: 'Category', value: data.category, mono: true },
                  { label: 'Claim', value: data.evidence_kind, mono: true },
                  { label: 'Score basis', value: data.score_basis },
                ]}
              />
            </Panel>
          </PanelReveal>

          <PanelReveal>
            <Panel title="Provenance" eyebrow="Where this came from">
              {Object.keys(data.provenance).length > 0 ? (
                <DefinitionList
                  items={Object.entries(data.provenance).map(([label, value]) => ({
                    label,
                    value: text(value),
                    mono: true,
                  }))}
                />
              ) : (
                <p className="text-[12px] text-text-subtle">No provenance was recorded for this finding.</p>
              )}
            </Panel>
          </PanelReveal>

          {data.capability && (
            <PanelReveal>
              <CapabilityPanel capability={data.capability} />
            </PanelReveal>
          )}
        </div>

        <div className="space-y-4 lg:col-span-8">
          <PanelReveal>
            <Panel
              title="Evidence items"
              eyebrow="Recorded at scoring time"
              note={
                data.recorded
                  ? `${data.evidence.length} observation(s) captured from this analysis's analyzer output.`
                  : undefined
              }
            >
              {data.recorded && data.evidence.length > 0 ? (
                <EvidenceTable items={data.evidence} />
              ) : (
                <p className="text-[12px] text-text-subtle">
                  {data.unavailable_reason ??
                    'No supporting observation was recorded for this finding.'}
                </p>
              )}
            </Panel>
          </PanelReveal>

          <PanelReveal>
            <Panel title="Limitations" eyebrow="What this cannot tell you">
              {data.limitations.length > 0 ? (
                <ul className="list-disc space-y-1.5 pl-5 text-[12px] text-ink-2">
                  {data.limitations.map((limitation) => (
                    <li key={limitation}>{limitation}</li>
                  ))}
                </ul>
              ) : (
                <p className="text-[12px] text-text-subtle">No limitation note was recorded.</p>
              )}
            </Panel>
          </PanelReveal>
        </div>
      </div>
    </Stagger>
  )
}
