import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import type { AttributionList } from '@/lib/types'
import { Check } from 'lucide-react'
import { EmptyState, ErrorState, LoadingBlock, PageHeader, Panel } from '@/components/common'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'

type Item = AttributionList['items'][number]

function Verified({ item }: { item: Item }) {
  if (item.verified) {
    return (
      <span className="mg-state mg-state-solid">
        <Check size={12} strokeWidth={2.5} aria-hidden="true" />
        Verified
      </span>
    )
  }
  return <span className="mg-state mg-state-open">{item.status || 'Candidate'}</span>
}

function Records({
  title,
  note,
  nameLabel,
  data,
  isPending,
  error,
  refetch,
}: {
  title: string
  note: string
  nameLabel: string
  data?: AttributionList
  isPending: boolean
  error: unknown
  refetch: () => void
}) {
  const items = data?.items ?? []
  return (
    <Panel eyebrow="Attribution" title={title} note={note}>
      {isPending ? (
        <LoadingBlock rows={4} label={`Loading ${title.toLowerCase()}`} />
      ) : error ? (
        <ErrorState message={`Failed to load ${title.toLowerCase()}`} onRetry={refetch} />
      ) : items.length === 0 ? (
        <EmptyState
          title="No records"
          body="Nothing here yet. Records appear only from evidence-backed or analyst-reviewed data; candidates are never shown as confirmed."
        />
      ) : (
        <div className="mg-table-wrap">
          <Table className="mg-table">
            <TableHeader>
              <TableRow>
                <TableHead scope="col">{nameLabel}</TableHead>
                <TableHead scope="col">Status</TableHead>
                <TableHead scope="col" className="text-right">Analyses</TableHead>
                <TableHead scope="col" className="text-right">Source</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.map((item) => (
                <TableRow key={item.id}>
                  <TableHead scope="row" className="font-medium text-ink">
                    {item.name || 'Unnamed record'}
                  </TableHead>
                  <TableCell><Verified item={item} /></TableCell>
                  <TableCell className="mg-mono text-right">{item.attribution_count ?? 0}</TableCell>
                  <TableCell className="text-right text-[12px] text-ink-3">
                    {item.source || 'system'}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </Panel>
  )
}

export default function AttributionExplorer() {
  const families = useQuery({ queryKey: ['attribution-families'], queryFn: () => api.attribution.families({ limit: 50, offset: 0 }) })
  const campaigns = useQuery({ queryKey: ['attribution-campaigns'], queryFn: () => api.attribution.campaigns({ limit: 50, offset: 0 }) })
  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Attribution"
        title="Families & campaigns"
        lede="Evidence-backed family and campaign records. A candidate is labelled as a candidate; only analyst-reviewed records are marked verified."
      />
      <Records
        title="Malware families"
        note="Grouping of samples that share code, tooling or infrastructure, with the evidence that supports it."
        nameLabel="Family"
        data={families.data}
        isPending={families.isPending}
        error={families.error}
        refetch={() => void families.refetch()}
      />
      <Records
        title="Campaigns"
        note="Clusters of activity attributed to one operator or operation across files and time."
        nameLabel="Campaign"
        data={campaigns.data}
        isPending={campaigns.isPending}
        error={campaigns.error}
        refetch={() => void campaigns.refetch()}
      />
    </div>
  )
}
