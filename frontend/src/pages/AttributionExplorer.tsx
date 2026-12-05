import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import type { AttributionList } from '@/lib/types'
import { ErrorState, LoadingBlock, PageHeader, Panel } from '@/components/common'

function List({ title, data, isPending, error, refetch }: { title: string; data?: AttributionList; isPending: boolean; error: unknown; refetch: () => void }) {
  if (isPending) return <LoadingBlock rows={3} label={`Loading ${title.toLowerCase()}`} />
  if (error) return <ErrorState message={`Failed to load ${title.toLowerCase()}`} onRetry={refetch} />
  const items = data?.items ?? []
  return (
    <Panel eyebrow="Attribution" title={title}>
      {items.length === 0 ? <div className="text-sm text-ink-3">No records yet. Attribution records appear only from evidence-backed or analyst-reviewed data.</div> : (
        <div className="space-y-2">
          {items.map((item) => (
            <div key={item.id} className="border border-line p-3 text-sm">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-[11px] text-ink-2">{item.name || 'Unknown'}</span>
                <span className="text-[11px] text-ink-3">{item.verified ? 'verified' : (item.status || 'candidate')}</span>
                <span className="text-[11px] text-ink-3">attributions: {item.attribution_count ?? 0}</span>
              </div>
              <div className="text-[11px] text-ink-3">source: {item.source || 'system'}</div>
            </div>
          ))}
        </div>
      )}
    </Panel>
  )
}

export default function AttributionExplorer() {
  const families = useQuery({ queryKey: ['attribution-families'], queryFn: () => api.attribution.families({ limit: 50, offset: 0 }) })
  const campaigns = useQuery({ queryKey: ['attribution-campaigns'], queryFn: () => api.attribution.campaigns({ limit: 50, offset: 0 }) })
  return (
    <div className="space-y-4">
      <PageHeader index="09" eyebrow="Attribution" title="Families & Campaigns" lede="Evidence-backed family and campaign records. Candidate records are never shown as confirmed." />
      <div className="grid gap-4 xl:grid-cols-2">
        <List title="Malware families" data={families.data} isPending={families.isPending} error={families.error} refetch={() => void families.refetch()} />
        <List title="Campaigns" data={campaigns.data} isPending={campaigns.isPending} error={campaigns.error} refetch={() => void campaigns.refetch()} />
      </div>
    </div>
  )
}
