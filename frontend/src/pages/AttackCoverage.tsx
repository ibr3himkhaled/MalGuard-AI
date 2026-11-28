"use client"

import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Download, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react'
import { api } from '@/lib/api'
import type { AttackCoverageReport, AttackCoverageTechnique } from '@/lib/types'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { EmptyState, ErrorState, LoadingBlock, PageHeader, Panel, StatusBadge } from '@/components/common'
import { Stagger } from '@/components/motion/Primitives'

function stateTone(state: string): 'success' | 'warning' | 'critical' | 'neutral' | 'info' {
  if (state === 'active') return 'success'
  if (state === 'partial') return 'warning'
  if (state === 'inactive') return 'critical'
  if (state === 'unverified') return 'neutral'
  return 'info'
}

function pct(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return '—'
  return `${(value * 100).toFixed(1)}%`
}

function downloadJson(name: string, data: unknown) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = name
  a.click()
  URL.revokeObjectURL(url)
}

function TechniqueTable({ rows }: { rows: AttackCoverageTechnique[] }) {
  if (!rows.length) return <EmptyState title="No techniques in scope" body="Adjust filters or analyze samples that produce ATT&CK evidence." />
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>Technique</TableHead>
          <TableHead>Tactic</TableHead>
          <TableHead>State</TableHead>
          <TableHead className="text-right">Observed</TableHead>
          <TableHead className="text-right">Detectors</TableHead>
          <TableHead>Sources</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.slice(0, 200).map((r) => (
          <TableRow key={r.technique_id}>
            <TableCell className="font-mono text-[11px]">
              <div className="font-medium text-ink">{r.technique_id}</div>
              <div className="text-text-subtle truncate max-w-[320px]" title={r.technique_name ?? ''}>{r.technique_name ?? 'Unknown technique'}</div>
            </TableCell>
            <TableCell className="text-[11px] text-text-subtle">{r.tactic ?? '—'}</TableCell>
            <TableCell><StatusBadge tone={stateTone(r.coverage_state)}>{r.coverage_state.replaceAll('_', ' ')}</StatusBadge></TableCell>
            <TableCell className="text-right font-mono text-[11px]">{r.observed_count}</TableCell>
            <TableCell className="text-right font-mono text-[11px]">{r.detector_count}</TableCell>
            <TableCell className="text-[11px] text-text-subtle max-w-[220px] truncate" title={r.sources.join(', ')}>{r.sources.join(', ') || '—'}</TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}

export default function AttackCoverage() {
  const [tactic, setTactic] = useState('')
  const [coverageState, setCoverageState] = useState('')
  const [observedOnly, setObservedOnly] = useState(false)

  const params = useMemo(() => ({
    tactic: tactic || undefined,
    coverage_state: coverageState || undefined,
    observed_only: observedOnly ? 'true' : undefined,
    max_analyses: 500,
  }), [tactic, coverageState, observedOnly])

  const reportQuery = useQuery<AttackCoverageReport>({
    queryKey: ['attack-coverage', params],
    queryFn: () => api.attackCoverage.report(params),
  })

  const exportQuery = useQuery({
    queryKey: ['attack-coverage-export', params],
    queryFn: () => api.attackCoverage.export(params),
    enabled: false,
  })

  if (reportQuery.isPending) return <LoadingBlock rows={3} label="Loading ATT&CK coverage" />
  if (reportQuery.error || !reportQuery.data) {
    return <ErrorState message={reportQuery.error instanceof Error ? reportQuery.error.message : 'Failed to load coverage report.'} onRetry={() => void reportQuery.refetch()} />
  }

  const report = reportQuery.data
  const metrics = report.metrics
  const gapRows = report.gaps

  return (
    <Stagger className="space-y-6">
      <PageHeader
        index="08"
        eyebrow="ATT&CK detection coverage"
        title="Coverage and gap analysis"
        lede="Compares observed ATT&CK techniques from stored SI evidence against explicitly declared detector mappings. Observed evidence is not proof of full coverage; missing evidence is not proof of no attacker behavior."
        actions={
          <div className="flex gap-2">
            <Button variant="outline" size="sm" onClick={() => void reportQuery.refetch()}><RefreshCw className="size-3.5 mr-1" /> Refresh</Button>
            <Button variant="outline" size="sm" onClick={async () => {
              const res = await exportQuery.refetch()
              if (res.data) downloadJson(`attack-coverage-${Date.now()}.json`, res.data)
            }}><Download className="size-3.5 mr-1" /> Export</Button>
          </div>
        }
      />

      <div className="grid grid-cols-1 md:grid-cols-5 gap-3">
        <Panel eyebrow="Observed techniques" title={String(metrics.observed_techniques)}><p className="text-[11px] text-text-subtle">Techniques present in stored SI evidence/mappings.</p></Panel>
        <Panel eyebrow="Covered observed" title={String(metrics.observed_covered_techniques)}><p className="text-[11px] text-text-subtle">Observed techniques with active/partial declared detector coverage.</p></Panel>
        <Panel eyebrow="Observed gaps" title={String(metrics.observed_gap_techniques)}><p className="text-[11px] text-text-subtle">Observed techniques with inactive/unverified/no declared coverage.</p></Panel>
        <Panel eyebrow="Coverage rate" title={pct(metrics.coverage_rate_observed)}><p className="text-[11px] text-text-subtle">Numerator/denominator: covered observed / observed techniques.</p></Panel>
        <Panel eyebrow="Gap rate" title={pct(metrics.gap_rate_observed)}><p className="text-[11px] text-text-subtle">Numerator/denominator: observed gaps / observed techniques.</p></Panel>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Filters</CardTitle>
          <CardDescription>Bounded aggregation over stored SI summaries. Coverage is off the critical analysis path.</CardDescription>
        </CardHeader>
        <CardContent className="grid grid-cols-1 md:grid-cols-4 gap-4 items-end">
          <div>
            <Label htmlFor="tactic">Tactic</Label>
            <Input id="tactic" value={tactic} onChange={(e) => setTactic(e.target.value)} placeholder="e.g. defense-evasion" />
          </div>
          <div>
            <Label htmlFor="state">Coverage state</Label>
            <Input id="state" value={coverageState} onChange={(e) => setCoverageState(e.target.value)} placeholder="active,partial,inactive..." />
          </div>
          <label className="flex items-center gap-2 text-[12px] text-text-subtle pb-2">
            <input type="checkbox" checked={observedOnly} onChange={(e) => setObservedOnly(e.target.checked)} />
            Observed only
          </label>
          <div className="text-[11px] text-text-subtle">
            Scanned analyses: {report.scanned_analyses ?? '—'} / {report.total_available_analyses ?? '—'}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2"><ShieldAlert className="size-4" /> Gaps and recommendations</CardTitle>
          <CardDescription>Evidence-based recommendations only. No rule generation, activation, or deployment.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {report.recommendations.length === 0 ? (
            <EmptyState title="No observed gaps" body="No observed techniques currently fall into inactive, unverified, or no-declared-coverage states under the selected filters." />
          ) : report.recommendations.slice(0, 20).map((r) => (
            <div key={`${r.technique_id}-${r.coverage_state}`} className="border border-border rounded-md p-3">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="font-mono text-[11px] font-medium">{r.technique_id}</span>
                <span className="text-[12px]">{r.technique_name}</span>
                <StatusBadge tone={stateTone(r.coverage_state)}>{r.coverage_state.replaceAll('_', ' ')}</StatusBadge>
                <StatusBadge tone={r.priority === 'high' ? 'critical' : r.priority === 'medium' ? 'warning' : 'neutral'}>{r.priority} priority</StatusBadge>
              </div>
              <p className="text-[12px] text-text-subtle mt-1">{r.recommendation}</p>
              <p className="text-[11px] text-text-subtle mt-1">Observed in {r.observed_count} evidence rows across {r.analysis_count} analyses. Auto-apply: {String(r.auto_apply)}.</p>
            </div>
          ))}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2"><ShieldCheck className="size-4" /> Technique coverage</CardTitle>
          <CardDescription>Observed techniques come from stored attack_mappings/evidence. Declared coverage comes from explicit detector mappings.</CardDescription>
        </CardHeader>
        <CardContent>
          <TechniqueTable rows={report.techniques} />
        </CardContent>
      </Card>

      <Panel eyebrow="Limitations" title="Interpretation rules">
        <ul className="text-[12px] text-text-subtle space-y-1 list-disc pl-4">
          {report.limitations.map((l) => <li key={l}>{l}</li>)}
          <li>Coverage rate denominator: {metrics.denominators.coverage_rate_observed}</li>
          <li>Gap rate denominator: {metrics.denominators.gap_rate_observed}</li>
        </ul>
      </Panel>
    </Stagger>
  )
}
