"use client"

import { useCallback, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Globe, RefreshCw } from 'lucide-react'
import { api } from '@/lib/api'
import type { GraphNode, GraphEdge, IndicatorType, PivotResponse } from '@/lib/types'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  TableCaption,
} from '@/components/ui/table'
import { PageHeader, Panel, EmptyState, ErrorState, LoadingBlock } from '@/components/common'
import { Stagger } from '@/components/motion/Primitives'

const INDICATOR_TYPES: IndicatorType[] = [
  'sha256',
  'sha1',
  'md5',
  'ipv4',
  'ipv6',
  'domain',
  'url',
]

const TYPE_LABEL: Record<IndicatorType, string> = {
  sha256: 'SHA-256',
  sha1: 'SHA-1',
  md5: 'MD5',
  ipv4: 'IPv4',
  ipv6: 'IPv6',
  domain: 'Domain',
  url: 'URL',
}

function formatValue(value: string | null | undefined, fallback = '—'): string {
  return value === null || value === undefined || value === '' ? fallback : String(value)
}

function pivotKey(indicator_type: IndicatorType, value: string): string[] {
  return ['threat-intel', 'pivot', indicator_type, value]
}

function ObservationsTable({
  observations,
  onPivot,
}: {
  observations: PivotResponse['observations']
  onPivot: (type: IndicatorType, value: string) => void
}) {
  if (observations.length === 0) {
    return (
      <Panel eyebrow="Pivot results" title="No related analyses">
        No accessible analysis references this indicator.
      </Panel>
    )
  }
  return (
    <Card>
      <TableCaption className="sr-only">Analyses referencing the indicator</TableCaption>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Analysis</TableHead>
            <TableHead className="text-left w-48">File</TableHead>
            <TableHead className="w-24">Type</TableHead>
            <TableHead className="w-32">First observed</TableHead>
            <TableHead className="w-32">Engine</TableHead>
            <TableHead className="w-32">Pivot</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {observations.map((obs) => (
            <TableRow key={`${obs.analysis_id}:${obs.evidence_id ?? obs.normalized_value}`}>
              <TableCell className="font-medium text-ink min-w-0">
                <a
                  href={`/dashboard/analysis/${encodeURIComponent(obs.analysis_id)}`}
                  className="underline offset-[1px] hover:text-ink-9 transition-colors"
                  title={`View analysis ${obs.analysis_id}`}
                >
                  {formatValue(obs.analysis_id)}
                </a>
              </TableCell>
              <TableCell className="font-mono text-[12px] text-ink-2 truncate min-w-0" title={formatValue(obs.file_name)}>
                {formatValue(obs.file_name)}
              </TableCell>
              <TableCell className="font-mono text-[12px] text-ink-2 uppercase">
                {formatValue(obs.file_type)}
              </TableCell>
              <TableCell className="font-mono text-[12px] text-ink-2">
                {formatValue(obs.first_observed)}
              </TableCell>
              <TableCell className="font-mono text-[12px] text-ink-2 truncate" title={formatValue(obs.source_engine)}>
                {formatValue(obs.source_engine)}
              </TableCell>
              <TableCell className="font-mono text-[12px] text-right">
                <Button
                  size="sm"
                  variant="outline"
                  className="h-7 px-2"
                  onClick={(event) => {
                    event.preventDefault()
                    onPivot(obs.indicator_type as IndicatorType, obs.normalized_value)
                  }}
                >
                  Pivot
                </Button>
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </Card>
  )
}

type GraphLayout = Record<string, { x: number; y: number }>

function ThreatGraph({
  graph,
  onPivot,
}: {
  graph: { nodes: GraphNode[]; edges: GraphEdge[]; truncated: boolean }
  onPivot: (type: IndicatorType, value: string) => void
}) {
  const { nodes, edges, truncated } = graph
  const width = 700
  const height = 400
  const centerX = width / 2
  const centerY = height / 2
  const seedId = nodes[0]?.id

  const positions = useMemo<GraphLayout>(() => {
    const pos: GraphLayout = {}
    const ringByType: Record<string, number> = {
      analysis: 0,
      file_sample: 110,
      domain: 150,
      ipv4: 150,
      ipv6: 150,
      url: 150,
      sha256: 210,
      sha1: 210,
      md5: 210,
      investigation_case: 150,
      attack_technique: 210,
      evidence_record: 90,
    }
    nodes.forEach((node, index) => {
      const isSeed = node.id === seedId
      const ring = isSeed ? 0 : ringByType[node.type] ?? 150
      const angle = isSeed ? 0 : (index * 137.508 * Math.PI) / 180
      pos[node.id] = {
        x: centerX + ring * Math.cos(angle),
        y: centerY + ring * Math.sin(angle),
      }
    })
    return pos
  }, [nodes, seedId, centerX, centerY])

  const nodeColor = (type: string): string => {
    const map: Record<string, string> = {
      analysis: '#2563eb',
      file_sample: '#059669',
      domain: '#d97706',
      ipv4: '#d97706',
      ipv6: '#d97706',
      url: '#d97706',
      sha256: '#7c3aed',
      sha1: '#7c3aed',
      md5: '#7c3aed',
      investigation_case: '#0891b2',
      attack_technique: '#be185d',
      evidence_record: '#6b7280',
    }
    return map[type] ?? '#6b7280'
  }

  return (
    <Card className="relative">
      <CardHeader className="flex flex-row items-center justify-between pb-2">
        <CardTitle className="text-[12px] font-semibold">Threat graph</CardTitle>
        <CardDescription className="text-[12px]">
          {nodes.length} node(s) · {edges.length} relationship(s){truncated ? ' · bounded' : ''}
        </CardDescription>
      </CardHeader>
      <CardContent className="p-0 h-[400px] flex items-center justify-center">
        <svg
          width={width}
          height={height}
          className="bg-surface-1 rounded-lg border border-border"
        >
          {edges.map((edge) => {
            const s = positions[edge.source]
            const t = positions[edge.target]
            if (!s || !t) return null
            return (
              <line
                key={edge.source + '->' + edge.target}
                x1={s.x}
                y1={s.y}
                x2={t.x}
                y2={t.y}
                stroke="#cbd5e1"
                strokeWidth={1.5}
                strokeDasharray="4 2"
              />
            )
          })}
          {nodes.map((node) => {
            const p = positions[node.id]
            if (!p) return null
            const isSeed = node.id === seedId
            const color = nodeColor(node.type)
            const label = formatValue(node.label, node.id)
            const indicator = (node.normalized_value ?? node.original_value) || ''
            return (
              <g
                key={node.id}
                className="cursor-pointer transition-transform hover:scale-105"
                onClick={() => {
                  if (
                    node.type === 'domain' ||
                    node.type === 'ipv4' ||
                    node.type === 'ipv6' ||
                    node.type === 'url'
                  ) {
                    onPivot(node.type as IndicatorType, indicator)
                  } else if (node.type === 'analysis') {
                    window.location.href = `/dashboard/analysis/${encodeURIComponent(node.id)}`
                  }
                }}
              >
                <circle cx={p.x} cy={p.y} r={isSeed ? 10 : 7} fill={isSeed ? '#ef4444' : color} stroke="#fff" strokeWidth={2} />
                <foreignObject x={p.x - 56} y={p.y + 16} width={112} height={26}>
                  <div
                    className="text-[12px] font-medium text-ink leading-tight text-center truncate"
                    style={{
                      width: 112,
                      whiteSpace: 'nowrap',
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      pointerEvents: 'none',
                    }}
                  >
                    {label}
                  </div>
                </foreignObject>
              </g>
            )
          })}
        </svg>
      </CardContent>
    </Card>
  )
}

type CommittedPivot = { type: IndicatorType; value: string }

export default function ThreatIntel() {
  const [searchParams] = useSearchParams()
  const initialType = (searchParams.get('indicator_type') as IndicatorType) || 'domain'
  const initialValue = searchParams.get('value') || ''
  // The form holds a draft; the pivot runs on the committed indicator. Typing
  // does not pivot, submitting or pressing Enter does, and the table and graph
  // pivots commit their own indicator directly.
  const [indicatorType, setIndicatorType] = useState<IndicatorType>(initialType)
  const [value, setValue] = useState(initialValue)
  const [committed, setCommitted] = useState<CommittedPivot>({
    type: initialType,
    value: initialValue,
  })

  const commitPivot = useCallback((type: IndicatorType, val: string) => {
    setIndicatorType(type)
    setValue(val)
    setCommitted({ type, value: val })
  }, [])

  const { data: pivot, isPending: pivotPending, error: pivotError, refetch: refetchPivot } =
    useQuery<PivotResponse>({
      queryKey: pivotKey(committed.type, committed.value),
      queryFn: () =>
        api.threatIntel.pivot({
          indicator_type: committed.type,
          value: committed.value,
          page: 1,
          page_size: 50,
        }),
      enabled: Boolean(committed.value),
    })

  const { data: graph, refetch: refetchGraph } = useQuery({
    queryKey: ['threat-intel', 'graph', committed.type, committed.value],
    queryFn: () =>
      api.threatIntel.graph({
        indicator_type: committed.type,
        value: committed.value,
        max_nodes: 60,
        max_depth: 2,
      }),
    enabled: Boolean(committed.value),
  })

  const handleSearch = (event: React.FormEvent) => {
    event.preventDefault()
    commitPivot(indicatorType, value.trim())
  }

  const handleRefresh = () => {
    const next: CommittedPivot = { type: indicatorType, value: value.trim() }
    if (next.type === committed.type && next.value === committed.value) {
      // Same indicator, so the query key cannot change: ask for it again.
      void refetchPivot()
      void refetchGraph()
      return
    }
    commitPivot(next.type, next.value)
  }

  const observations = useMemo(() => pivot?.observations ?? [], [pivot])

  return (
    <Stagger className="space-y-6">
      <PageHeader
        index="07"
        eyebrow="Threat intelligence"
        title="Cross-analysis IOC pivot"
        lede="Start from one indicator and discover every accessible analysis, sample, and case that references it. Matching is exact on the normalized value."
      />

      <Card>
        <CardHeader>
          <CardTitle>Pivot from an indicator</CardTitle>
          <CardDescription>
            Enter an indicator and its type. Results are scoped to the analyses
            you are authorized to access.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <form onSubmit={handleSearch} className="grid grid-cols-1 gap-4 sm:grid-cols-4 items-end">
            <div className="flex flex-col gap-1">
              <Label htmlFor="indicator-type">Indicator type</Label>
              <div className="grid grid-cols-4 gap-2">
                {INDICATOR_TYPES.map((type) => (
                  <Button
                    key={type}
                    type="button"
                    value={type}
                    onClick={() => setIndicatorType(type)}
                    className={`text-[12px] ${
                      indicatorType === type ? 'mg-btn-primary' : 'mg-btn-outline mg-btn-sm'
                    }`}
                  >
                    {TYPE_LABEL[type]}
                  </Button>
                ))}
              </div>
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="indicator-value">Indicator value</Label>
              <Input
                id="indicator-value"
                value={value}
                onChange={(event) => setValue(event.target.value)}
                placeholder="e.g. bad.example.com"
              />
            </div>
            <div>
              <Button type="submit" className="w-full">
                <RefreshCw className="size-4 mr-2" /> Pivot
              </Button>
            </div>
          </form>
        </CardContent>
        <CardFooter className="flex items-center justify-between">
          {value && (
            <div className="flex items-center gap-2 text-[12px] text-text-subtle">
              <Globe className="size-3.5" /> Exact match on normalized value{' '}
              <Button variant="link" size="sm" onClick={handleRefresh}>
                Refresh
              </Button>
            </div>
          )}
        </CardFooter>
      </Card>

      {committed.value ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-7">
            <Card>
              <CardHeader>
                <CardTitle>Related analyses</CardTitle>
                <CardDescription>
                  {pivot?.total ?? 0} observation(s) across accessible analyses
                </CardDescription>
              </CardHeader>
              <CardContent>
                {pivotPending ? (
                  <LoadingBlock rows={2} label="Loading pivot results" />
                ) : pivotError ? (
                  <ErrorState
                    message="Failed to load pivot results."
                    onRetry={refetchPivot}
                  />
                ) : (
                  <ObservationsTable observations={observations} onPivot={commitPivot} />
                )}
              </CardContent>
            </Card>
          </div>
          <div className="lg:col-span-5">
            <Panel eyebrow="Relationship graph" title="Threat graph">
              <ThreatGraph
                graph={graph ?? { nodes: [], edges: [], truncated: false }}
                onPivot={commitPivot}
              />
            </Panel>
          </div>
        </div>
      ) : (
        <EmptyState
          title="No indicator selected"
          body="Enter an indicator value above to start the cross-analysis pivot."
        />
      )}
    </Stagger>
  )
}
