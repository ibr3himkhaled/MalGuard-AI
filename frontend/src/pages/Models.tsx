import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import type { CapabilityRoute, MatrixCell } from '@/lib/types'
import {
  PageHeader,
  Panel,
  StatusBadge,
  TabWorkspace,
  EmptyState,
  ErrorState,
  LoadingBlock,
  DefinitionList,
} from '@/components/common'
import { Stagger } from '@/components/motion/Primitives'
import { Button } from '@/components/ui/button'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  TableCaption,
} from '@/components/ui/table'
import {
  PRIMARY_FAMILIES,
  overviewCounts,
  selectionLabel,
  selectionSentence,
} from '@/lib/mlDashboard'

type Tone = 'neutral' | 'success' | 'warning' | 'critical' | 'info'

function metricOrDash(value: number | null | undefined): string {
  return typeof value === 'number' && Number.isFinite(value) ? String(value) : '—'
}

function countOrDash(value: number | null | undefined): string {
  return typeof value === 'number' && Number.isFinite(value) ? String(value) : '—'
}

function triState(value: boolean | null, passLabel = 'Pass', failLabel = 'Fail') {
  if (value === true) return <StatusBadge tone="success">{passLabel}</StatusBadge>
  if (value === false) return <StatusBadge tone="critical">{failLabel}</StatusBadge>
  return <StatusBadge tone="neutral">Not recorded</StatusBadge>
}

function statusTone(label: string): Tone {
  if (label === 'Quality-approved') return 'success'
  if (label === 'Technically unavailable') return 'neutral'
  return 'warning'
}

function statCard(label: string, value: string, note: string) {
  return (
    <div className="mg-panel p-4">
      <div className="mg-stat-value">{value}</div>
      <div className="mg-stat-label mt-2">{label}</div>
      <p className="mt-2 text-[12px] leading-relaxed text-text-subtle">{note}</p>
    </div>
  )
}

function classLabel(distribution: Record<string, number>): string {
  const benign = distribution?.benign
  const malicious = distribution?.malicious
  const total = distribution?.total
  if (typeof benign !== 'number' && typeof malicious !== 'number') return '—'
  return `${countOrDash(benign)} benign / ${countOrDash(malicious)} malicious${typeof total === 'number' ? ` (${total} total)` : ''}`
}

function familyCard(family: string, cells: MatrixCell[]) {
  const cell = cells.find((entry) => entry.algorithm === family)
  if (!cell) {
    return (
      <div key={family} className="mg-panel p-4">
        <div className="mg-panel-tag mb-2">{family}</div>
        <p className="text-[12px] text-text-subtle">No matrix cell recorded for this family.</p>
      </div>
    )
  }
  const selected = cell.selected
  const items = [
    { label: 'Candidate', value: cell.candidate_name ? `${cell.candidate_name}@${cell.candidate_version}` : '—', mono: true },
    { label: 'Training', value: cell.training_status || '—' },
    { label: 'Validation', value: cell.evaluation_status || '—' },
    { label: 'Artifact', value: cell.artifact_present ? 'Present' : 'Missing' },
    { label: 'Load', value: triState(cell.artifact_load_success) },
    { label: 'Schema', value: triState(cell.schema_match_success) },
    { label: 'Inference', value: triState(cell.inference_success) },
    { label: 'Verification', value: cell.verification_status || 'Not recorded' },
    { label: 'MCC', value: metricOrDash(cell.mcc), mono: true },
    { label: 'Recall', value: metricOrDash(cell.recall), mono: true },
    { label: 'FPR', value: metricOrDash(cell.false_positive_rate), mono: true },
    { label: 'Precision', value: metricOrDash(cell.precision), mono: true },
    { label: 'AUC', value: metricOrDash(cell.roc_auc), mono: true },
    { label: 'Samples', value: `${countOrDash(cell.validation_samples)} validation / ${countOrDash(cell.test_samples)} test` },
    { label: 'Classes', value: classLabel(cell.validation_class_distribution) },
    { label: 'Dataset', value: cell.dataset_identity || '—' },
    { label: 'Split', value: cell.split_description || '—' },
    { label: 'Comparison', value: cell.comparison_status || 'Not recorded' },
    { label: 'Gates / limits', value: cell.ineligible_reason || cell.reason || cell.limitations || 'No recorded limitation' },
  ]
  return (
    <div
      key={family}
      className={`mg-panel p-4 ${selected ? 'ring-1 ring-accent/40' : ''}`}
      data-family={family}
      data-selected={selected ? 'true' : 'false'}
    >
      <div className="mb-3 flex items-center justify-between gap-2">
        <span className="mg-panel-tag">{family}</span>
        {selected && <StatusBadge tone="success">Selected for this route</StatusBadge>}
      </div>
      <DefinitionList items={items} />
    </div>
  )
}

export default function Models() {
  const [openRoute, setOpenRoute] = useState<string | null>(null)
  const { data: bootstrap, isPending, error, refetch } = useQuery({
    queryKey: ['bootstrap'],
    queryFn: api.bootstrap,
  })

  if (isPending || !bootstrap) {
    return <LoadingBlock rows={3} label="Loading model capabilities" />
  }
  if (error) {
    return (
      <ErrorState
        message={error instanceof Error ? error.message : 'Failed to load model capabilities.'}
        onRetry={refetch}
      />
    )
  }

  const capabilities = bootstrap.capabilities
  const routes: CapabilityRoute[] = capabilities.routes ?? []
  const matrix: MatrixCell[] = capabilities.matrix ?? []
  const counts = overviewCounts(capabilities)
  const matrixByRoute = new Map<string, MatrixCell[]>()
  for (const cell of matrix) {
    const list = matrixByRoute.get(cell.route) ?? []
    list.push(cell)
    matrixByRoute.set(cell.route, list)
  }
  const activeRoute = routes.find((route) => route.route === openRoute)
  const activeCells = activeRoute ? (matrixByRoute.get(activeRoute.route) ?? []) : []

  const workflow = [
    'Upload a file',
    'Detect its format',
    'Resolve its route',
    'Use that route’s selected algorithm',
    'Execute the model',
    'Explain the decision',
  ]

  return (
    <Stagger className="space-y-9">
      <PageHeader
        index="05"
        eyebrow="Model selection"
        title="Automatic ML Selection"
        lede="A persistent, system-wide view of every production route and the three model families MalGuard evaluates for it. This page needs no upload and never changes the selection — it explains what the backend already decided."
      />

      <section aria-labelledby="overview-heading">
        <h2 id="overview-heading" className="mg-section-title text-[14px]">ML Overview</h2>
        <p className="mt-1 text-[12px] leading-relaxed text-muted-foreground">
          Counts are derived from the loaded capability contract and verification manifest.
          Technical availability and model quality are deliberately reported as separate facts.
        </p>
        <div className="mt-4 grid gap-3 grid-cols-1 md:grid-cols-3">
          {statCard(
            'Production Route Coverage',
            `${counts.productionRoutesCovered}/${counts.productionRoutes}`,
            'Routes with at least one technically verified family candidate out of the production inventory.',
          )}
          {statCard(
            'Model-Route Coverage',
            `${counts.modelRouteCombinationsAvailable}/${counts.modelRouteCombinations}`,
            'Route × family combinations that loaded, bound their schema and passed an inference smoke test.',
          )}
          {statCard(
            'Automatic Route Selections',
            `${counts.automaticSelections}/${counts.productionRoutes}`,
            'Routes with one backend-managed automatically selected candidate. There is no manual winner.',
          )}
        </div>
        <div className="mt-3 grid gap-3 grid-cols-1 md:grid-cols-2">
          <Panel eyebrow="Selection distribution" title="Which family was selected" note="Wins are counted per route; the total equals the number of automatic selections.">
            <div className="space-y-2">
              {PRIMARY_FAMILIES.map((family) => (
                <div key={family} className="flex items-center justify-between gap-3 text-[12px]">
                  <span className="text-foreground">{family}</span>
                  <span className="mg-mono">{counts.families[family] ?? 0}</span>
                </div>
              ))}
              <div className="flex items-center justify-between gap-3 border-t border-line pt-2 text-[12px]">
                <span className="text-text-subtle">Total</span>
                <span className="mg-mono">
                  {Object.values(counts.families).reduce((sum, value) => sum + value, 0)}
                </span>
              </div>
            </div>
          </Panel>
          <Panel eyebrow="Selection quality" title="What the selections rest on" note="Overlapping flags: one route can appear in more than one category. Passing gates is distinct from having validated evidence.">
            <div className="space-y-2">
              {[
                { label: 'Passed quality gates (Tier 1)', value: counts.selectionQuality?.quality_approved ?? 0 },
                { label: 'Validated evidence (class A)', value: PRIMARY_FAMILIES.reduce((sum, family) => sum + (capabilities.algorithms?.[family]?.validated ?? 0), 0) },
                { label: 'Provisional / degraded', value: counts.selectionQuality?.provisional ?? 0 },
                { label: 'Insufficient comparable evidence', value: counts.selectionQuality?.insufficient_evidence ?? 0 },
                { label: 'With recorded problems', value: counts.selectionQuality?.with_problems ?? 0 },
              ].map((item) => (
                <div key={item.label} className="flex items-center justify-between gap-3 text-[12px]">
                  <span className="text-foreground">{item.label}</span>
                  <span className="mg-mono">{item.value}</span>
                </div>
              ))}
              <div className="flex items-center justify-between gap-3 border-t border-line pt-2 text-[12px]">
                <span className="text-text-subtle">Routes assessed</span>
                <span className="mg-mono">{counts.selectionQuality?.total ?? 0}</span>
              </div>
            </div>
          </Panel>
        </div>
        <div className="mg-panel mt-3 p-4">
          <div className="mg-panel-tag mb-2">The automatic workflow</div>
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[12px] text-text-subtle">
            {workflow.map((step, index) => (
              <span key={step} className="flex items-center gap-2">
                {index > 0 && <span aria-hidden="true" className="text-ink-3">→</span>}
                <span>{step}</span>
              </span>
            ))}
          </div>
          <p className="mt-2 text-[12px] leading-relaxed text-text-subtle">
            Selection policy: <span className="mg-mono">{capabilities.policy_version || 'not recorded'}</span>.
            No route or algorithm picker is exposed in the normal workflow.
          </p>
        </div>
      </section>

      <section aria-labelledby="route-selection-heading">
        <h2 id="route-selection-heading" className="mg-section-title text-[14px]">Automatic Route Selection</h2>
        <p className="mt-1 text-[12px] leading-relaxed text-muted-foreground">
          One row per production route. The explanation is a summary; use Compare to see the
          full evidence for that route.
        </p>
        <div className="mg-table-wrap mt-4">
          {routes.length === 0 ? (
            <EmptyState title="No routes recorded" body="No production routes have been recorded yet." />
          ) : (
            <Table className="mg-table">
              <TableCaption className="sr-only">Automatic selection for every production route</TableCaption>
              <TableHeader>
                <TableRow>
                  <TableHead scope="col">Route</TableHead>
                  <TableHead scope="col">Supported file types</TableHead>
                  <TableHead scope="col">Automatically selected algorithm</TableHead>
                  <TableHead scope="col">Selection status</TableHead>
                  <TableHead scope="col">Explanation</TableHead>
                  <TableHead scope="col" className="w-24">Detail</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {routes.map((route) => {
                  const label = selectionLabel(route)
                  const sentence = selectionSentence(route, matrixByRoute.get(route.route) ?? [])
                  const firstSentence = sentence.split('. ')[0]
                  const isOpen = openRoute === route.route
                  return (
                    <TableRow key={route.route} data-route={route.route}>
                      <TableHead scope="row" className="font-medium text-foreground min-w-0">
                        <div>{route.display?.name ?? route.route}</div>
                        <div className="mg-mono mt-1 text-[12px] font-normal text-text-subtle">
                          {route.route}
                        </div>
                      </TableHead>
                      <TableCell className="text-[12px] text-text-subtle">
                        {(route.display?.file_types?.length ? route.display.file_types : [route.file_type]).join(', ')}
                      </TableCell>
                      <TableCell className="mg-mono">
                        {route.algorithm ?? '—'}
                        {route.version && (
                          <div className="mt-1 text-[12px] text-text-subtle">v{route.version}</div>
                        )}
                      </TableCell>
                      <TableCell>
                        <StatusBadge tone={statusTone(label)}>{label}</StatusBadge>
                      </TableCell>
                      <TableCell className="max-w-[340px] text-[12px] leading-relaxed text-text-subtle">
                        <span className="line-clamp-2" title={sentence}>{firstSentence}.</span>
                      </TableCell>
                      <TableCell>
                        <Button
                          variant="outline"
                          size="xs"
                          aria-expanded={isOpen}
                          onClick={() => setOpenRoute(isOpen ? null : route.route)}
                        >
                          {isOpen ? 'Close' : 'Compare'}
                        </Button>
                      </TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          )}
        </div>
      </section>

      <section aria-labelledby="comparison-heading">
        <h2 id="comparison-heading" className="mg-section-title text-[14px]">Route Model Comparison</h2>
        <p className="mt-1 text-[12px] leading-relaxed text-muted-foreground">
          The selected candidate is marked. Technical checks (artifact, load, schema, inference)
          and quality evidence are shown separately; a missing value stays missing.
        </p>
        <div className="mt-4" data-kind="route-comparison">
          {!activeRoute ? (
            <EmptyState
              title="No route selected for comparison"
              body="Choose Compare on any route above to inspect its three model families side by side."
            />
          ) : (
            <Panel
              eyebrow={`${activeRoute.display?.family ?? 'Production route'} · ${activeRoute.route}`}
              title={activeRoute.display?.name ?? activeRoute.route}
              note={`Selection status: ${selectionLabel(activeRoute)} · Enforcement: ${activeRoute.enforcement_mode ?? 'not recorded'}`}
            >
              <div className="mg-error mb-4" role="note">
                <span className="min-w-0 flex-1">
                  {selectionSentence(activeRoute, activeCells)}
                </span>
              </div>
              <div className="grid gap-3 grid-cols-1 xl:grid-cols-3">
                {PRIMARY_FAMILIES.map((family) => familyCard(family, activeCells))}
              </div>
            </Panel>
          )}
        </div>
      </section>

      <TabWorkspace
        label="Model reference"
        tabs={[
          {
            id: 'verification',
            label: 'Verification',
            count: matrix.length,
            content: (
          <section aria-labelledby="verification-heading">
            <h2 id="verification-heading" className="mg-section-title text-[14px]">Verification &amp; Health</h2>
            <p className="mt-1 text-[12px] leading-relaxed text-muted-foreground">
              Execution proof from the persisted manifest. Load, schema binding and inference are
              independent verdicts; this section says nothing about detection quality.
            </p>
            <div className="mg-table-wrap mt-4">
              {matrix.length === 0 ? (
                <EmptyState title="No verification records" body="No route × algorithm verification records were reported." />
              ) : (
                <Table className="mg-table">
                  <TableCaption className="sr-only">Technical verification per route and family</TableCaption>
                  <TableHeader>
                    <TableRow>
                      <TableHead scope="col">Route</TableHead>
                      <TableHead scope="col">Family</TableHead>
                      <TableHead scope="col">Candidate</TableHead>
                      <TableHead scope="col">Artifact</TableHead>
                      <TableHead scope="col">Load</TableHead>
                      <TableHead scope="col">Schema</TableHead>
                      <TableHead scope="col">Inference</TableHead>
                      <TableHead scope="col">Verification</TableHead>
                      <TableHead scope="col">Failure</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {matrix.map((cell) => (
                      <TableRow key={`${cell.route}-${cell.algorithm}`}>
                        <TableCell className="mg-mono">{cell.route}</TableCell>
                        <TableCell>{cell.algorithm}</TableCell>
                        <TableCell className="mg-mono text-[12px]">
                          {cell.candidate_name ? `${cell.candidate_name}@${cell.candidate_version}` : '—'}
                        </TableCell>
                        <TableCell>{cell.artifact_present ? 'Present' : 'Missing'}</TableCell>
                        <TableCell>{triState(cell.artifact_load_success)}</TableCell>
                        <TableCell>{triState(cell.schema_match_success)}</TableCell>
                        <TableCell>{triState(cell.inference_success)}</TableCell>
                        <TableCell>{cell.verification_status || 'Not recorded'}</TableCell>
                        <TableCell className="text-[12px] text-text-subtle">
                          {cell.verification_failure || '—'}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </div>
          </section>
            ),
          },
          {
            id: 'advanced',
            label: 'Advanced',
            count: routes.length,
            content: (
          <section aria-labelledby="advanced-heading">
            <h2 id="advanced-heading" className="mg-section-title text-[14px]">Advanced Model Details</h2>
            <p className="mt-1 text-[12px] leading-relaxed text-muted-foreground">
              Raw identifiers, provenance, historical versions and diagnostics are kept here so the
              main table stays readable.
            </p>
            <div className="mt-4 space-y-2">
              {routes.length === 0 ? (
                <EmptyState title="No model details" body="No candidate records were reported." />
              ) : (
                routes.map((route) => {
                  const cells = matrixByRoute.get(route.route) ?? []
                  return (
                    <details key={route.route} className="mg-panel" data-kind={`advanced-${route.route}`}>
                      <summary className="cursor-pointer px-4 py-3 text-[12px] font-semibold text-ink">
                        {route.display?.name ?? route.route}
                        <span className="mg-mono ml-2 text-[12px] font-normal text-text-subtle">{route.route}</span>
                      </summary>
                      <div className="border-t border-line p-4">
                        <DefinitionList
                          items={[
                            { label: 'Selected ID', value: route.selected_candidate_id || '—', mono: true },
                            { label: 'Selection reason', value: route.selection_reason || '—' },
                            { label: 'Failed gates', value: route.quality_gate_failures?.join('; ') || 'None recorded' },
                            { label: 'Policy', value: route.selection_policy_version || 'not recorded', mono: true },
                            { label: 'Selected at', value: route.selected_at || 'not recorded', mono: true },
                          ]}
                        />
                        <div className="mt-3 space-y-2">
                          {cells.map((cell) => (
                            <div key={`${cell.algorithm}-${cell.candidate_id}`} className="border-t border-line pt-2">
                              <div className="text-[12px] font-semibold text-foreground">{cell.algorithm}</div>
                              <DefinitionList
                                items={[
                                  { label: 'Candidate ID', value: cell.candidate_id || '—', mono: true },
                                  { label: 'Artifact SHA-256', value: cell.artifact_sha256 || '—', mono: true },
                                  { label: 'Schema hash', value: cell.feature_schema_hash || '—', mono: true },
                                  { label: 'Dataset fingerprint', value: cell.dataset_fingerprint || '—', mono: true },
                                  { label: 'Split fingerprint', value: cell.split_fingerprint || '—', mono: true },
                                  { label: 'Older versions', value: countOrDash(cell.historical_version_count) },
                                  { label: 'Limitations', value: cell.limitations || '—' },
                                  { label: 'Diagnostics', value: cell.ineligible_reason || cell.reason || cell.verification_failure || '—' },
                                ]}
                              />
                            </div>
                          ))}
                        </div>
                      </div>
                    </details>
                  )
                })
              )}
            </div>
          </section>
            ),
          },
          {
            id: 'legacy',
            label: 'Legacy',
            count: (capabilities.legacy_baselines?.length ?? 0) + Object.keys(capabilities.other_algorithms ?? {}).length,
            content: (
          <section aria-labelledby="legacy-heading">
            <h2 id="legacy-heading" className="mg-section-title text-[14px]">Legacy Models</h2>
            <p className="mt-1 text-[12px] leading-relaxed text-muted-foreground">
              Reference baselines and non-primary algorithms are retained for comparison only. They
              are not a fourth family and are never selected as a production winner.
            </p>
            <div className="mt-4 space-y-3">
              {capabilities.legacy_baselines?.length > 0 && (
                <Panel eyebrow="Reference only" title="Legacy baselines">
                  <ul className="space-y-1 text-[12px] text-text-subtle">
                    {capabilities.legacy_baselines.map((name) => <li key={name} className="mg-mono">{name}</li>)}
                  </ul>
                </Panel>
              )}
              {Object.entries(capabilities.other_algorithms ?? {}).length === 0 ? (
                <p className="text-[12px] text-text-subtle">No non-primary algorithms are currently selected.</p>
              ) : (
                Object.entries(capabilities.other_algorithms ?? {}).map(([algorithm, details]) => (
                  <Panel key={algorithm} eyebrow="Reference only" title={algorithm.replace(/_/g, ' ')} note={`Backend key: ${algorithm}`}>
                    <p className="text-[12px] text-text-subtle">
                      {details.candidate_count} candidate record{details.candidate_count !== 1 ? 's' : ''} across the production inventory.
                    </p>
                    {details.routes.length > 0 ? (
                      <ul className="mt-2 space-y-1 text-[12px] text-text-subtle">
                        {details.routes.map((name) => (
                          <li key={name}>
                            {name}
                            <span className="mg-mono ml-2">
                              {routes.find((route) => route.route === name)?.enforcement_mode ?? 'enforcement not recorded'}
                            </span>
                          </li>
                        ))}
                      </ul>
                    ) : (
                      <p className="mt-2 text-[12px] text-text-subtle">Not currently selected on any route.</p>
                    )}
                  </Panel>
                ))
              )}
            </div>
          </section>
            ),
          },
        ]}
      />
    </Stagger>
  )
}
