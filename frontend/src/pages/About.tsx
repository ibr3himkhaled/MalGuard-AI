import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import type { CapabilityRoute, DisplayMetric } from '@/lib/types'
import {
  PageHeader,
  Panel,
  StatusBadge,
  EmptyState,
  ErrorState,
  LoadingBlock,
  DefinitionList,
} from '@/components/common'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  TableCaption,
} from '@/components/ui/table'
import { Stagger } from '@/components/motion/Primitives'

const FAMILIES: readonly string[] = ['Random Forest', 'XGBoost', 'LightGBM']

const FAMILY_NOTES: Record<string, string> = {
  'Random Forest': 'Tree-ensemble family used by compatible production routes.',
  XGBoost: 'Gradient-boosted tree family used by compatible production routes.',
  LightGBM: 'Leaf-wise boosted tree family used by compatible production routes.',
}

const EMPTY_FAMILY = { selected: 0, compatible: 0, validated: 0, candidate_count: 0 }

function metricDisplay(metric: DisplayMetric): React.ReactNode {
  const value =
    metric.value === null || metric.value === undefined
      ? '—'
      : metric.key === 'accuracy'
        ? `${(Math.abs(metric.value) <= 1 ? metric.value * 100 : metric.value).toFixed(2)}%`
        : `${metric.value.toFixed(4)}`
  return (
    <>
      <span className="text-lg font-bold text-foreground font-mono">{value}</span>
      <div className="mt-0.5 text-[11px] leading-relaxed text-muted-foreground">
        <strong>Evidence:</strong> {metric.evidence_class}{' · '}
        <strong>Scope:</strong> {metric.scope}
      </div>
      {metric.note && (
        <div className="mt-0.5 text-[11px] text-text-subtle">
          <strong>Note:</strong> {metric.note}
        </div>
      )}
    </>
  )
}

function metricMissing(metric: DisplayMetric): React.ReactNode {
  return (
    <>
      <span className="text-lg font-bold text-foreground font-mono">—</span>
      <div className="mt-0.5 text-[11px] leading-relaxed text-muted-foreground">
        <strong>Evidence:</strong> {metric.evidence_class}{' · '}
        <strong>Scope:</strong> {metric.scope}{' · '}
        <strong>Note:</strong> not recorded
      </div>
    </>
  )
}

export default function About() {
  const { data: bootstrap, isPending, error, refetch } = useQuery({
    queryKey: ['bootstrap'],
    queryFn: api.bootstrap,
  })

  if (isPending || !bootstrap) {
    return <LoadingBlock rows={3} label="Loading About data" />
  }
  if (error) {
    return (
      <ErrorState
        message={error instanceof Error ? error.message : 'Failed to load About data.'}
        onRetry={refetch}
      />
    )
  }

  const capabilities = bootstrap.capabilities
  const routes: CapabilityRoute[] = capabilities.routes
  const { security_intelligence } = capabilities

  function familyStats(family: string) {
    return capabilities.algorithms[family] ?? EMPTY_FAMILY
  }

  function formatBadge(state: string | null) {
    const tone = state === 'selected' || state === 'dedicated' ? 'success' : state === 'partial' || state === 'candidate' ? 'warning' : state === 'unavailable' ? 'neutral' : 'info'
    return <StatusBadge tone={tone}>{state ?? '—'}</StatusBadge>
  }

  function enforcementLabel(mode: string | null | undefined): string {
    if (!mode) return ''
    const normalized = mode.toLowerCase()
    if (normalized === 'report_only') return 'Report only'
    if (normalized === 'enforced') return 'Enforced'
    return mode
  }

  function formatVersion(version: string | null | undefined): string {
    if (!version) return '—'
    let stripped = version.replace(/^0\./, '')
    const parts = stripped.split('.')
    while (parts.length < 3) {
      stripped += '.0'
      parts.push('0')
    }
    return stripped
  }

  return (
    <Stagger className="space-y-8">
      <PageHeader
        index="06"
        eyebrow="About MalGuard"
        title="Service architecture"
        lede="Static-analysis malware triage with route-specific machine-learning scoring. Each production route records its own selected candidate and enforcement mode; there is no single global model."
      />

      <Panel
        eyebrow="Runtime"
        title="Service overview"
        note="Runtime values are read from the running process, not written into the page."
      >
        <DefinitionList
          items={[
            { label: 'Service version', value: bootstrap.runtime.app_version ?? '—', mono: true },
            { label: 'Python runtime', value: bootstrap.runtime.python_version ?? '—', mono: true },
            { label: 'Format groups', value: bootstrap.declared_format_count },
            { label: 'Accepted extensions', value: bootstrap.extension_count },
          ]}
        />
      </Panel>

      <section aria-labelledby="algorithm-families-heading">
        <h2 id="algorithm-families-heading" className="mg-section-title text-[15px]">01 / Algorithm families</h2>
        <p className="mt-1 text-[12px] leading-relaxed text-muted-foreground">
          These are the three advertised primary model families. The counts describe route
          coverage and candidate availability; they are not aggregate performance figures.
        </p>
        <div className="mt-4 grid gap-3 grid-cols-1 md:grid-cols-3">
          {FAMILIES.map((family) => {
            const stats = familyStats(family)
            return (
              <Panel
                key={family}
                eyebrow="Algorithm family"
                title={family}
                note={FAMILY_NOTES[family]}
              >
                <div className="grid grid-cols-2 gap-3">
                  <div className="mg-stat">
                    <span className="mg-num text-[20px] font-semibold leading-none text-ink">{stats.selected}</span>
                    <span className="mg-eyebrow mt-1">Selected routes</span>
                  </div>
                  <div className="mg-stat">
                    <span className="mg-num text-[20px] font-semibold leading-none text-ink">{stats.compatible}</span>
                    <span className="mg-eyebrow mt-1">Technically available</span>
                  </div>
                  <div className="mg-stat">
                    <span className="mg-num text-[20px] font-semibold leading-none text-ink">{stats.validated}</span>
                    <span className="mg-eyebrow mt-1">Validated routes</span>
                  </div>
                  <div className="mg-stat">
                    <span className="mg-num text-[20px] font-semibold leading-none text-ink">{stats.candidate_count}</span>
                    <span className="mg-eyebrow mt-1">Candidate records</span>
                  </div>
                </div>
              </Panel>
            )
          })}
        </div>
      </section>

      <section aria-labelledby="route-architecture-heading">
        <h2 id="route-architecture-heading" className="mg-section-title text-[15px]">02 / Route architecture</h2>
        <p className="mt-1 text-[12px] leading-relaxed text-muted-foreground">
          Every production route records its own selected candidate and enforcement mode.
          Validation metrics belong to the selected candidate and are never derived where
          missing.
        </p>
        <div className="mt-4 overflow-x-auto">
          {routes.length === 0 ? (
            <EmptyState title="No routes recorded" body="No production routes have been recorded yet." />
          ) : (
            <Table className="mg-table">
              <TableCaption className="sr-only">Route architecture: selected candidate and enforcement by production route</TableCaption>
              <TableHeader>
                <TableRow>
                  <TableHead scope="col">Route</TableHead>
                  <TableHead scope="col">File type</TableHead>
                  <TableHead scope="col">Selected candidate</TableHead>
                  <TableHead scope="col">Algorithm</TableHead>
                  <TableHead scope="col" className="w-24">Enforcement</TableHead>
                  <TableHead scope="col" className="w-24">Selection status</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {routes.map((entry) => (
                  <TableRow key={entry.route} data-route={entry.route}>
                    <TableHead scope="row" className="font-medium text-foreground min-w-0">
                      {entry.route}
                    </TableHead>
                    <TableCell className="font-mono text-[11px]">{entry.file_type}</TableCell>
                    <TableCell className="mg-mono min-w-0">
                      {entry.selected_candidate ?? '—'}
                      {entry.version && (
                        <div className="mt-0.5 text-[10px] font-normal text-text-subtle">
                          v{entry.version}
                        </div>
                      )}
                    </TableCell>
                    <TableCell className="font-mono text-[11px]">{entry.algorithm ?? '—'}</TableCell>
                    <TableCell className="min-w-0">
                      {formatBadge(entry.enforcement_mode)}
                    </TableCell>
                    <TableCell>
                      {formatBadge(entry.selection_status)}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </div>
      </section>

      <section aria-labelledby="format-capabilities-heading">
        <h2 id="format-capabilities-heading" className="mg-section-title text-[15px]">03 / Format capabilities</h2>
        <p className="mt-1 text-[12px] leading-relaxed text-muted-foreground">
          Static analysis and machine-learning state are independent capabilities. A model is
          listed as in use only when that format's route has selected it.
        </p>
        <div className="mt-4 overflow-x-auto">
          {capabilities.formats.length === 0 ? (
            <EmptyState title="No formats recorded" body="No supported file formats have been recorded yet." />
          ) : (
            <Table className="mg-table">
              <TableCaption className="sr-only">Static analysis and ML state by supported file format</TableCaption>
              <TableHeader>
                <TableRow>
                  <TableHead scope="col">Format</TableHead>
                  <TableHead scope="col">Supported Extensions</TableHead>
                  <TableHead scope="col" className="w-20">Static Analysis</TableHead>
                  <TableHead scope="col" className="w-20">ML Scoring</TableHead>
                  <TableHead scope="col">Model in Use</TableHead>
                  <TableHead scope="col">Algorithm / Version</TableHead>
                  <TableHead scope="col">Enforcement Mode</TableHead>
                  <TableHead scope="col">Model Maturity</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {capabilities.formats.map((format) => (
                  <TableRow key={format.id} data-format-id={format.id} data-ml-state={format.ml_state}>
                    <TableHead scope="row" className="font-medium text-foreground min-w-0">
                      {format.label}
                    </TableHead>
                    <TableCell className="min-w-0">
                      <div className="flex flex-wrap gap-1 mt-1">
                        {format.extensions.map((extension) => (
                          <span
                            key={extension}
                            className="inline-flex items-center gap-0.5 rounded-md border border-border bg-surface-2 px-2 py-0.5 text-[10px] font-medium text-text-subtle"
                          >
                            {extension}
                          </span>
                        ))}
                      </div>
                    </TableCell>
                    <TableCell className="text-[12px] text-text-subtle">
                      {format.static_analysis ? 'Available' : 'Not available'}
                    </TableCell>
                    <TableCell>
                      {formatBadge(format.ml_state ?? 'unavailable')}
                    </TableCell>
                    <TableCell className="mg-mono min-w-0">
                      {format.ml_state === 'selected' || format.ml_state === 'dedicated' || format.ml_state === 'partial' ? (
                        <div>{format.ml_candidate ?? '—'}</div>
                      ) : (
                        '—'
                      )}
                    </TableCell>
                    <TableCell className="mg-mono min-w-0">
                      {format.ml_state === 'selected' || format.ml_state === 'dedicated' || format.ml_state === 'partial' ? (
                        <div className="text-[10px] font-normal text-text-subtle">
                          {format.ml_algorithm ?? '—'} · v{formatVersion(format.ml_version)}
                        </div>
                      ) : (
                        '—'
                      )}
                    </TableCell>
                    <TableCell className="text-[12px] text-text-subtle">
                      {format.enforcement_mode ? enforcementLabel(format.enforcement_mode) : '—'}
                    </TableCell>
                    <TableCell className="text-[12px] text-text-subtle">
                      {format.experimental ? (
                        <span className="text-warning">Experimental</span>
                      ) : format.experimental === false ? (
                        <span className="text-muted-foreground">Production</span>
                      ) : (
                        <span className="text-muted-foreground">Not specified</span>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </div>
      </section>

      <section aria-labelledby="performance-evidence-heading">
        <h2 id="performance-evidence-heading" className="mg-section-title text-[15px]">04 / Performance evidence</h2>
        <p className="mt-1 text-[12px] leading-relaxed text-muted-foreground">
          A metric is shown only when it has been independently reproduced for the stated
          scope. Pooled or otherwise unverified figures are withheld. A null value renders as
          &ldquo;—&rdquo;.
        </p>
        <div className="mt-4 grid gap-4 grid-cols-1 md:grid-cols-2">
          <Panel eyebrow="Metric" title="Held-out accuracy">
            {bootstrap.accuracy.value === null ? metricMissing(bootstrap.accuracy) : metricDisplay(bootstrap.accuracy)}
          </Panel>
          <Panel eyebrow="Metric" title="ROC-AUC">
            {bootstrap.auc.value === null ? metricMissing(bootstrap.auc) : metricDisplay(bootstrap.auc)}
          </Panel>
        </div>
      </section>

      <section aria-labelledby="security-intelligence-heading">
        <h2 id="security-intelligence-heading" className="mg-section-title text-[15px]">05 / Security intelligence</h2>
        <div className="mt-4 space-y-3 text-[12px]">
          <div className="flex items-start gap-3">
            <span className="shrink-0 text-text-subtle">MISP configured</span>
            <span className="min-w-0 flex-1 text-foreground">
              {security_intelligence.misp_configured ? 'Yes' : 'No'}
            </span>
          </div>
          <div className="flex items-start gap-3">
            <span className="shrink-0 text-text-subtle">MISP enabled</span>
            <span className="min-w-0 flex-1 text-foreground">
              {security_intelligence.misp_enabled ? 'Yes' : 'No'}
            </span>
          </div>
          <p className="text-[11px] text-text-subtle">
            Threat-intelligence reachability is reported from the running process; no live
            queries are performed from this page.
          </p>
        </div>
      </section>
    </Stagger>
  )
}
