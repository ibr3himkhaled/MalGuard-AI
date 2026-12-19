import {
  useCallback,
  useRef,
  useState,
  type DragEvent,
  type FormEvent,
} from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import {
  AlertCircle,
  ArrowRight,
  CheckCircle2,
  File as FileIcon,
  Loader2,
  UploadCloud,
  X,
} from 'lucide-react'
import { ApiError, api } from '@/lib/api'
import type { CapabilityFormat } from '@/lib/types'
import { Button } from '@/components/ui/button'
import { DefinitionList, ErrorState, LoadingBlock, PageHeader, Panel, StatusBadge } from '@/components/common'
import { Stagger } from '@/components/motion/Primitives'
import { cn, formatBytes } from '@/lib/utils'
import { enforcementSummary, fallbackSummary } from '@/lib/mlDashboard'
import { mlStatusView } from '@/lib/mlStatus'

const POLL_INTERVAL_MS = 700
const MAX_POLL_ATTEMPTS = 180

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

function mlScoringLabel(format: CapabilityFormat): string {
  switch (format.ml_state) {
    case 'selected': return 'Selected'
    case 'dedicated': return 'Dedicated service'
    case 'eligible': return 'Eligible - no model selected'
    case 'candidate': return 'Report only'
    case 'insufficient_evidence': return 'Static analysis only'
    case 'incompatible': return 'Incompatible — static analysis only'
    case 'retired': return 'Retired candidate — static analysis only'
    case 'historical': return 'Historical candidate — static analysis only'
    default: return 'Unavailable'
  }
}

function mlTone(state: string): 'neutral' | 'success' | 'warning' {
  switch (state) {
    case 'selected': return 'success'
    case 'dedicated': return 'success'
    case 'candidate': return 'warning'
    default: return 'neutral'
  }
}

function stageTone(status: string): 'neutral' | 'success' | 'critical' {
  switch (status) {
    case 'completed': return 'success'
    case 'failed': return 'critical'
    default: return 'neutral'
  }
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

function uploadErrorMessage(error: unknown, maxUploadMb: number | undefined): string {
  if (error instanceof ApiError) {
    switch (error.status) {
      case 413: return `The file exceeds the server's upload limit (${maxUploadMb ?? 0} MB).`
      case 422: return error.detail ?? 'The server could not process this file.'
      case 429: return 'Too many upload requests. Try again later.'
      default: return error.detail ?? 'The upload failed.'
    }
  }
  return 'The upload failed. Check your connection and try again.'
}

type Stage = { status: string; label: string; details: string[] }

type AnalysisResult =
  | { kind: 'complete'; analysisId: string }
  | { kind: 'failed'; message: string; analysisId?: string }

export default function Upload() {
  const { data: bootstrap, isLoading: loading, isError: bootstrapFailed, refetch: refreshBootstrap } = useQuery({
    queryKey: ['bootstrap'],
    queryFn: api.bootstrap,
  })

  const maxUploadMb = bootstrap?.max_upload_mb
  const formats: CapabilityFormat[] = bootstrap?.capabilities.formats ?? []
  const maxBytes = maxUploadMb != null ? maxUploadMb * 1024 * 1024 : 0
  const ready = maxUploadMb != null
  const accept = formats.flatMap((format) => format.extensions).join(',')

  const [selected, setSelected] = useState<File | null>(null)
  const [dragActive, setDragActive] = useState(false)
  const [fileError, setFileError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)
  const [stage, setStage] = useState<Stage | null>(null)
  const [analysisResult, setAnalysisResult] = useState<AnalysisResult | null>(null)
  const [uploadError, setUploadError] = useState<string | null>(null)
  const completedId = analysisResult?.kind === 'complete' ? analysisResult.analysisId : null
  const { data: decisionDetail, isPending: decisionPending } = useQuery({
    queryKey: ['analysis', completedId],
    queryFn: () => api.analysis(completedId ?? ''),
    enabled: completedId !== null,
  })
  const decision = decisionDetail?.result
  const routes = bootstrap?.capabilities.routes ?? []
  // Resolve by canonical route name: several routes can carry the same file
  // type (pe vs win64), so the first file-type match is not the route used.
  const formatRoute = decision
    ? routes.find((route) => route.route === decision.file_type)
    : undefined
  const selectionRoute = decision?.ml_selection_route
    ? routes.find((route) => route.route === decision.ml_selection_route)
    : undefined
  const fallbackText = decision ? fallbackSummary(decision) : null
  const executionStatus = decision
    ? mlStatusView({
        status: decision.ml_inference_status,
        error: decision.ml_error,
        hasModel: Boolean(decision.model_name),
        declined: !decision.model_name,
      })
    : null
  const fileInputRef = useRef<HTMLInputElement>(null)
  const submitRef = useRef<HTMLButtonElement>(null)
  const activeIdRef = useRef<string | null>(null)
  const fileMetaRef = useRef<{ name: string; type: string; size: number } | null>(null)

  const reset = useCallback(() => {
    setSelected(null)
    setFileError(null)
    setUploadError(null)
    setStage(null)
    setAnalysisResult(null)
    activeIdRef.current = null
    fileMetaRef.current = null
    if (fileInputRef.current) fileInputRef.current.value = ''
  }, [])

  const clearFile = useCallback(() => {
    setSelected(null)
    setFileError(null)
    setUploadError(null)
    setStage(null)
    setAnalysisResult(null)
    if (fileInputRef.current) fileInputRef.current.value = ''
  }, [])

  const openPicker = useCallback(() => {
    fileInputRef.current?.click()
  }, [])

  const handleFile = useCallback(
    (file: File) => {
      setSelected(file)
      setFileError(null)
      setUploadError(null)
      setStage(null)
      setAnalysisResult(null)
      if (maxBytes > 0 && file.size > maxBytes) {
        setFileError(`This file exceeds the ${maxUploadMb} MB upload limit. Choose a smaller file.`)
      }
      // The chosen file's card and the submit button sit just below the fold at
      // 1366x768, so the picker closing would otherwise look like nothing
      // happened. Reveal them, moving only as far as needed.
      requestAnimationFrame(() => {
        requestAnimationFrame(() => {
          const button = submitRef.current
          if (!button) return
          if (button.getBoundingClientRect().bottom <= window.innerHeight) return
          const reduce = typeof window.matchMedia === 'function'
            && window.matchMedia('(prefers-reduced-motion: reduce)').matches
          button.scrollIntoView({ block: 'nearest', behavior: reduce ? 'auto' : 'smooth' })
        })
      })
    },
    [maxBytes, maxUploadMb],
  )

  const handleChange = useCallback(
    (event: FormEvent<HTMLInputElement>) => {
      const file = event.currentTarget.files?.[0] ?? null
      if (!file) return
      handleFile(file)
    },
    [handleFile],
  )

  const handleDrop = useCallback(
    (event: DragEvent<HTMLDivElement>) => {
      event.preventDefault()
      const file = event.dataTransfer.files[0] ?? null
      if (file) handleFile(file)
    },
    [handleFile],
  )

  async function attemptUpload(file: File) {
    setSubmitting(true)
    setStage({ status: 'queued', label: 'Queued', details: ['Uploading file…'] })
    try {
      const response = await api.upload(file)
      activeIdRef.current = response.analysis_id
      fileMetaRef.current = { name: response.file_name, type: response.file_type, size: response.file_size }
      setStage({
        status: 'processing',
        label: 'Processing',
        details: [
          `File: ${response.file_name}`,
          `Type: ${response.file_type}`,
          `Size: ${formatBytes(response.file_size)}`,
          'Analysis in progress',
        ],
      })
      await followAnalysis(response.analysis_id)
    } catch (error) {
      setSubmitting(false)
      setUploadError(uploadErrorMessage(error, maxUploadMb))
    }
  }

  const followAnalysis = useCallback(async (analysisId: string) => {
    activeIdRef.current = analysisId
    let attempts = 0
    for (;;) {
      if (activeIdRef.current !== analysisId) {
        setSubmitting(false)
        return
      }
      if (attempts++ >= MAX_POLL_ATTEMPTS) break
      let status: { status: string; error?: string | null }
      try {
        status = await api.analysisStatus(analysisId)
      } catch (error) {
        setSubmitting(false)
        activeIdRef.current = null
        setUploadError(uploadErrorMessage(error, maxUploadMb))
        return
      }
      switch (status.status) {
        case 'completed':
          setSubmitting(false)
          activeIdRef.current = null
          setAnalysisResult({ kind: 'complete', analysisId })
          return
        case 'failed':
          setSubmitting(false)
          activeIdRef.current = null
          setAnalysisResult({
            kind: 'failed',
            message: status.error ?? 'The analysis engine stopped before producing a result.',
            analysisId,
          })
          return
        default:
          setStage({
            status: 'processing',
            label: 'Processing',
            details: fileMetaRef.current
              ? [
                  `File: ${fileMetaRef.current.name}`,
                  `Type: ${fileMetaRef.current.type}`,
                  `Size: ${formatBytes(fileMetaRef.current.size)}`,
                  'Analysis in progress',
                ]
              : ['Analysis in progress'],
          })
      }
      await sleep(POLL_INTERVAL_MS)
    }
    setSubmitting(false)
    activeIdRef.current = null
    setStage({
      status: 'processing',
      label: 'Processing',
      details: ['Still running — the analysis has not been cancelled.'],
    })
  }, [maxUploadMb])

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
      event.preventDefault()
      if (!ready) return
      if (!selected) {
        setFileError('Choose a file before starting an analysis.')
        return
      }
      if (maxBytes > 0 && selected.size > maxBytes) {
        setFileError(`This file exceeds the ${maxUploadMb} MB upload limit. Choose a smaller file.`)
        return
      }
      setFileError(null)
      setUploadError(null)
      setStage(null)
      setAnalysisResult(null)
      void attemptUpload(selected)
  }

  return (
    <Stagger className="mx-auto mt-6 max-w-4xl">
      <PageHeader
        index="02"
        eyebrow="File analysis"
        title="Upload a file"
        lede="Choose one file to analyse. Static-analysis support and ML scoring are listed by format below; only a selected model is used for ML scoring."
      />

      {bootstrapFailed ? (
        <ErrorState message="Could not load upload capabilities from the server." onRetry={refreshBootstrap} />
      ) : loading ? (
        <LoadingBlock label="Loading capabilities" />
      ) : (
        <>
          <Panel eyebrow="Select a file" title="Choose one file to analyse" note="Drag a file onto the dropzone, or click it to browse. The server validates type and size on upload.">
            <form onSubmit={handleSubmit} className="mt-4 space-y-4">
              <div
                role="button"
                tabIndex={0}
                aria-label="Choose a file to analyse"
                aria-describedby="dropzone-help"
                onClick={!submitting ? openPicker : undefined}
                onKeyDown={(event) => {
                  if (event.key === 'Enter' || event.key === ' ') {
                    event.preventDefault()
                    openPicker()
                  }
                }}
                onDragOver={(event) => {
                  event.preventDefault()
                  setDragActive(true)
                }}
                onDragLeave={() => setDragActive(false)}
                onDrop={handleDrop}
                className={cn(
                  'mg-dropzone flex flex-col items-center justify-center gap-2 p-8 text-center transition-colors duration-150',
                  dragActive && 'is-active',
                  submitting && 'opacity-60 pointer-events-none',
                )}
              >
                {selected ? (
                  <>
                    <FileIcon className="size-7 shrink-0 text-primary" aria-hidden="true" />
                    <span className="max-w-full truncate text-[14px] font-semibold text-ink" title={selected.name}>
                      {selected.name}
                    </span>
                    <span className="mg-mono text-[12px] text-ink-3">
                      {formatBytes(selected.size)} ·{' '}
                      <span className="text-signal underline underline-offset-2">choose a different file</span>
                    </span>
                  </>
                ) : (
                  <>
                    <UploadCloud className="size-7 shrink-0 text-signal" aria-hidden="true" />
                    <span className="text-[14px] font-semibold text-ink">Drop a file to analyse</span>
                    <span className="mg-mono text-[12px] text-ink-3">
                      or <span className="text-signal underline underline-offset-2">browse local files</span>
                    </span>
                  </>
                )}
                <input
                  ref={fileInputRef}
                  id="fileInput"
                  type="file"
                  accept={accept}
                  className="sr-only"
                  tabIndex={-1}
                  aria-hidden="true"
                  disabled={!ready || submitting}
                  onChange={handleChange}
                />
              </div>
              <p id="dropzone-help" className="text-[12px] leading-relaxed text-text-subtle">
                Choose a file up to {maxUploadMb} MB. Press Enter or Space to open the file picker.
              </p>
              {selected && (
                <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 rounded-md border border-border bg-surface-2 p-3">
                  <div className="flex items-center gap-2.5">
                    <FileIcon className="size-4 shrink-0 text-primary" aria-hidden="true" />
                    <div className="min-w-0">
                      <div className="font-medium text-foreground truncate" title={selected.name}>
                        {selected.name}
                      </div>
                      <div className="text-[12px] text-text-subtle">
                        {formatBytes(selected.size)} · limit {maxUploadMb} MB
                      </div>
                    </div>
                  </div>
                  <Button variant="ghost" size="icon-sm" disabled={submitting} onClick={clearFile} aria-label="Remove the selected file">
                    <X className="size-3.5" aria-hidden="true" />
                  </Button>
                </div>
              )}
              {fileError && (
                <div className="mg-error">
                  <AlertCircle className="mr-2 size-3.5 shrink-0" aria-hidden="true" />
                  {fileError}
                </div>
              )}
              {uploadError && (
                <ErrorState
                  message={uploadError}
                  onRetry={selected ? () => void attemptUpload(selected) : undefined}
                />
              )}
              <Button
                ref={submitRef}
                type="submit"
                disabled={!ready || !selected || submitting || (maxBytes > 0 && selected.size > maxBytes)}
                aria-busy={submitting}
                className="w-full sm:w-auto"
              >
                {submitting ? (
                  <>
                    <Loader2 className="mr-2 size-3.5 animate-spin" aria-hidden="true" />
                    Uploading…
                  </>
                ) : (
                  'Analyze file'
                )}
              </Button>
            </form>
          </Panel>

          <div className="mg-section">
            <Panel
              eyebrow="Reference"
              title="Formats and coverage"
              note="A format can support static analysis without ML scoring. Only a selected model is used for scoring."
              collapsible
              defaultOpen={false}
            >
              <div className="mg-table-wrap">
                <table className="mg-table">
                  <caption className="sr-only">Static analysis and ML scoring availability by file format</caption>
                  <thead>
                    <tr>
                      <th scope="col">Format</th>
                      <th scope="col">Static analysis</th>
                      <th scope="col">ML scoring</th>
                      <th scope="col">Model</th>
                      <th scope="col">Enforcement</th>
                      <th scope="col">Maturity</th>
                    </tr>
                  </thead>
                  <tbody>
                    {formats.map((format) => (
                      <tr key={format.id}>
                        <th scope="row" className="min-w-0 font-medium text-ink">
                          <div>{format.label}</div>
                          <div className="mt-1 flex flex-wrap gap-1">
                            {format.extensions.map((extension) => (
                              <span
                                key={extension}
                                className="mg-mono rounded border border-line bg-surface-2 px-1.5 py-0.5 text-ink-3"
                              >
                                {extension}
                              </span>
                            ))}
                          </div>
                        </th>
                        <td>
                          {format.static_analysis ? (
                            <span className="text-success">Available</span>
                          ) : (
                            <span className="text-ink-3">Not available</span>
                          )}
                        </td>
                        <td
                          title={
                            format.ml_state === 'dedicated'
                              ? 'ML scoring through a dedicated inference service outside the central model registry.'
                              : undefined
                          }
                        >
                          <StatusBadge tone={mlTone(format.ml_state)}>{mlScoringLabel(format)}</StatusBadge>
                        </td>
                        <td className="min-w-0">
                          {format.ml_state === 'selected' || format.ml_state === 'dedicated' ? (
                            <div>
                              <div className="truncate text-ink">{format.ml_candidate ?? '—'}</div>
                              <div className="mg-mono text-ink-3">
                                {format.ml_algorithm ?? '—'} · v{formatVersion(format.ml_version)}
                              </div>
                            </div>
                          ) : (
                            <span className="text-ink-3">—</span>
                          )}
                        </td>
                        <td className="text-ink-2">
                          {format.enforcement_mode ? enforcementLabel(format.enforcement_mode) : '—'}
                        </td>
                        <td>
                          {format.experimental ? (
                            <StatusBadge tone="warning">Experimental</StatusBadge>
                          ) : format.experimental === false ? (
                            <span className="text-ink-3">Production</span>
                          ) : (
                            <span className="text-ink-3">Not specified</span>
                          )}
                        </td>
                      </tr>
                    ))}
                    {formats.length === 0 && (
                      <tr>
                        <td colSpan={6} className="text-ink-3">No supported formats recorded.</td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
              <p className="mt-4 text-[12px] leading-relaxed text-ink-3">
                Maximum file size: {maxUploadMb} MB. Uploaded samples are deleted after analysis; analysis metadata is retained.
              </p>
            </Panel>
          </div>


          {stage && !analysisResult && (
            <section role="status" aria-live="polite" aria-atomic="true" className="mg-panel mt-4">
              <div className="mg-panel-head"><div className="mg-panel-tag">{stage.label}</div></div>
              <div className="mg-panel-body">
              <div className="flex items-center gap-2">
                <h3 className="text-[14px] font-semibold text-ink">{stage.label}</h3>
                <StatusBadge tone={stageTone(stage.status)}>{stage.label}</StatusBadge>
              </div>
              <ul className="mt-2 space-y-1 font-mono text-[12px] text-ink-2">
                {stage.details.map((detail, index) =>
                  detail ? <li key={index}>{detail}</li> : null,
                )}
              </ul>
              </div>
            </section>
          )}

          {analysisResult?.kind === 'complete' && (
            <>
              <section className="mg-result mg-result-success mt-4" aria-live="polite">
                <div className="flex items-center gap-2">
                  <CheckCircle2 className="size-3.5 shrink-0" aria-hidden="true" />
                  <h3 className="text-[14px] font-semibold">Analysis complete</h3>
                </div>
                <p className="mt-1 text-[12px] opacity-80">The file is ready for investigation.</p>
                <Link
                  to={`/dashboard/analysis/${analysisResult.analysisId}`}
                  className="mg-btn mg-btn-primary mg-btn-sm mt-3"
                >
                  <ArrowRight className="size-3.5" aria-hidden="true" />
                  Open analysis
                </Link>
              </section>

              <Panel
                className="mt-4"
                eyebrow="Automatic ML Decision"
                title="How this file was analysed"
                note="The route and algorithm were resolved by the backend from the file itself. No manual selection was made."
              >
                {decisionPending || !decision ? (
                  <LoadingBlock rows={3} label="Loading automatic decision" />
                ) : (
                  <>
                    <DefinitionList
                      items={[
                        { label: 'Detected file type', value: <span className="mg-mono">{decision.file_type}</span> },
                        ...(decision.file_type === 'pe'
                          ? [{ label: 'Architecture', value: <span>{decision.pe_subtype_label ?? 'Not recorded'}</span> }]
                          : []),
                        {
                          label: 'Format route',
                          value: formatRoute
                            ? <span>{formatRoute.display?.name ?? formatRoute.route}<span className="mg-mono ml-2 text-text-subtle">{formatRoute.route}</span></span>
                            : <span className="mg-mono">{decision.file_type}</span>,
                        },
                        ...(decision.ml_selection_route && decision.ml_selection_route !== decision.file_type
                          ? [{
                              label: 'Subtype route',
                              value: selectionRoute
                                ? <span>{selectionRoute.display?.name ?? selectionRoute.route}<span className="mg-mono ml-2 text-text-subtle">{selectionRoute.route}</span></span>
                                : <span className="mg-mono">{decision.ml_selection_route}</span>,
                            }]
                          : []),
                        {
                          label: 'Selected model',
                          value: <span className="mg-mono">{decision.ml_selected_model ?? 'Not recorded'}{decision.ml_selected_version ? ` v${decision.ml_selected_version}` : ''}</span>,
                        },
                        ...(decision.ml_selection_status
                          ? [{ label: 'Selection status', value: decision.ml_selection_status }]
                          : []),
                        {
                          label: 'Execution status',
                          value: (
                            <StatusBadge tone={executionStatus?.tone ?? 'neutral'}>
                              {executionStatus?.label ?? 'Not available'}
                            </StatusBadge>
                          ),
                        },
                        {
                          label: 'Executed model',
                          value: <span className="mg-mono">{decision.model_name ?? '—'}{decision.model_version ? ` v${decision.model_version}` : ''}</span>,
                        },
                        { label: 'Enforcement', value: enforcementSummary(decision) },
                        ...(decision.ml_error
                          ? [{ label: 'Execution note', value: decision.ml_error }]
                          : []),
                      ]}
                    />
                    {fallbackText && (
                      <p className="mg-error mt-3" role="note">{fallbackText}</p>
                    )}
                  </>
                )}
              </Panel>
            </>
          )}

          {analysisResult?.kind === 'failed' && (
            <section className="mg-result mg-result-critical mt-4" role="alert" aria-live="assertive">
              <div className="flex items-center gap-2">
                <AlertCircle className="size-3.5 shrink-0" aria-hidden="true" />
                <h3 className="text-[14px] font-semibold">Analysis failed</h3>
              </div>
              <p className="mt-1 text-[12px] opacity-80">{analysisResult.message}</p>
              {analysisResult.analysisId && (
                <Link
                  to={`/dashboard/analysis/${analysisResult.analysisId}`}
                  className="mg-btn mg-btn-outline mg-btn-sm mt-3"
                >
                  Open analysis
                </Link>
              )}
              <Button variant="ghost" size="xs" className="mt-3 sm:mt-0" onClick={reset}>
                Try another file
              </Button>
            </section>
          )}
        </>
      )}
    </Stagger>
  )
}
