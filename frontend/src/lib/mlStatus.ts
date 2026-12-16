/**
 * One label for one ML state.
 *
 * A compatibility refusal (the selected model does not cover this language,
 * format or subtype) is not an execution failure. The API exposes the
 * structured state as `ml_inference_status`; older payloads only carry
 * `ml_error`, so that prose remains a fallback and never the primary source.
 */

export type MlStatusTone =
  | 'neutral'
  | 'success'
  | 'warning'
  | 'high'
  | 'critical'
  | 'info'

export interface MlStatusView {
  label: string
  tone: MlStatusTone
  detail: string | null
  /** A deliberate refusal, not an inference execution failure. */
  isRefusal: boolean
}

const LANGUAGE_STATUSES = new Set([
  'unsupported_language',
  'unknown_language',
  'ambiguous_language',
])

export function isLanguageRefusal(status: string | null | undefined): boolean {
  return status != null && LANGUAGE_STATUSES.has(status)
}

export function mlStatusView({
  status,
  error,
  hasModel,
  declined = false,
}: {
  status: string | null | undefined
  error: string | null | undefined
  hasModel: boolean
  declined?: boolean
}): MlStatusView {
  const detail = status === 'predicted' ? null : (error ?? null)

  switch (status) {
    case 'predicted':
    case 'completed':
      return { label: 'Scored', tone: 'info', detail: null, isRefusal: false }
    case 'unsupported_language':
      return { label: 'Unsupported language', tone: 'warning', detail, isRefusal: true }
    case 'unknown_language':
      return { label: 'Unknown language', tone: 'warning', detail, isRefusal: true }
    case 'ambiguous_language':
      return { label: 'Ambiguous language', tone: 'warning', detail, isRefusal: true }
    case 'model_inactive':
      return { label: 'Model inactive', tone: 'warning', detail, isRefusal: true }
    case 'withheld': {
      // A PE input can be deliberately withheld by its population gate. That
      // is still a refusal, but the specific reason is worth keeping.
      const outOfDomain = error != null && /validated domain/i.test(error)
      return outOfDomain
        ? { label: 'Out of validated domain', tone: 'warning', detail, isRefusal: true }
        : { label: 'Withheld', tone: 'warning', detail, isRefusal: true }
    }
    case 'inference_error':
      return { label: 'Inference error', tone: 'critical', detail, isRefusal: false }
    case 'unavailable':
      return { label: 'Inference unavailable', tone: 'critical', detail, isRefusal: false }
    case 'not_run':
      return { label: 'Not run', tone: 'neutral', detail, isRefusal: false }
    default:
      break
  }

  // Legacy payload without the structured status.
  if (error) {
    const outOfDomain = /validated domain/i.test(error)
    return {
      label: outOfDomain ? 'Out of validated domain' : 'Inference error',
      tone: outOfDomain ? 'warning' : 'critical',
      detail: error,
      isRefusal: outOfDomain,
    }
  }
  if (declined) {
    return { label: 'Declined', tone: 'warning', detail: null, isRefusal: true }
  }
  if (hasModel) {
    return { label: 'Scored', tone: 'info', detail: null, isRefusal: false }
  }
  return { label: 'Not available', tone: 'neutral', detail: null, isRefusal: false }
}
