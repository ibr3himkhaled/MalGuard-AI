import type { AnalysisResult, Capabilities, CapabilityRoute, MatrixCell } from './types'

export const PRIMARY_FAMILIES = ['Random Forest', 'XGBoost', 'LightGBM'] as const

/** Plain-language selection status; the raw backend `active` is never shown alone. */
export function selectionLabel(route: CapabilityRoute): string {
  const gates = route.quality_gate_failures ?? []
  if (route.selection_status === 'unavailable' || !route.selected_candidate) {
    return 'Technically unavailable'
  }
  if (gates.length > 0 || route.selection_status === 'degraded') {
    return 'Degraded (provisional)'
  }
  if (route.selection_tier === 'provisional') {
    return 'Provisional'
  }
  if (route.comparison_status && route.comparison_status !== 'comparable') {
    return 'Insufficient evaluation evidence'
  }
  if (route.selection_tier === 'quality_pass' && route.comparison_status === 'comparable') {
    return 'Quality-approved'
  }
  return 'Provisional'
}

/**
 * Honest one-paragraph explanation. Gate failure and incomparable evidence are
 * independent facts about docm_ooxml, so both clauses can be present together.
 */
export function selectionSentence(route: CapabilityRoute, cells: MatrixCell[]): string {
  if (route.selection_status === 'unavailable' || !route.selected_candidate) {
    const recorded = cells.length > 0 ? ` (${cells.length} family cell${cells.length === 1 ? '' : 's'} recorded)` : ''
    return `No verified candidate is available for this route${recorded}; MalGuard could not make an automatic selection.`
  }
  const gates = route.quality_gate_failures ?? []
  const comparable = route.comparison_status === 'comparable'
  const clauses: string[] = []
  if (gates.length > 0) {
    clauses.push(
      'No candidate passed the quality requirements. This is the best available executable provisional candidate, not a quality-approved winner.',
    )
  }
  if (route.comparison_status && !comparable) {
    clauses.push(
      'Provisional operational selection — insufficient comparable evidence to establish a genuine performance winner.',
    )
  }
  if (gates.length === 0 && comparable) {
    clauses.push(
      `${route.algorithm ?? 'The selected algorithm'} passed the required quality gates using comparable validation evidence on this route.`,
    )
  }
  if (route.enforcement_mode === 'report_only') {
    clauses.push(
      'The score is report-only: it is recorded but not enforced, and does not affect the verdict or risk score.',
    )
  }
  return clauses.join(' ')
}

export function familyTotals(routes: CapabilityRoute[]): Record<string, number> {
  const totals: Record<string, number> = {}
  for (const family of PRIMARY_FAMILIES) totals[family] = 0
  for (const route of routes) {
    if (route.algorithm) totals[route.algorithm] = (totals[route.algorithm] ?? 0) + 1
  }
  return totals
}

export interface OverviewCounts {
  productionRoutes: number
  productionRoutesCovered: number
  modelRouteCombinations: number
  modelRouteCombinationsAvailable: number
  automaticSelections: number
  families: Record<string, number>
  selectionQuality: Capabilities['selection_quality']
}

/** Derive overview numbers from the loaded capabilities; no literal counters. */
export function overviewCounts(capabilities: Capabilities): OverviewCounts {
  const routes = capabilities.routes ?? []
  const matrix = capabilities.matrix ?? []
  return {
    productionRoutes: routes.length,
    productionRoutesCovered: new Set(
      matrix.filter((cell) => cell.technical_availability).map((cell) => cell.route),
    ).size,
    modelRouteCombinations: matrix.length,
    modelRouteCombinationsAvailable: matrix.filter((cell) => cell.technical_availability).length,
    automaticSelections: routes.filter((route) => Boolean(route.selected_candidate)).length,
    families: familyTotals(routes),
    selectionQuality: capabilities.selection_quality,
  }
}

/** Runtime fallback disclosure: name both candidates and the exact reason. */
export function fallbackSummary(result: AnalysisResult): string | null {
  const fallback = result.ml_fallback
  if (!fallback) return null
  const original = fallback.original_algorithm || fallback.original_candidate || 'the selected candidate'
  const executed = fallback.executed_algorithm || fallback.executed_candidate || result.model_name || 'another candidate'
  const originalCandidate = fallback.original_candidate ? ` (${fallback.original_candidate})` : ''
  const executedCandidate = fallback.executed_candidate ? ` (${fallback.executed_candidate})` : ''
  const reason = fallback.reason ? ` Reason: ${fallback.reason}.` : ''
  return `Runtime fallback: ${original}${originalCandidate} could not be used, so ${executed}${executedCandidate} was executed instead.${reason} The executed candidate is reported as-is, never relabelled.`
}

/** Never infer enforcement from model presence alone. */
export function enforcementSummary(result: AnalysisResult): string {
  // Prefer the backend's explicit decision; the basis/model-signal heuristic
  // remains only for records written before those fields existed.
  if (result.ml_enforcement_eligible === false) {
    const reason = result.ml_enforcement_reason ? ` — ${result.ml_enforcement_reason}` : ''
    return `Advisory - prediction recorded, not enforced${reason}`
  }
  if (result.ml_enforcement_eligible === true) {
    return 'Enforced - an approved model prediction may set the system verdict'
  }
  const basis = result.risk_score_basis ?? ''
  const hasModelSignal = (result.breakdown ?? []).some(
    (finding) => finding.evidence === 'model_signal',
  )
  if (/report.only|not enforced/i.test(basis) || !hasModelSignal) {
    return 'Report-only — score recorded, not enforced'
  }
  return 'Enforced — model signal contributes to the risk score'
}
