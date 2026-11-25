import { describe, expect, it } from 'vitest'
import type { AnalysisResult, Capabilities, CapabilityRoute } from './types'
import {
  enforcementSummary,
  familyTotals,
  fallbackSummary,
  overviewCounts,
  selectionLabel,
  selectionSentence,
} from './mlDashboard'

const base = {
  route: 'docm_ooxml',
  algorithm: 'LightGBM',
  selected_candidate: 'docm_candidate',
  selection_status: 'degraded',
  selection_tier: 'provisional',
  comparison_status: 'incomparable',
  quality_gate_failures: ['false_positive_rate 1.0 exceeds cap'],
  enforcement_mode: 'report_only',
  selection_reason: 'provisional executable candidate',
} as unknown as CapabilityRoute

describe('selection wording', () => {
  it('uses plain language for degraded selections', () => {
    expect(selectionLabel(base)).toMatch(/provisional/i)
  })

  it('never claims a proven winner for incomparable evidence', () => {
    const text = selectionSentence(base, [])
    expect(text).toMatch(/insufficient comparable evidence/i)
    expect(text).not.toMatch(/proven|outperform/i)
  })

  it('marks failed quality gates on a selected candidate', () => {
    expect(selectionSentence(base, [])).toMatch(/no candidate passed/i)
  })

  it('labels an unavailable route without implying a selection', () => {
    const route = {
      ...base,
      selected_candidate: null,
      selection_status: 'unavailable',
      quality_gate_failures: [],
      comparison_status: null,
    } as unknown as CapabilityRoute
    expect(selectionLabel(route)).toMatch(/unavailable/i)
    expect(selectionSentence(route, [])).toMatch(/no verified candidate/i)
  })
})

describe('overview derivation', () => {
  it('counts family wins from the route records', () => {
    const routes = ['Random Forest', 'XGBoost', 'LightGBM', 'Random Forest'].map(
      (algorithm) => ({ ...base, algorithm }) as unknown as CapabilityRoute,
    )
    const totals = familyTotals(routes)
    expect(totals['Random Forest']).toBe(2)
    expect(Object.values(totals).reduce((a, b) => a + b, 0)).toBe(4)
  })

  it('derives every overview number from capabilities without hardcoded counters', () => {
    const caps = {
      routes: [base, { ...base, route: 'pdf', algorithm: 'XGBoost' }],
      matrix: [
        { route: 'docm_ooxml', technical_availability: true },
        { route: 'pdf', technical_availability: true },
        { route: 'elf', technical_availability: false },
      ],
      selection_quality: {
        quality_approved: 0,
        provisional: 2,
        insufficient_evidence: 1,
        with_problems: 1,
        total: 2,
      },
      matrix_algorithms: {},
    } as unknown as Capabilities
    const counts = overviewCounts(caps)
    expect(counts.productionRoutes).toBe(2)
    expect(counts.productionRoutesCovered).toBe(2)
    expect(counts.modelRouteCombinations).toBe(3)
    expect(counts.modelRouteCombinationsAvailable).toBe(2)
    expect(counts.automaticSelections).toBe(2)
    expect(counts.selectionQuality.total).toBe(2)
  })
})

describe('file-specific decision disclosure', () => {
  it('names original and executed candidate when a fallback occurred', () => {
    const result = {
      model_name: 'rf_candidate',
      model_version: '2.0.0',
      ml_fallback: {
        original_algorithm: 'Random Forest',
        original_candidate: 'rf_candidate@v1.0.0',
        executed_algorithm: 'XGBoost',
        executed_candidate: 'xgb_candidate@v1.0.0',
        reason: 'model load failed',
      },
    } as unknown as AnalysisResult
    const text = fallbackSummary(result)
    expect(text).toMatch(/Random Forest/)
    expect(text).toMatch(/XGBoost/)
    expect(text).toMatch(/model load failed/)
  })

  it('is silent when no fallback occurred', () => {
    expect(fallbackSummary({ model_name: 'rf_candidate' } as AnalysisResult)).toBeNull()
  })

  it('states report-only explicitly', () => {
    const text = enforcementSummary({
      risk_score_basis: 'static analysis indicators only; the model score is report-only and was not enforced',
      breakdown: [],
    } as unknown as AnalysisResult)
    expect(text).toMatch(/report-only/i)
    expect(text).toMatch(/not enforced/i)
  })

  it('does not claim enforcement from model presence alone', () => {
    const text = enforcementSummary({
      risk_score_basis: 'static analysis plus model signal',
      breakdown: [],
    } as unknown as AnalysisResult)
    expect(text).toMatch(/report-only/i)
  })
})
