import { useMemo } from 'react'
import { Panel, StatusBadge, toneForRisk } from '@/components/common'
import { EChart } from './EChart'
import { capitalize } from '@/lib/utils'
import type { DashboardSummary } from '@/lib/types'

const cssVar = (name: string, fallback: string): string => {
  if (typeof document === 'undefined') return fallback
  const value = getComputedStyle(document.documentElement).getPropertyValue(name).trim()
  return value || fallback
}

const tokens = () => ({
  foreground: cssVar('--color-foreground', '#E8EEF5'),
  muted: cssVar('--color-muted-foreground', '#A3B1C2'),
  subtle: cssVar('--color-text-subtle', '#8A99AD'),
  border: cssVar('--color-border', '#29384D'),
  card: cssVar('--color-card', '#101A2B'),
  accent: cssVar('--color-primary', '#38B6C8'),
  critical: cssVar('--color-critical', '#F87171'),
  high: cssVar('--color-high', '#F97316'),
  warning: cssVar('--color-warning', '#F59E0B'),
  success: cssVar('--color-success', '#22C55E'),
})

type AxisTooltipParams = Array<{ name?: unknown; seriesName?: unknown; value?: unknown }>
type ItemTooltipParams = { name?: unknown; value?: unknown } | null

const severityOrder: string[] = ['critical', 'high', 'medium', 'low']

function riskColor(name: string): string {
  const { critical, high, warning, success, subtle } = tokens()
  switch (name.toLowerCase()) {
    case 'critical':
      return critical
    case 'high':
      return high
    case 'medium':
      return warning
    case 'low':
      return success
    default:
      return subtle
  }
}

function trendOption(trend: NonNullable<DashboardSummary['trend']>, reducedMotion: boolean) {
  const { labels, total, malware } = trend
  const { foreground, muted, subtle, border, card, accent } = tokens()
  return {
    animation: !reducedMotion,
    backgroundColor: 'transparent',
    grid: { left: 36, right: 16, top: 16, bottom: 36, containLabel: true },
    tooltip: {
      trigger: 'axis',
      renderMode: 'richText',
      confine: true,
      borderWidth: 1,
      borderColor: border,
      backgroundColor: card,
      textStyle: { color: foreground, fontSize: 12 },
      rich: {
        date: { color: subtle, fontSize: 11, padding: [0, 0, 2, 0] },
        lbl: { color: muted, fontSize: 11 },
        val: { color: foreground, fontSize: 12, fontWeight: 'bold' },
      },
      formatter: (params: AxisTooltipParams): string => {
        if (!params.length) return ''
        const parts = [`{date|${String(params[0]?.name ?? '')}}`]
        for (const param of params) {
          parts.push(`{lbl|${String(param.seriesName ?? '')}} {val|${Number(param.value ?? 0)}}`)
        }
        return parts.join('  ·  ')
      },
    },
    xAxis: {
      type: 'category',
      data: labels,
      axisLine: { show: false },
      axisTick: { show: false },
      axisLabel: { color: subtle, fontSize: 11 },
    },
    yAxis: {
      type: 'value',
      axisLine: { show: false },
      axisTick: { show: false },
      axisLabel: { color: subtle, fontSize: 11 },
      splitLine: { lineStyle: { color: border, width: 1 } },
    },
    series: [
      {
        name: 'Analyses',
        type: 'bar',
        data: total,
        barWidth: 20,
        itemStyle: { color: muted },
        label: { show: true, position: 'top', color: foreground, fontSize: 10 },
      },
      {
        name: 'Malware',
        type: 'line',
        data: malware,
        symbolSize: 5,
        itemStyle: { color: accent },
        lineStyle: { width: 2, color: accent },
        label: { show: true, position: 'top', color: accent, fontSize: 10 },
      },
    ],
  }
}

function riskOption(values: Record<string, number>, reducedMotion: boolean) {
  const entries = Object.entries(values)
    .filter(([, count]) => count > 0)
    .sort(([nameA], [nameB]) => {
      const tierA = severityOrder.indexOf(nameA)
      const tierB = severityOrder.indexOf(nameB)
      if (tierA !== tierB) return tierA - tierB
      return values[nameB] - values[nameA] || nameA.localeCompare(nameB)
    })
  const total = entries.reduce((sum, [, count]) => sum + count, 0)
  const { foreground, muted, subtle, border, card } = tokens()
  const categories = entries.map(([name]) => capitalize(name)).reverse()
  return {
    animation: !reducedMotion,
    backgroundColor: 'transparent',
    grid: { left: 72, right: 24, top: 16, bottom: 36, containLabel: true },
    tooltip: {
      trigger: 'item',
      renderMode: 'richText',
      confine: true,
      borderWidth: 1,
      borderColor: border,
      backgroundColor: card,
      textStyle: { color: foreground, fontSize: 12 },
      rich: {
        lbl: { color: foreground, fontSize: 12, fontWeight: 'bold' },
        val: { color: muted, fontSize: 11 },
        pct: { color: subtle, fontSize: 11 },
      },
      formatter: (param: ItemTooltipParams): string => {
        if (!param) return ''
        const name = String(param.name ?? '')
        const value = Number(param.value ?? 0)
        const share = total ? (value / total) * 100 : 0
        return `{lbl|${name}} {val|${value} analyses} {pct|${share.toFixed(1)}%}`
      },
    },
    xAxis: {
      type: 'value',
      min: 0,
      axisLine: { show: false },
      axisTick: { show: false },
      axisLabel: { color: subtle, fontSize: 11 },
      splitLine: { lineStyle: { color: border, width: 1 } },
    },
    yAxis: {
      type: 'category',
      data: categories,
      axisLine: { show: false },
      axisTick: { show: false },
      axisLabel: { color: foreground, fontSize: 11 },
    },
    series: [
      {
        name: 'Analyses',
        type: 'bar',
        data: entries.map(([name, count]) => ({ value: count, itemStyle: { color: riskColor(name) } })),
        label: { show: true, position: 'right', color: foreground, fontSize: 11 },
      },
    ],
  }
}

export function TrendChart({ trend, reducedMotion }: { trend: DashboardSummary['trend']; reducedMotion: boolean }) {
  const { labels, total, malware, scope } = trend
  const hasData = labels.length > 0
  const analysesTotal = total.reduce((sum, value) => sum + value, 0)
  const malwareTotal = malware.reduce((sum, value) => sum + value, 0)
  const option = useMemo(() => trendOption(trend, reducedMotion), [trend, reducedMotion])

  return (
    <Panel eyebrow="Trend" title="10-day analysis trend" note={scope}>
      {hasData ? (
        <EChart option={option} label="Ten-day analyses and malware trend" />
      ) : (
        <p className="mt-4 text-[11px] text-text-subtle">No trend data recorded for this period.</p>
      )}
      <table className="mg-table">
        <caption className="mt-2 text-[11px] font-semibold text-text-subtle">Daily counts</caption>
        <thead>
          <tr>
            <th scope="col">Date</th>
            <th scope="col" className="text-right">
              Analyses
            </th>
            <th scope="col" className="text-right">
              Malware
            </th>
          </tr>
        </thead>
        <tbody>
          {labels.map((label, index) => (
            <tr key={label}>
              <td>
                <span className="font-mono text-[12px]">{label}</span>
              </td>
              <td className="text-right font-mono text-[12px]">{String(total[index] ?? 0)}</td>
              <td className="text-right font-mono text-[12px] text-text-subtle">
                {String(malware[index] ?? 0)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="mt-3 text-[11px] leading-relaxed text-text-subtle">
        Over the period, {analysesTotal} analyses were recorded and {malwareTotal} were classified as malware.
      </p>
    </Panel>
  )
}

export function RiskChart({ risk, reducedMotion }: { risk: DashboardSummary['risk']; reducedMotion: boolean }) {
  const { values, scope } = risk
  const entries = Object.entries(values)
    .filter(([, count]) => count > 0)
    .sort(([nameA], [nameB]) => {
      const tierA = severityOrder.indexOf(nameA)
      const tierB = severityOrder.indexOf(nameB)
      if (tierA !== tierB) return tierA - tierB
      return values[nameB] - values[nameA] || nameA.localeCompare(nameB)
    })
  const total = entries.reduce((sum, [, count]) => sum + count, 0)
  const hasData = entries.length > 0
  const highRisk = entries
    .filter(([name]) => ['critical', 'high'].includes(name.toLowerCase()))
    .reduce((sum, [, count]) => sum + count, 0)
  const option = useMemo(() => riskOption(values, reducedMotion), [values, reducedMotion])

  return (
    <Panel eyebrow="Risk" title="Risk distribution" note={scope}>
      {hasData ? (
        <EChart option={option} label="Risk distribution across recent analyses" />
      ) : (
        <p className="mt-4 text-[11px] text-text-subtle">No risk data recorded for this period.</p>
      )}
      <table className="mg-table">
        <caption className="mt-2 text-[11px] font-semibold text-text-subtle">Risk levels</caption>
        <thead>
          <tr>
            <th scope="col">Risk level</th>
            <th scope="col" className="text-right">
              Analyses
            </th>
            <th scope="col" className="text-right">
              Share
            </th>
          </tr>
        </thead>
        <tbody>
          {entries.map(([name, count]) => {
            const share = total ? (count / total) * 100 : 0
            return (
              <tr key={name}>
                <td>
                  <StatusBadge tone={toneForRisk(name)}>{capitalize(name)}</StatusBadge>
                </td>
                <td className="text-right font-mono text-[12px]">{count}</td>
                <td className="text-right text-[12px] text-text-subtle">{share.toFixed(1)}%</td>
              </tr>
            )
          })}
        </tbody>
      </table>
      <p className="mt-3 text-[11px] leading-relaxed text-text-subtle">
        {total} scored analyses across {entries.length} risk levels, {highRisk} of which carry high or critical risk.
      </p>
    </Panel>
  )
}
