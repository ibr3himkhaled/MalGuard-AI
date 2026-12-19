import { useMemo } from 'react'
import { Panel, RiskBadge } from '@/components/common'
import { Disclosure } from '@/components/motion/Primitives'
import { EChart } from './EChart'
import type { DashboardSummary } from '@/lib/types'

const cssVar = (name: string, fallback: string): string => {
  if (typeof document === 'undefined') return fallback
  const value = getComputedStyle(document.documentElement).getPropertyValue(name).trim()
  return value || fallback
}

const tokens = () => ({
  foreground: cssVar('--text', '#edf1f7'),
  muted: cssVar('--text-2', '#aab4c2'),
  subtle: cssVar('--text-3', '#8b95a4'),
  border: cssVar('--line', '#232830'),
  card: cssVar('--surface', '#101318'),
  accent: cssVar('--accent', '#5fd4e8'),
  critical: cssVar('--critical', '#ff6b6b'),
})

type AxisTooltipParams = Array<{ name?: unknown; seriesName?: unknown; value?: unknown }>

const severityOrder: string[] = ['critical', 'high', 'medium', 'low', 'minimal']

function trendOption(trend: NonNullable<DashboardSummary['trend']>, reducedMotion: boolean) {
  const { labels, total, malware } = trend
  const { foreground, muted, subtle, border, card, critical } = tokens()
  return {
    animation: !reducedMotion,
    backgroundColor: 'transparent',
    grid: { left: 8, right: 8, top: 20, bottom: 28, containLabel: true },
    tooltip: {
      trigger: 'axis',
      renderMode: 'richText',
      confine: true,
      borderWidth: 1,
      borderColor: border,
      backgroundColor: card,
      textStyle: { color: foreground, fontSize: 12 },
      rich: {
        date: { color: subtle, fontSize: 12, padding: [0, 0, 2, 0] },
        lbl: { color: muted, fontSize: 12 },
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
      axisLabel: { color: subtle, fontSize: 12, hideOverlap: true },
    },
    yAxis: {
      type: 'value',
      axisLine: { show: false },
      axisTick: { show: false },
      axisLabel: { color: subtle, fontSize: 12 },
      splitLine: { lineStyle: { color: border, width: 1 } },
    },
    series: [
      {
        name: 'Analyses',
        type: 'bar',
        data: total,
        barWidth: 18,
        itemStyle: { color: muted },
        label: { show: false },
      },
      {
        name: 'Malware',
        type: 'line',
        data: malware,
        symbolSize: 5,
        itemStyle: { color: critical },
        lineStyle: { width: 2, color: critical },
        label: { show: false },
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
  const windowDays = labels.length

  return (
    <Panel
      eyebrow="Trend"
      title={windowDays ? `${windowDays}-day analysis trend` : 'Analysis trend'}
      note={scope}
    >
      {hasData ? (
        <EChart option={option} label={`Analyses and malware per day over ${windowDays} days`} />
      ) : (
        <p className="text-[14px] text-ink-3">No trend data recorded for this period.</p>
      )}
      <Disclosure title="Daily counts" meta={windowDays ? `${windowDays}-day table` : 'table'} className="mt-4">
        <table className="mg-table">
          <caption>Daily counts</caption>
          <thead>
            <tr>
              <th scope="col">Date</th>
              <th scope="col" className="text-right">Analyses</th>
              <th scope="col" className="text-right">Malware</th>
            </tr>
          </thead>
          <tbody>
            {labels.map((label, index) => (
              <tr key={label}>
                <td>{label}</td>
                <td className="text-right">{String(total[index] ?? 0)}</td>
                <td className="text-right text-ink-3">{String(malware[index] ?? 0)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Disclosure>
      <p className="mt-4 text-[14px] leading-relaxed text-ink-3">
        Over the period, {analysesTotal} analyses were recorded and {malwareTotal} were classified as malware.
      </p>
    </Panel>
  )
}

/**
 * Risk levels are five ordered categories, so they are shown as a ramp with a
 * count beside each step. No verdict hue is used here: a critical risk is a
 * magnitude, not a second alarm.
 */
export function RiskChart({ risk }: { risk: DashboardSummary['risk'] }) {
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
  const highRisk = entries
    .filter(([name]) => ['critical', 'high'].includes(name.toLowerCase()))
    .reduce((sum, [, count]) => sum + count, 0)

  return (
    <Panel eyebrow="Risk" title="Risk distribution" note={scope}>
      {entries.length === 0 ? (
        <p className="text-[14px] text-ink-3">No risk data recorded for this period.</p>
      ) : (
        <table className="mg-table">
          <caption>Risk levels</caption>
          <thead>
            <tr>
              <th scope="col">Risk level</th>
              <th scope="col" className="text-right">Analyses</th>
              <th scope="col" className="text-right">Share</th>
            </tr>
          </thead>
          <tbody>
            {entries.map(([name, count]) => {
              const share = total ? (count / total) * 100 : 0
              return (
                <tr key={name}>
                  <td><RiskBadge level={name} /></td>
                  <td className="text-right">{count}</td>
                  <td className="text-right text-ink-3">{share.toFixed(1)}%</td>
                </tr>
              )
            })}
          </tbody>
        </table>
      )}
      <p className="mt-4 text-[14px] leading-relaxed text-ink-3">
        {total} scored analyses across {entries.length} risk levels, {highRisk} of which carry high or critical risk.
      </p>
    </Panel>
  )
}
