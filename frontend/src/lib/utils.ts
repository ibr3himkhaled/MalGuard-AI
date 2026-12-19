import { clsx, type ClassValue } from 'clsx'
import { twMerge } from 'tailwind-merge'

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

export function capitalize(value: string): string {
  return value ? value.charAt(0).toUpperCase() + value.slice(1) : value
}

export function formatValue(value: unknown, fallback = '—'): string {
  return value === null || value === undefined || value === '' ? fallback : String(value)
}

export function formatPercent(value: number | null | undefined, digits = 1): string {
  if (value === null || value === undefined) return '—'
  const scaled = value * 100
  if (!Number.isFinite(scaled)) return '—'
  if (scaled === 0) return '0.0%'
  const magnitude = Math.abs(scaled)
  if (magnitude >= 0.1) return `${scaled.toFixed(digits)}%`
  const decimals = Math.min(12, Math.max(1, 1 - Math.floor(Math.log10(magnitude))))
  return `${scaled.toFixed(decimals)}%`
}

export function formatBytes(value: number | null | undefined): string {
  if (value === null || value === undefined) return '—'
  if (value < 1024) return `${value} B`
  const units = ['KB', 'MB', 'GB']
  let scaled = value / 1024
  let unit = 0
  while (scaled >= 1024 && unit < units.length - 1) {
    scaled /= 1024
    unit += 1
  }
  return `${scaled.toFixed(1)} ${units[unit]}`
}

/**
 * One date format for the whole console: 18 Dec 2026, 21:12.
 *
 * Timestamps arrive as ISO strings from the API and used to be rendered raw,
 * which put 24 characters of machine time in a table column. Anything that
 * cannot be parsed is returned as-is rather than turned into "Invalid Date".
 */
export function formatDate(value: string | number | Date | null | undefined): string {
  if (value === null || value === undefined || value === '') return '—'
  const date = value instanceof Date ? value : new Date(value)
  if (Number.isNaN(date.getTime())) return typeof value === 'string' ? value : '—'
  const day = date.getDate()
  const month = date.toLocaleString('en-GB', { month: 'short' })
  const year = date.getFullYear()
  const hours = String(date.getHours()).padStart(2, '0')
  const minutes = String(date.getMinutes()).padStart(2, '0')
  return `${day} ${month} ${year}, ${hours}:${minutes}`
}

/** Date without the clock, for dense tables. */
export function formatDay(value: string | number | Date | null | undefined): string {
  const full = formatDate(value)
  return full === '—' ? full : full.split(',')[0]
}

/**
 * Whether a calibration status names a recorded calibration procedure.
 *
 * The API emits `"calibrated:<method>"` when a procedure is recorded and
 * `"not_recorded"` otherwise. Test the prefix, not equality with the bare
 * `"calibrated"`, or every calibrated model is presented as uncalibrated.
 */
export function isCalibratedStatus(status: string | null | undefined): boolean {
  return typeof status === 'string' && status.startsWith('calibrated')
}
