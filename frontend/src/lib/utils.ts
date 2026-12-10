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
 * Whether a calibration status names a recorded calibration procedure.
 *
 * The API emits `"calibrated:<method>"` when a procedure is recorded and
 * `"not_recorded"` otherwise. Test the prefix, not equality with the bare
 * `"calibrated"`, or every calibrated model is presented as uncalibrated.
 */
export function isCalibratedStatus(status: string | null | undefined): boolean {
  return typeof status === 'string' && status.startsWith('calibrated')
}
