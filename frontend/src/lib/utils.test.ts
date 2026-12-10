import { describe, expect, it } from 'vitest'
import { cn, formatBytes, formatPercent, formatValue } from './utils'

describe('presentation helpers', () => {
  it('merges conflicting Tailwind classes without duplicates', () => {
    expect(cn('px-2', 'px-4', 'text-sm')).toBe('px-4 text-sm')
  })

  it('renders missing values as an em dash rather than a false zero', () => {
    expect(formatValue(null)).toBe('—')
    expect(formatValue(undefined)).toBe('—')
    expect(formatValue('')).toBe('—')
    expect(formatValue(0)).toBe('0')
  })

  it('formats model scores as ratios without losing a tiny non-zero value', () => {
    expect(formatPercent(0.875)).toBe('87.5%')
    expect(formatPercent(0.0000078)).toBe('0.00078%')
    expect(formatPercent(0)).toBe('0.0%')
    expect(formatPercent(null)).toBe('—')
  })

  it('formats byte sizes from real file metadata', () => {
    expect(formatBytes(512)).toBe('512 B')
    expect(formatBytes(2048)).toBe('2.0 KB')
    expect(formatBytes(null)).toBe('—')
  })
})
