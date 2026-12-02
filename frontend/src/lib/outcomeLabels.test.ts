import { describe, expect, it } from 'vitest'
import { verdictLabel } from '@/components/common'

describe('verdictLabel', () => {
  it('renders the stored low_risk value as Low Risk', () => {
    expect(verdictLabel('low_risk')).toBe('Low Risk')
    expect(verdictLabel('low_risk')).not.toContain('_')
  })

  it.each([
    ['malicious', 'Malicious'],
    ['suspicious', 'Suspicious'],
    ['benign', 'Benign'],
    ['inconclusive', 'Inconclusive'],
    ['failed', 'Failed'],
  ])('maps %s to %s', (value, label) => {
    expect(verdictLabel(value)).toBe(label)
  })
})
