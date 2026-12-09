import { describe, expect, it } from 'vitest'
import { isCalibratedStatus } from './utils'

describe('isCalibratedStatus', () => {
  it('reads the calibration prefix, not equality with the bare word', () => {
    // The API emits "calibrated:<method>" for a recorded procedure.
    expect(isCalibratedStatus('calibrated:platt')).toBe(true)
    expect(isCalibratedStatus('calibrated:isotonic')).toBe(true)
    expect(isCalibratedStatus('calibrated')).toBe(true)
  })

  it('treats everything else as not calibrated', () => {
    expect(isCalibratedStatus('not_recorded')).toBe(false)
    expect(isCalibratedStatus('uncalibrated')).toBe(false)
    expect(isCalibratedStatus('')).toBe(false)
    expect(isCalibratedStatus(null)).toBe(false)
    expect(isCalibratedStatus(undefined)).toBe(false)
  })
})
