/** Shared motion timing. Transform/opacity only, so animations stay on the compositor. */
export const MOTION = {
  micro: 0.16,
  base: 0.24,
  layout: 0.32,
  page: 0.26,
  stagger: 0.045,
} as const

export const EASE = {
  out: [0.2, 0.8, 0.2, 1] as const,
  inOut: [0.65, 0, 0.35, 1] as const,
  enter: [0.22, 1, 0.36, 1] as const,
} as const

export function duration(seconds: number, reduced: boolean | null | undefined): number {
  return reduced ? 0 : seconds
}

export function spring(reduced: boolean | null | undefined) {
  return reduced
    ? { duration: 0 }
    : { type: 'spring' as const, stiffness: 420, damping: 34, mass: 0.8 }
}
