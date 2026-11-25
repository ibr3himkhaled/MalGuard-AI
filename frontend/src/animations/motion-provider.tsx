import type { ReactNode } from 'react'
import { MotionConfig, useReducedMotion } from 'motion/react'

/** Global motion policy. MotionConfig reduces transforms globally when the OS asks for it. */
export function MotionProvider({ children }: { children: ReactNode }) {
  return <MotionConfig reducedMotion="user">{children}</MotionConfig>
}

/** Normalised preference for components that need to branch their own behaviour. */
export function useMotionPreference(): { reduced: boolean } {
  return { reduced: Boolean(useReducedMotion()) }
}
