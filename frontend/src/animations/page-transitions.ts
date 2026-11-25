import type { Variants } from 'motion/react'
import { EASE, MOTION } from './presets'

/** Directional page transition: content settles upward into a stable position. */
export const pageVariants: Variants = {
  initial: { opacity: 0, y: 12 },
  animate: {
    opacity: 1,
    y: 0,
    transition: {
      duration: MOTION.page,
      ease: EASE.enter,
      when: 'beforeChildren',
      staggerChildren: MOTION.stagger,
      delayChildren: 0.03,
    },
  },
  exit: {
    opacity: 0,
    y: -8,
    transition: { duration: 0.15, ease: EASE.inOut },
  },
}

/** Auth screens use a quieter, non-directional reveal. */
export const authPageVariants: Variants = {
  initial: { opacity: 0, scale: 0.99 },
  animate: {
    opacity: 1,
    scale: 1,
    transition: { duration: MOTION.base, ease: EASE.out, when: 'beforeChildren', staggerChildren: 0.05 },
  },
  exit: { opacity: 0, transition: { duration: 0.14 } },
}

/** Chart series / metric blocks fade in without translating large DOM trees. */
export const dataVariants: Variants = {
  hidden: { opacity: 0 },
  show: { opacity: 1, transition: { duration: MOTION.layout, ease: EASE.out } },
}
