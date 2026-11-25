import type { Variants } from 'motion/react'
import { EASE, MOTION } from './presets'

/** Parent/child stagger. Used by page headers and grouped technical panels. */
export const staggerGroup: Variants = {
  hidden: {},
  show: { transition: { staggerChildren: MOTION.stagger, delayChildren: 0.02 } },
}

/** Sections rise a few pixels and settle; no overshoot on informational UI. */
export const riseItem: Variants = {
  hidden: { opacity: 0, y: 10 },
  show: {
    opacity: 1,
    y: 0,
    transition: { duration: MOTION.base, ease: EASE.out },
  },
}

export const panelItem: Variants = {
  hidden: { opacity: 0, y: 8 },
  show: {
    opacity: 1,
    y: 0,
    transition: { duration: MOTION.base, ease: EASE.out },
  },
}

export const rowItem: Variants = {
  hidden: { opacity: 0 },
  show: { opacity: 1, transition: { duration: MOTION.micro } },
}

export const dropdownVariants: Variants = {
  hidden: { opacity: 0, y: -4, scale: 0.985 },
  show: { opacity: 1, y: 0, scale: 1, transition: { duration: MOTION.micro, ease: EASE.out } },
  exit: { opacity: 0, y: -3, transition: { duration: 0.12 } },
}

export const drawerVariants: Variants = {
  hidden: { x: '-100%' },
  show: { x: 0, transition: { duration: MOTION.layout, ease: EASE.enter } },
  exit: { x: '-100%', transition: { duration: 0.2, ease: EASE.inOut } },
}

export const scrimVariants: Variants = {
  hidden: { opacity: 0 },
  show: { opacity: 1, transition: { duration: MOTION.micro } },
  exit: { opacity: 0, transition: { duration: MOTION.micro } },
}

export const disclosureVariants: Variants = {
  hidden: { height: 0, opacity: 0 },
  show: { height: 'auto', opacity: 1, transition: { duration: MOTION.base, ease: EASE.out } },
  exit: { height: 0, opacity: 0, transition: { duration: 0.18, ease: EASE.inOut } },
}

export const statusVariants: Variants = {
  hidden: { opacity: 0, scale: 0.96 },
  show: { opacity: 1, scale: 1, transition: { duration: MOTION.micro, ease: EASE.out } },
  exit: { opacity: 0, scale: 0.98, transition: { duration: 0.12 } },
}

export const toastVariants: Variants = {
  hidden: { opacity: 0, x: 14 },
  show: { opacity: 1, x: 0, transition: { duration: MOTION.base, ease: EASE.enter } },
  exit: { opacity: 0, x: 10, transition: { duration: 0.14 } },
}

export const badgeVariants: Variants = {
  hidden: { opacity: 0, y: 4 },
  show: { opacity: 1, y: 0, transition: { duration: MOTION.micro } },
}
