/**
 * A compact state badge.
 *
 * The caller supplies the translated label and the semantic tone; the badge never derives
 * text from a state code, because the same code is rendered differently by different pages.
 * Tone is always paired with text, so the meaning is never carried by colour alone.
 */

import type { ReactNode } from 'react'

/** Semantic colour families. */
export type StatusTone = 'neutral' | 'info' | 'success' | 'warning' | 'danger'

/** Props for {@link StatusBadge}. */
export interface StatusBadgeProps {
  readonly tone: StatusTone
  readonly label: string
  readonly children?: ReactNode
}

/** Renders one status chip. */
export function StatusBadge({ tone, label, children }: StatusBadgeProps) {
  return (
    <span className={`status status--${tone}`}>
      <span className="status__dot" aria-hidden="true" />
      <span>{label}</span>
      {children}
    </span>
  )
}
