/**
 * The shared loading state.
 *
 * The label is always a catalog string; the component exists so every page uses the same
 * announcement and layout instead of inventing its own spinner or an untranslated "Loading…".
 */

/** Props for {@link LoadingState}. */
export interface LoadingStateProps {
  readonly label: string
  readonly className?: string
}

/** Renders a polite status announcement with a decorative spinner. */
export function LoadingState({ label, className }: LoadingStateProps) {
  return (
    <div className={className} role="status" aria-live="polite">
      <span className="loading__spinner" aria-hidden="true" />
      <span>{label}</span>
    </div>
  )
}
