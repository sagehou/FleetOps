/**
 * An accessible modal panel.
 *
 * The dialog is rendered in place rather than through a portal: every page mounts it inside
 * the already-localized tree, and no page needs a second document root. Focus moves to the
 * panel on open, Escape and a backdrop click close it, and focus returns to the trigger on
 * unmount. The title is the accessible name; no dialog invents its own close label.
 */

import { useEffect, useId, useRef, type ReactNode } from 'react'

import { useTranslation } from '../i18n'

/** Props for {@link Dialog}. */
export interface DialogProps {
  readonly title: string
  readonly onClose: () => void
  readonly children: ReactNode
  readonly footer?: ReactNode | undefined
  readonly className?: string
}

/** Renders a modal dialog with one labelled panel. */
export function Dialog({ title, onClose, children, footer, className }: DialogProps) {
  const t = useTranslation()
  const titleId = useId()
  const dialogRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const previous = document.activeElement
    dialogRef.current?.focus()

    return () => {
      if (previous instanceof HTMLElement) previous.focus()
    }
  }, [])

  return (
    <div
      className="dialog-backdrop"
      role="presentation"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose()
      }}
    >
      <div
        ref={dialogRef}
        className={className === undefined ? 'dialog' : `dialog ${className}`}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
        onKeyDown={(event) => {
          if (event.key === 'Escape') {
            event.stopPropagation()
            onClose()
          }
        }}
      >
        <header className="dialog__header">
          <h2 id={titleId} className="dialog__title">
            {title}
          </h2>
          <button
            type="button"
            className="dialog__close"
            aria-label={t('common.close')}
            onClick={onClose}
          >
            ×
          </button>
        </header>
        <div className="dialog__body">{children}</div>
        {footer === undefined ? null : <footer className="dialog__footer">{footer}</footer>}
      </div>
    </div>
  )
}
