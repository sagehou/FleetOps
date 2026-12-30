/**
 * Viewport-aware popup menu powered by Floating UI.
 *
 * Positions an action list relative to its trigger button, flipping and shifting at viewport
 * boundaries while managing keyboard Escape and outside-pointer dismissal.
 */

import { autoUpdate, flip, offset, shift, useFloating } from '@floating-ui/react-dom'
import { useEffect, useId, useState, type ReactNode } from 'react'

/** One action entry in {@link PopoverMenu}. */
export interface PopoverMenuItem {
  readonly id: string
  readonly label: string
  readonly onSelect: () => void
  readonly danger?: boolean
  readonly disabled?: boolean
}

/** Props for {@link PopoverMenu}. */
export interface PopoverMenuProps {
  readonly triggerLabel: string
  readonly triggerContent?: ReactNode
  readonly items: readonly PopoverMenuItem[]
}

/** Renders an accessible floating action menu anchored to a trigger button. */
export function PopoverMenu({ triggerLabel, triggerContent, items }: PopoverMenuProps) {
  const [open, setOpen] = useState(false)
  const [referenceEl, setReferenceEl] = useState<HTMLButtonElement | null>(null)
  const [floatingEl, setFloatingEl] = useState<HTMLDivElement | null>(null)
  const menuId = useId()

  const { floatingStyles } = useFloating({
    open,
    elements: {
      reference: referenceEl,
      floating: floatingEl,
    },
    placement: 'bottom-end',
    middleware: [offset(4), flip(), shift({ padding: 8 })],
    whileElementsMounted: autoUpdate,
  })

  useEffect(() => {
    if (!open) return
    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.key === 'Escape') {
        event.stopPropagation()
        setOpen(false)
      }
    }
    const onPointerDown = (event: MouseEvent): void => {
      const target = event.target
      if (!(target instanceof Node)) return
      if (referenceEl?.contains(target) === true) return
      if (floatingEl?.contains(target) === true) return
      setOpen(false)
    }
    document.addEventListener('keydown', onKeyDown)
    document.addEventListener('mousedown', onPointerDown)
    return () => {
      document.removeEventListener('keydown', onKeyDown)
      document.removeEventListener('mousedown', onPointerDown)
    }
  }, [open, referenceEl, floatingEl])

  return (
    <>
      <button
        ref={setReferenceEl}
        type="button"
        className="button button--secondary button--small"
        aria-label={triggerLabel}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        onClick={() => {
          setOpen((prev) => !prev)
        }}
      >
        {triggerContent ?? '···'}
      </button>
      {open ? (
        <div
          ref={setFloatingEl}
          id={menuId}
          role="menu"
          aria-label={triggerLabel}
          className="popover-menu"
          style={floatingStyles}
        >
          {items.map((item) => (
            <button
              key={item.id}
              type="button"
              role="menuitem"
              disabled={item.disabled}
              className={
                item.danger ? 'popover-menu__item popover-menu__item--danger' : 'popover-menu__item'
              }
              onClick={() => {
                setOpen(false)
                item.onSelect()
              }}
            >
              {item.label}
            </button>
          ))}
        </div>
      ) : null}
    </>
  )
}
