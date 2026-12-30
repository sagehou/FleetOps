/**
 * Viewport-aware popup menu powered by Floating UI.
 *
 * Positions an action list relative to its trigger button, flipping and shifting at viewport
 * boundaries while managing keyboard navigation, focus restoration and outside-pointer dismissal.
 */

import { autoUpdate, flip, offset, shift, useFloating } from '@floating-ui/react-dom'
import { useEffect, useId, useRef, useState, type ReactNode } from 'react'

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
  const itemRefs = useRef<Array<HTMLButtonElement | null>>([])
  const focusOnOpenRef = useRef(false)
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
    if (!open) {
      focusOnOpenRef.current = false
      return
    }
    if (!focusOnOpenRef.current) return
    const firstEnabled = items.findIndex((item) => item.disabled !== true)
    const target = firstEnabled >= 0 ? itemRefs.current[firstEnabled] : floatingEl
    if (target === null || target === undefined) return
    focusOnOpenRef.current = false
    target.focus()
  }, [open, items, floatingEl])

  useEffect(() => {
    if (!open) return
    const enabledIndexes = (): number[] =>
      items.flatMap((item, index) => (item.disabled === true ? [] : [index]))

    const focusAt = (position: 'first' | 'last'): void => {
      const enabled = enabledIndexes()
      const index = position === 'first' ? enabled[0] : enabled[enabled.length - 1]
      if (index === undefined) return
      itemRefs.current[index]?.focus()
    }

    const moveFocus = (step: 1 | -1): void => {
      const enabled = enabledIndexes()
      if (enabled.length === 0) return
      const current = enabled.findIndex(
        (index) => itemRefs.current[index] === document.activeElement,
      )
      let nextPosition: number
      if (current === -1) {
        nextPosition = step === 1 ? 0 : enabled.length - 1
      } else {
        nextPosition = (current + step + enabled.length) % enabled.length
      }
      const nextIndex = enabled[nextPosition]
      if (nextIndex !== undefined) itemRefs.current[nextIndex]?.focus()
    }

    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.altKey || event.ctrlKey || event.metaKey) return
      switch (event.key) {
        case 'Escape':
          event.stopPropagation()
          setOpen(false)
          referenceEl?.focus()
          break
        case 'Tab':
          setOpen(false)
          referenceEl?.focus()
          break
        case 'ArrowDown':
          event.preventDefault()
          moveFocus(1)
          break
        case 'ArrowUp':
          event.preventDefault()
          moveFocus(-1)
          break
        case 'Home':
          event.preventDefault()
          focusAt('first')
          break
        case 'End':
          event.preventDefault()
          focusAt('last')
          break
        default:
          break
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
  }, [open, referenceEl, floatingEl, items])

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
          if (open) {
            setOpen(false)
            referenceEl?.focus()
          } else {
            focusOnOpenRef.current = true
            setOpen(true)
          }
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
          tabIndex={-1}
        >
          {items.map((item, index) => (
            <button
              key={item.id}
              ref={(element) => {
                itemRefs.current[index] = element
              }}
              type="button"
              role="menuitem"
              tabIndex={-1}
              disabled={item.disabled}
              className={
                item.danger ? 'popover-menu__item popover-menu__item--danger' : 'popover-menu__item'
              }
              onClick={() => {
                setOpen(false)
                referenceEl?.focus()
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
