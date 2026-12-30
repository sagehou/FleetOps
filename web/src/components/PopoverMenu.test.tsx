import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

import { PopoverMenu, type PopoverMenuItem } from './PopoverMenu'

function renderMenu(items: readonly PopoverMenuItem[]) {
  render(
    <div>
      <button type="button">Outside</button>
      <PopoverMenu triggerLabel="Node actions" items={items} />
    </div>,
  )
  return {
    trigger: screen.getByRole('button', { name: 'Node actions' }),
    outside: screen.getByRole('button', { name: 'Outside' }),
  }
}

describe('PopoverMenu', () => {
  it('opens on trigger click, invokes an item and closes on Escape or outside click', () => {
    const onInspect = vi.fn()
    const onRevoke = vi.fn()
    const { trigger, outside } = renderMenu([
      { id: 'inspect', label: 'Inspect node', onSelect: onInspect },
      { id: 'revoke', label: 'Revoke identity', onSelect: onRevoke, danger: true },
    ])

    expect(trigger).toHaveAttribute('aria-expanded', 'false')

    fireEvent.click(trigger)
    expect(trigger).toHaveAttribute('aria-expanded', 'true')
    expect(screen.getByRole('menu', { name: 'Node actions' })).toBeInTheDocument()

    fireEvent.click(screen.getByRole('menuitem', { name: 'Inspect node' }))
    expect(onInspect).toHaveBeenCalledTimes(1)
    expect(screen.queryByRole('menu')).not.toBeInTheDocument()
    expect(trigger).toHaveFocus()

    fireEvent.click(trigger)
    fireEvent.keyDown(document, { key: 'Escape' })
    expect(screen.queryByRole('menu')).not.toBeInTheDocument()
    expect(trigger).toHaveFocus()

    fireEvent.click(trigger)
    fireEvent.mouseDown(outside)
    expect(screen.queryByRole('menu')).not.toBeInTheDocument()
  })

  it('focuses the first enabled item and cycles with arrow keys skipping disabled items', () => {
    const onSelect = vi.fn()
    const { trigger } = renderMenu([
      { id: 'disabled-first', label: 'Disabled first', onSelect, disabled: true },
      { id: 'inspect', label: 'Inspect node', onSelect },
      { id: 'disabled-middle', label: 'Disabled middle', onSelect, disabled: true },
      { id: 'revoke', label: 'Revoke identity', onSelect, danger: true },
      { id: 'disabled-last', label: 'Disabled last', onSelect, disabled: true },
    ])

    fireEvent.click(trigger)
    const inspect = screen.getByRole('menuitem', { name: 'Inspect node' })
    const revoke = screen.getByRole('menuitem', { name: 'Revoke identity' })
    expect(inspect).toHaveFocus()
    expect(screen.getByRole('menuitem', { name: 'Disabled first' })).toBeDisabled()

    fireEvent.keyDown(inspect, { key: 'ArrowDown' })
    expect(revoke).toHaveFocus()

    fireEvent.keyDown(revoke, { key: 'ArrowDown' })
    expect(inspect).toHaveFocus()

    fireEvent.keyDown(inspect, { key: 'ArrowUp' })
    expect(revoke).toHaveFocus()

    fireEvent.keyDown(revoke, { key: 'ArrowUp' })
    expect(inspect).toHaveFocus()

    fireEvent.keyDown(inspect, { key: 'End' })
    expect(revoke).toHaveFocus()

    fireEvent.keyDown(revoke, { key: 'Home' })
    expect(inspect).toHaveFocus()
  })

  it('closes on Escape or Tab and restores focus to the trigger', () => {
    const onSelect = vi.fn()
    const { trigger } = renderMenu([
      { id: 'inspect', label: 'Inspect node', onSelect },
      { id: 'revoke', label: 'Revoke identity', onSelect },
    ])

    fireEvent.click(trigger)
    expect(screen.getByRole('menuitem', { name: 'Inspect node' })).toHaveFocus()

    fireEvent.keyDown(document, { key: 'Escape' })
    expect(screen.queryByRole('menu')).not.toBeInTheDocument()
    expect(trigger).toHaveFocus()

    fireEvent.click(trigger)
    fireEvent.keyDown(screen.getByRole('menuitem', { name: 'Inspect node' }), { key: 'Tab' })
    expect(screen.queryByRole('menu')).not.toBeInTheDocument()
    expect(trigger).toHaveFocus()

    fireEvent.click(trigger)
    fireEvent.keyDown(screen.getByRole('menuitem', { name: 'Inspect node' }), {
      key: 'Tab',
      shiftKey: true,
    })
    expect(screen.queryByRole('menu')).not.toBeInTheDocument()
    expect(trigger).toHaveFocus()
  })

  it('focuses the menu when every item is disabled', () => {
    const onSelect = vi.fn()
    const { trigger } = renderMenu([
      { id: 'inspect', label: 'Inspect node', onSelect, disabled: true },
    ])

    fireEvent.click(trigger)
    const menu = screen.getByRole('menu', { name: 'Node actions' })
    expect(menu).toHaveFocus()

    fireEvent.keyDown(menu, { key: 'ArrowDown' })
    expect(menu).toHaveFocus()

    fireEvent.keyDown(menu, { key: 'End' })
    expect(menu).toHaveFocus()

    fireEvent.keyDown(menu, { key: 'Escape' })
    expect(screen.queryByRole('menu')).not.toBeInTheDocument()
    expect(trigger).toHaveFocus()
  })
})
