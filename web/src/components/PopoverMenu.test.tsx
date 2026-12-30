import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

import { PopoverMenu } from './PopoverMenu'

describe('PopoverMenu', () => {
  it('opens on trigger click, invokes an item and closes on Escape or outside click', () => {
    const onInspect = vi.fn()
    const onRevoke = vi.fn()
    render(
      <div>
        <button type="button">Outside</button>
        <PopoverMenu
          triggerLabel="Node actions"
          items={[
            { id: 'inspect', label: 'Inspect node', onSelect: onInspect },
            { id: 'revoke', label: 'Revoke identity', onSelect: onRevoke, danger: true },
          ]}
        />
      </div>,
    )

    const trigger = screen.getByRole('button', { name: 'Node actions' })
    expect(trigger).toHaveAttribute('aria-expanded', 'false')

    fireEvent.click(trigger)
    expect(trigger).toHaveAttribute('aria-expanded', 'true')
    expect(screen.getByRole('menu', { name: 'Node actions' })).toBeInTheDocument()

    fireEvent.click(screen.getByRole('menuitem', { name: 'Inspect node' }))
    expect(onInspect).toHaveBeenCalledTimes(1)
    expect(screen.queryByRole('menu')).not.toBeInTheDocument()

    fireEvent.click(trigger)
    fireEvent.keyDown(document, { key: 'Escape' })
    expect(screen.queryByRole('menu')).not.toBeInTheDocument()

    fireEvent.click(trigger)
    fireEvent.mouseDown(screen.getByRole('button', { name: 'Outside' }))
    expect(screen.queryByRole('menu')).not.toBeInTheDocument()
  })
})
