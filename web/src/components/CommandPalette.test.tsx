import { fireEvent, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

import { createMockApiClient } from '../test/fixtures'
import { renderWithProviders } from '../test/render'
import { ThemeProvider } from '../theme/ThemeProvider'
import { CommandPalette } from './CommandPalette'

const client = createMockApiClient({})

describe('CommandPalette', () => {
  it('renders nothing while closed', () => {
    renderWithProviders(
      <ThemeProvider storage={null}>
        <CommandPalette open={false} onClose={vi.fn()} />
      </ThemeProvider>,
      { client },
    )
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })

  it('keeps keyboard focus in the localized palette and restores it on close', () => {
    const opener = document.createElement('button')
    document.body.append(opener)
    opener.focus()
    const { unmount } = renderWithProviders(
      <ThemeProvider storage={null}>
        <CommandPalette open onClose={vi.fn()} />
      </ThemeProvider>,
      { client, locale: 'zh-CN' },
    )
    expect(screen.getByRole('listbox', { name: '命令建议' })).toBeInTheDocument()
    const input = screen.getByRole('combobox')
    expect(input).toHaveFocus()
    expect(fireEvent.keyDown(input, { key: 'Tab', shiftKey: true })).toBe(false)
    expect(input).toHaveFocus()
    unmount()
    expect(opener).toHaveFocus()
    opener.remove()
  })

  it('navigates to a selected route and closes', () => {
    const onClose = vi.fn()
    const { history } = renderWithProviders(
      <ThemeProvider storage={null}>
        <CommandPalette open onClose={onClose} />
      </ThemeProvider>,
      { client },
    )

    expect(screen.getByRole('dialog', { name: 'Open command palette' })).toBeInTheDocument()
    fireEvent.click(screen.getByText('Nodes'))
    expect(onClose).toHaveBeenCalledTimes(1)
    expect(history.location().pathname).toBe('/nodes')
  })

  it('switches the theme and closes on Escape or backdrop click', () => {
    const onClose = vi.fn()
    const { container } = renderWithProviders(
      <ThemeProvider storage={null}>
        <CommandPalette open onClose={onClose} />
      </ThemeProvider>,
      { client },
    )

    fireEvent.click(screen.getByText('Theme: Dark'))
    expect(document.documentElement.dataset.theme).toBe('dark')
    expect(onClose).toHaveBeenCalledTimes(1)

    fireEvent.keyDown(window, { key: 'Escape' })
    expect(onClose).toHaveBeenCalledTimes(2)

    const backdrop = container.querySelector('.cmdk-backdrop')
    expect(backdrop).not.toBeNull()
    if (backdrop !== null) fireEvent.mouseDown(backdrop)
    expect(onClose).toHaveBeenCalledTimes(3)
  })
})
