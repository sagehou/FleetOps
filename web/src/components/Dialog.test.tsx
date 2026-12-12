import { fireEvent, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

import { createMockApiClient } from '../test/fixtures'
import { renderWithProviders } from '../test/render'
import { Dialog } from './Dialog'

const client = createMockApiClient({})

describe('Dialog', () => {
  it('renders a labelled modal and closes through the close button', () => {
    const onClose = vi.fn()
    renderWithProviders(
      <Dialog title="Create node" onClose={onClose}>
        <p>Body</p>
      </Dialog>,
      { client },
    )

    expect(screen.getByRole('dialog', { name: 'Create node' })).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Close' }))
    expect(onClose).toHaveBeenCalledTimes(1)
  })

  it('closes on Escape and a backdrop click', () => {
    const onClose = vi.fn()
    const { container } = renderWithProviders(
      <Dialog title="Create node" onClose={onClose}>
        <p>Body</p>
      </Dialog>,
      { client },
    )

    fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' })
    expect(onClose).toHaveBeenCalledTimes(1)

    const backdrop = container.querySelector('.dialog-backdrop')
    expect(backdrop).not.toBeNull()
    if (backdrop !== null) fireEvent.mouseDown(backdrop)
    expect(onClose).toHaveBeenCalledTimes(2)
  })

  it('does not close when the panel itself is clicked', () => {
    const onClose = vi.fn()
    renderWithProviders(
      <Dialog title="Create node" onClose={onClose}>
        <p>Body</p>
      </Dialog>,
      { client },
    )

    fireEvent.mouseDown(screen.getByText('Body'))
    expect(onClose).not.toHaveBeenCalled()
  })
})
