import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'

import { StatusBadge } from './StatusBadge'

describe('StatusBadge', () => {
  it('renders the translated label with its semantic tone', () => {
    render(<StatusBadge tone="success" label="Online" />)

    const badge = screen.getByText('Online').closest('.status')
    expect(badge).toHaveClass('status--success')
    expect(badge).toHaveTextContent('Online')
  })

  it('renders optional trailing content', () => {
    render(
      <StatusBadge tone="warning" label="Degraded">
        <span>2</span>
      </StatusBadge>,
    )

    expect(screen.getByText('Degraded').parentElement).toHaveTextContent('Degraded2')
  })
})
