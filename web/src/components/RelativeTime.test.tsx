import { screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'

import { createMockApiClient } from '../test/fixtures'
import { renderWithProviders } from '../test/render'
import { RelativeTime } from './RelativeTime'

const client = createMockApiClient({})
const now = Date.parse('2026-12-12T12:00:00Z')

describe('RelativeTime', () => {
  it('renders a localized relative label with an absolute title', () => {
    const { container } = renderWithProviders(
      <RelativeTime value="2026-12-12T10:00:00Z" now={now} />,
      { client },
    )

    const time = container.querySelector('time')
    expect(time).toHaveTextContent('2 hours ago')
    expect(time).toHaveAttribute('dateTime', '2026-12-12T10:00:00.000Z')
    expect(time?.getAttribute('title')).toContain('2026')
  })

  it('renders the dash for a missing value', () => {
    renderWithProviders(<RelativeTime value={undefined} now={now} />, { client })
    expect(screen.getByTestId('relative-time-invalid')).toHaveTextContent('—')
  })

  it('renders the dash for a malformed value', () => {
    renderWithProviders(<RelativeTime value="bad" now={now} />, { client })
    expect(screen.getByTestId('relative-time-invalid')).toHaveTextContent('—')
  })

  it('follows the active locale', () => {
    const { container } = renderWithProviders(
      <RelativeTime value="2026-12-12T10:00:00Z" now={now} />,
      { client, locale: 'zh-CN' },
    )
    expect(container.querySelector('time')).toHaveTextContent('2小时前')
  })
})
