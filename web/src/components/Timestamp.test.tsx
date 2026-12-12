import { render, screen } from '@testing-library/react'
import type { ReactElement } from 'react'
import { describe, expect, it } from 'vitest'

import { LocaleProvider } from '../i18n'
import { Timestamp } from './Timestamp'

function withProvider(ui: ReactElement) {
  return render(
    <LocaleProvider acceptedLanguages={['en-US']} storage={null} timeZone="UTC">
      {ui}
    </LocaleProvider>,
  )
}

describe('Timestamp', () => {
  it('renders a semantic time element in the profile time zone', () => {
    const { container } = withProvider(<Timestamp value="2026-12-12T20:30:00Z" />)

    const time = container.querySelector('time')
    expect(time).not.toBeNull()
    expect(time).toHaveAttribute('dateTime', '2026-12-12T20:30:00.000Z')
    expect(time?.textContent).toContain('2026')
  })

  it('formats a Date and a numeric instant', () => {
    const { container } = withProvider(
      <>
        <Timestamp value={new Date('2026-01-02T03:04:05Z')} />
        <Timestamp value={Date.UTC(2026, 0, 2, 3, 4, 5)} />
      </>,
    )

    expect(container.querySelectorAll('time')).toHaveLength(2)
  })

  it('renders a dash for an unparsable value', () => {
    withProvider(<Timestamp value="not-a-date" />)

    expect(screen.getByTestId('timestamp-invalid')).toHaveTextContent('—')
  })
})
