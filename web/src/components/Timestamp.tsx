/**
 * A locale- and time-zone-aware timestamp.
 *
 * API timestamps are UTC instants. The locale decides the wording and pattern; the profile
 * time zone decides which instant is shown. Both come from the shared providers, so no page
 * hand-formats a date or re-derives a zone.
 */

import { useFormat, type DateStyle } from '../i18n'

/** Props for {@link Timestamp}. */
export interface TimestampProps {
  /** ISO-8601 string, epoch milliseconds, or a Date. */
  readonly value: string | number | Date
  readonly style?: DateStyle
  readonly className?: string
}

/** Renders a semantic `<time>` element, or a dash for an unparsable value. */
export function Timestamp({ value, style, className }: TimestampProps) {
  const format = useFormat()
  const date = value instanceof Date ? value : new Date(value)

  if (Number.isNaN(date.getTime())) {
    return (
      <span className={className} data-testid="timestamp-invalid">
        —
      </span>
    )
  }

  return (
    <time className={className} dateTime={date.toISOString()}>
      {format.dateTime(date, style)}
    </time>
  )
}
