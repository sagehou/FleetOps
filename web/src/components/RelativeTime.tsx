/**
 * A relative timestamp that keeps the absolute instant available.
 *
 * The visible text is `Intl.RelativeTimeFormat("2 hours ago")`; hovering or focusing the
 * element shows the fully formatted instant in the profile time zone. Both come from the
 * shared formatters, so the two renderings cannot disagree about the moment.
 */

import { useFormat } from '../i18n'
import { useNow } from '../hooks/useNow'
import { heartbeatAgeSeconds, parseTimestamp, relativeAge } from '../pages/nodes/nodeHealth'

/** Props for {@link RelativeTime}. */
export interface RelativeTimeProps {
  /** ISO-8601 timestamp. */
  readonly value: string | undefined
  /** Clock used for the age; defaults to the current time. */
  readonly now?: number
  readonly className?: string
}

/** Renders `<time>` with a relative label and an absolute tooltip. */
export function RelativeTime({ value, now, className }: RelativeTimeProps) {
  const format = useFormat()
  const current = useNow()
  const reference = now ?? current
  const date = parseTimestamp(value)
  const age = heartbeatAgeSeconds(value, reference)

  if (date === null || age === null) {
    return (
      <span className={className} data-testid="relative-time-invalid">
        —
      </span>
    )
  }

  const parts = relativeAge(age)

  return (
    <time className={className} dateTime={date.toISOString()} title={format.dateTime(date)}>
      {format.relativeTime(-parts.value, parts.unit)}
    </time>
  )
}
