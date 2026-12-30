/**
 * Six-digit numeric OTP input backed by `input-otp`.
 *
 * Keeps a real underlying `<input>` so `<label htmlFor>`, password managers, `one-time-code`
 * autofill and full-code paste all work natively while rendering 6 monochrome digit slots.
 */

import { OTPInput, REGEXP_ONLY_DIGITS } from 'input-otp'
import { Fragment } from 'react'

/** Props for {@link OtpInput}. */
export interface OtpInputProps {
  readonly id?: string
  readonly value: string
  readonly onChange: (next: string) => void
  readonly disabled?: boolean
  readonly required?: boolean
  readonly ariaLabel?: string
}

/** Renders a 6-slot TOTP code input. */
export function OtpInput({ id, value, onChange, disabled, required, ariaLabel }: OtpInputProps) {
  return (
    <OTPInput
      id={id}
      maxLength={6}
      pattern={REGEXP_ONLY_DIGITS}
      inputMode="numeric"
      autoComplete="one-time-code"
      value={value}
      onChange={onChange}
      disabled={disabled}
      required={required}
      aria-label={ariaLabel}
      containerClassName="otp"
      render={({ slots }) => (
        <>
          {slots.map((slot, index) => (
            <Fragment key={index}>
              {index === 3 ? (
                <span className="otp__sep" aria-hidden="true">
                  -
                </span>
              ) : null}
              <div className={slot.isActive ? 'otp__slot otp__slot--active' : 'otp__slot'}>
                {slot.char ?? ''}
              </div>
            </Fragment>
          ))}
        </>
      )}
    />
  )
}
