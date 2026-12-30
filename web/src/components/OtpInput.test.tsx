import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

import { OtpInput } from './OtpInput'

describe('OtpInput', () => {
  it('renders a 6-digit numeric OTP input and emits changes', () => {
    const onChange = vi.fn()
    render(<OtpInput id="mfa-code" ariaLabel="Verification code" value="123" onChange={onChange} />)

    const input = screen.getByLabelText('Verification code')
    expect(input).toHaveValue('123')
    fireEvent.change(input, { target: { value: '123456' } })
    expect(onChange).toHaveBeenCalledWith('123456')
  })
})
