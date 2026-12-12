import { fireEvent, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

import { ApiError } from '../../api/client'
import { createMockApiClient } from '../../test/fixtures'
import { renderWithProviders } from '../../test/render'
import { PolicyEditor } from './PolicyEditor'
import { defaultPolicyForm, type PolicyFormValues } from './policyForm'

const client = createMockApiClient({})

function renderEditor(
  overrides: {
    busy?: boolean
    error?: ApiError
    onSubmit?: (values: PolicyFormValues) => void
    onCancel?: () => void
  } = {},
) {
  const onSubmit = vi.fn<(values: PolicyFormValues) => void>(overrides.onSubmit)
  const onCancel = vi.fn<() => void>(overrides.onCancel)
  renderWithProviders(
    <PolicyEditor
      submitLabel="Save revision"
      initial={defaultPolicyForm('Policy')}
      busy={overrides.busy ?? false}
      error={overrides.error}
      onSubmit={onSubmit}
      onCancel={onCancel}
    />,
    { client },
  )
  return { onSubmit, onCancel }
}

describe('PolicyEditor', () => {
  it('submits validated values and toggles categories', () => {
    const { onSubmit, onCancel } = renderEditor()

    expect(screen.getByRole('checkbox', { name: 'Basic' })).toBeChecked()
    expect(screen.getByRole('checkbox', { name: 'Basic' })).toBeDisabled()
    fireEvent.click(screen.getByRole('checkbox', { name: 'CPU' }))
    fireEvent.click(screen.getByRole('checkbox', { name: 'Process' }))
    fireEvent.click(screen.getByRole('button', { name: 'Save revision' }))

    expect(onSubmit).toHaveBeenCalledTimes(1)
    expect(onSubmit.mock.calls[0]?.[0]?.categories).toEqual([
      'basic',
      'memory',
      'disk',
      'network',
      'process',
    ])
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(onCancel).toHaveBeenCalledTimes(1)
  })

  it('validates a policy field and does not submit', async () => {
    const { onSubmit } = renderEditor()
    fireEvent.change(screen.getByLabelText('Normal sampling (seconds)'), {
      target: { value: '9' },
    })
    fireEvent.click(screen.getByRole('button', { name: 'Save revision' }))

    expect(await screen.findByText('Enter a value within the allowed range.')).toBeInTheDocument()
    expect(onSubmit).not.toHaveBeenCalled()
  })

  it('hides anomaly fields when detection is disabled and still submits', () => {
    const { onSubmit } = renderEditor()
    fireEvent.click(screen.getByRole('checkbox', { name: 'Enable anomaly detection' }))
    expect(screen.queryByLabelText('Baseline window (samples)')).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Save revision' }))
    expect(onSubmit).toHaveBeenCalledTimes(1)
    expect(onSubmit.mock.calls[0]?.[0]?.anomaly.enabled).toBe(false)
  })

  it('renders a busy label and an API error', () => {
    renderEditor({
      busy: true,
      error: new ApiError(409, {
        type: '/problems/conflict',
        title: 'Conflict',
        status: 409,
        code: 'conflict',
        request_id: 'req-9',
      }),
    })

    expect(screen.getByRole('button', { name: 'Saving…' })).toBeDisabled()
    expect(
      screen.getByText('The item changed since you loaded it. Reload and try again.'),
    ).toBeInTheDocument()
  })
})
