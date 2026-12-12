/**
 * The policy editor inside the shared dialog chrome.
 *
 * Keeping the wrapper separate means the node panel and the policy page present the same
 * title, error state and submit behaviour, and a reviewer only has to inspect one dialog.
 */

import type { ApiError } from '../../api/client'
import { Dialog } from '../../components/Dialog'
import { PolicyEditor } from './PolicyEditor'
import type { PolicyFormValues } from './policyForm'

/** Props for {@link PolicyEditorDialog}. */
export interface PolicyEditorDialogProps {
  readonly title: string
  readonly submitLabel: string
  readonly initial: PolicyFormValues
  readonly busy: boolean
  readonly error?: ApiError | undefined
  readonly onSubmit: (values: PolicyFormValues) => void
  readonly onClose: () => void
}

/** Renders the editor in a modal dialog. */
export function PolicyEditorDialog({
  title,
  submitLabel,
  initial,
  busy,
  error,
  onSubmit,
  onClose,
}: PolicyEditorDialogProps) {
  return (
    <Dialog title={title} onClose={onClose}>
      <PolicyEditor
        submitLabel={submitLabel}
        initial={initial}
        busy={busy}
        error={error}
        onSubmit={onSubmit}
        onCancel={onClose}
      />
    </Dialog>
  )
}
