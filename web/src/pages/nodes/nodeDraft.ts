/**
 * The node-creation draft and its validation.
 *
 * The form state is deliberately separate from the payload: a cancelled dialog keeps the
 * operator's draft, and the same idempotency key is reused until the node is created. Bounds
 * mirror the frozen `NodeCreate` schema so a malformed value is caught before the round trip;
 * the server still validates every field.
 */

import type { AppMessageKey } from '../../i18n'
import type { NodeCreate } from '../../api/schema.gen.js'

/** Everything the create-node form holds. Tags stay a comma-separated draft string. */
export interface NodeDraft {
  readonly displayName: string
  readonly hostname: string
  readonly groupId: string
  readonly tags: string
}

/** A field-level validation problem. */
export type NodeDraftError =
  'nameRequired' | 'nameTooLong' | 'hostnameTooLong' | 'tooManyTags' | 'tagTooLong'

/** The first problem per field. */
export interface NodeDraftErrors {
  readonly displayName?: NodeDraftError
  readonly hostname?: NodeDraftError
  readonly tags?: NodeDraftError
}

/** Translation keys for the draft errors. */
export const NODE_DRAFT_ERROR_KEYS = {
  nameRequired: 'nodes.create.errors.nameRequired',
  nameTooLong: 'nodes.create.errors.nameTooLong',
  hostnameTooLong: 'nodes.create.errors.hostnameTooLong',
  tooManyTags: 'nodes.create.errors.tooManyTags',
  tagTooLong: 'nodes.create.errors.tagTooLong',
} as const satisfies Record<NodeDraftError, AppMessageKey>

/** An empty draft. */
export function emptyNodeDraft(): NodeDraft {
  return { displayName: '', hostname: '', groupId: '', tags: '' }
}

/** Splits the comma-separated tag draft, dropping empty entries. */
export function tagsOf(value: string): readonly string[] {
  return value
    .split(',')
    .map((tag) => tag.trim())
    .filter((tag) => tag !== '')
}

/** Validates the draft against the contract bounds. */
export function validateNodeDraft(draft: NodeDraft): NodeDraftErrors {
  const errors: {
    displayName?: NodeDraftError
    hostname?: NodeDraftError
    tags?: NodeDraftError
  } = {}

  const name = draft.displayName.trim()
  if (name === '') errors.displayName = 'nameRequired'
  else if (name.length > 128) errors.displayName = 'nameTooLong'

  if (draft.hostname.trim().length > 253) errors.hostname = 'hostnameTooLong'

  const tags = tagsOf(draft.tags)
  if (tags.length > 64) errors.tags = 'tooManyTags'
  else if (tags.some((tag) => tag.length > 64)) errors.tags = 'tagTooLong'

  return errors
}

/** Reports whether a validation result is clean. */
export function isNodeDraftValid(errors: NodeDraftErrors): boolean {
  return (
    errors.displayName === undefined && errors.hostname === undefined && errors.tags === undefined
  )
}

/** Converts a valid draft to the contract payload, omitting empty optional fields. */
export function draftToCreate(draft: NodeDraft): NodeCreate {
  const input: NodeCreate = { display_name: draft.displayName.trim() }

  const hostname = draft.hostname.trim()
  if (hostname !== '') input.hostname = hostname
  if (draft.groupId !== '') input.node_group_id = draft.groupId

  const tags = tagsOf(draft.tags)
  if (tags.length > 0) input.tags = [...tags]

  return input
}
