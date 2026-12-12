import { describe, expect, it } from 'vitest'

import {
  draftToCreate,
  emptyNodeDraft,
  isNodeDraftValid,
  tagsOf,
  validateNodeDraft,
} from './nodeDraft'

describe('emptyNodeDraft', () => {
  it('starts with every field empty', () => {
    expect(emptyNodeDraft()).toEqual({
      displayName: '',
      hostname: '',
      groupId: '',
      tags: '',
    })
  })
})

describe('tagsOf', () => {
  it('trims, splits and drops empty entries', () => {
    expect(tagsOf(' prod, edge ,, ')).toEqual(['prod', 'edge'])
    expect(tagsOf('')).toEqual([])
  })
})

describe('validateNodeDraft', () => {
  it('requires a display name and enforces the contract bounds', () => {
    expect(validateNodeDraft(emptyNodeDraft())).toEqual({ displayName: 'nameRequired' })

    expect(
      validateNodeDraft({
        displayName: 'x'.repeat(129),
        hostname: 'h'.repeat(254),
        groupId: '',
        tags: Array.from({ length: 65 }, (_, index) => `tag-${String(index)}`).join(','),
      }),
    ).toEqual({
      displayName: 'nameTooLong',
      hostname: 'hostnameTooLong',
      tags: 'tooManyTags',
    })

    expect(
      validateNodeDraft({
        displayName: 'ok',
        hostname: '',
        groupId: '',
        tags: 'x'.repeat(65),
      }),
    ).toEqual({ tags: 'tagTooLong' })
  })

  it('accepts a valid draft', () => {
    const errors = validateNodeDraft({
      displayName: ' edge ',
      hostname: 'edge.example.test',
      groupId: 'group-1',
      tags: 'prod, edge',
    })
    expect(isNodeDraftValid(errors)).toBe(true)
  })
})

describe('draftToCreate', () => {
  it('trims values and omits empty optional fields', () => {
    expect(
      draftToCreate({
        displayName: ' edge ',
        hostname: ' ',
        groupId: '',
        tags: '',
      }),
    ).toEqual({ display_name: 'edge' })
  })

  it('includes a hostname, group and tags when provided', () => {
    expect(
      draftToCreate({
        displayName: 'edge',
        hostname: ' edge.example.test ',
        groupId: 'group-1',
        tags: 'prod, edge, prod',
      }),
    ).toEqual({
      display_name: 'edge',
      hostname: 'edge.example.test',
      node_group_id: 'group-1',
      tags: ['prod', 'edge', 'prod'],
    })
  })
})
