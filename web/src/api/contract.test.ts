/**
 * Contract tests for the generated API v1 layer.
 *
 * These assert properties a client adapter depends on: closed enum unions, legal state
 * transitions, the Profile locale/timezone contract, evidence manifest shape, MCP request
 * metadata and audit integrity. The sources are the committed generated artefacts, so a
 * contract change that forgets to regenerate fails here.
 */

import { describe, expect, it } from 'vitest'

import bundleJson from './contract.bundle.json'
import manifestJson from './contract.manifest.json'
import generatedSchema from './schema.gen.ts?raw'

type ManifestEnum = { schema: string; ts_type: string; values: string[] }

type ManifestTransition = { from: string; to: string; trigger: string }

type ManifestMachine = {
  machine: string
  schema: string
  terminal: string[]
  unknown_states: string[]
  states: string[]
  guarded: { from: string; to: string; trigger: string; guard: string; description: string }[]
  transitions: ManifestTransition[]
}

type ManifestOperation = {
  operation_id: string
  method: string
  path: string
  problem_statuses: string[]
}

const manifest = manifestJson as unknown as {
  openapi: string
  source: string
  enums: ManifestEnum[]
  state_machines: ManifestMachine[]
  operations: ManifestOperation[]
}

const bundle = bundleJson as unknown as {
  paths: Record<string, Record<string, { operationId?: string; parameters?: { $ref?: string }[] }>>
  components: {
    schemas: Record<string, Record<string, unknown>>
    parameters: Record<string, Record<string, unknown>>
  }
}

type SchemaLike = Record<string, unknown> & {
  required?: string[]
  properties?: Record<string, SchemaLike>
  enum?: unknown[]
  pattern?: string
  const?: unknown
  items?: SchemaLike
  $ref?: string
}

const schemas = bundle.components.schemas as unknown as Record<string, SchemaLike>

/** Resolves a component $ref so a test can assert on the named schema. */
function resolveSchema(ref: string): SchemaLike {
  const name = ref.split('/').pop()
  if (name === undefined) throw new Error(`malformed $ref: ${ref}`)
  const resolved = schemas[name]
  if (resolved === undefined) throw new Error(`unresolvable $ref: ${ref}`)
  return resolved
}

function machine(name: string): ManifestMachine {
  const found = manifest.state_machines.find((entry) => entry.machine === name)
  if (found === undefined) throw new Error(`state machine ${name} is missing`)
  return found
}

describe('manifest provenance', () => {
  it('is generated from an OpenAPI 3.1 document', () => {
    expect(manifest.openapi).toBe('3.1.0')
    expect(manifest.source).toBe('api/openapi/fleetops.v1.yaml')
  })
})

describe('generated TypeScript types', () => {
  it('emits every enum as a closed union', () => {
    for (const entry of manifest.enums) {
      const union = entry.values.map((value) => JSON.stringify(value)).join(' | ')
      expect(generatedSchema).toContain(`export type ${entry.ts_type} = ${union};`)
    }
  })

  it('keeps the task status union complete', () => {
    const statuses = manifest.enums.find((entry) => entry.schema === 'TaskStatus')
    expect(statuses).toBeDefined()
    for (const value of [
      'unknown',
      'partially_succeeded',
      'cancelling',
      'awaiting_approval',
      'succeeded',
      'failed',
      'cancelled',
      'expired',
    ]) {
      expect(statuses?.values).toContain(value)
    }
  })

  it('emits the state machine table for every machine', () => {
    for (const entry of manifest.state_machines) {
      expect(generatedSchema).toContain(`${entry.machine}: {`)
    }
  })
})

describe('state machines', () => {
  it('never leaves a terminal state through an ordinary transition', () => {
    for (const entry of manifest.state_machines) {
      for (const terminal of entry.terminal) {
        const outgoing = entry.transitions.filter((transition) => transition.from === terminal)
        expect(outgoing).toEqual([])
      }
    }
  })

  it('targets only declared states with single-valued triggers', () => {
    for (const entry of manifest.state_machines) {
      const seen = new Set<string>()
      for (const transition of entry.transitions) {
        expect(entry.states).toContain(transition.from)
        expect(entry.states).toContain(transition.to)
        const key = `${transition.from}\u0000${transition.trigger}`
        expect(seen.has(key)).toBe(false)
        seen.add(key)
      }
    }
  })

  it('keeps an unknown outcome reconcilable rather than terminal', () => {
    const task = machine('TaskLifecycle')
    expect(task.unknown_states).toEqual(['unknown'])
    expect(task.terminal).not.toContain('unknown')
  })

  it('terminal task states are exactly the documented set', () => {
    expect([...machine('TaskLifecycle').terminal].sort()).toEqual([
      'cancelled',
      'expired',
      'failed',
      'partially_succeeded',
      'succeeded',
    ])
  })
})

describe('API v1 operations', () => {
  const required = [
    'getCapabilities',
    'getVersion',
    'getLiveness',
    'getReadiness',
    'getProfile',
    'updateProfilePreferences',
    'listNodes',
    'createNode',
    'transitionNode',
    'listAgents',
    'createEnrollment',
    'submitEnrollment',
    'submitHeartbeat',
    'submitMetricBatch',
    'submitEvents',
    'submitInventory',
    'claimAgentTask',
    'reportTaskResult',
    'listCollectionPolicies',
    'getEffectiveCollectionPolicy',
    'listTasks',
    'cancelTask',
    'createPlan',
    'decidePlanApproval',
    'listAuditEvents',
    'listExports',
    'getExport',
    'discoverMcpServer',
    'listSubscriptionLeases',
  ]

  it('exposes every operation the acceptance criteria require', () => {
    const ids = new Set(manifest.operations.map((operation) => operation.operation_id))
    for (const operationId of required) {
      expect(ids.has(operationId)).toBe(true)
    }
  })

  it('documents a problem response on every operation', () => {
    for (const operation of manifest.operations) {
      expect(operation.operation_id.length).toBeGreaterThan(0)
      const hasErrorStatus = operation.problem_statuses.some(
        (status) => status.startsWith('4') || status.startsWith('5'),
      )
      expect(hasErrorStatus).toBe(true)
    }
  })

  it('keeps audit history read-only', () => {
    const audit = manifest.operations.filter((operation) =>
      operation.path.startsWith('/api/v1/audit-events'),
    )
    expect(audit.length).toBeGreaterThan(0)
    for (const operation of audit) {
      expect(operation.method).toBe('GET')
    }
  })

  it('requires Idempotency-Key on every create operation', () => {
    const idempotent = [
      'createNode',
      'createNodeGroup',
      'createEnrollment',
      'submitTask',
      'createPlan',
      'cancelTask',
    ]
    for (const operationId of idempotent) {
      let found: { operation: { parameters?: { $ref?: string }[] } } | undefined
      for (const item of Object.values(bundle.paths)) {
        for (const operation of Object.values(item)) {
          if (operation.operationId === operationId) found = { operation }
        }
      }
      expect(found).toBeDefined()
      const refs = (found?.operation.parameters ?? []).map((parameter) => parameter.$ref ?? '')
      expect(refs.some((ref) => ref.endsWith('/parameters/IdempotencyKey'))).toBe(true)
    }
  })
})

describe('shared conventions', () => {
  it('bounds pagination consistently', () => {
    expect(schemas['Limit']?.default).toBe(50)
    expect(schemas['Limit']?.maximum).toBe(200)
    expect(schemas['PageInfo']?.required).toEqual(expect.arrayContaining(['has_more', 'limit']))
  })

  it('accepts only UTC timestamps', () => {
    const pattern = new RegExp(String(schemas['Timestamp']?.pattern))
    expect(pattern.test('2026-12-12T05:00:00Z')).toBe(true)
    expect(pattern.test('2026-12-12T05:00:00.123456789Z')).toBe(true)
    expect(pattern.test('2026-12-12T05:00:00+08:00')).toBe(false)
  })

  it('never exposes node status through a metadata patch', () => {
    const update = schemas['NodeUpdate']
    expect(update?.additionalProperties).toBe(false)
    expect(update?.properties?.status).toBeUndefined()
    const transition = schemas['NodeTransitionRequest']
    expect(transition?.properties?.trigger).toBeDefined()
    expect(transition?.properties?.status).toBeUndefined()
  })
})

describe('metric aggregate labels', () => {
  it('declares optional bounded labels on MetricBatchItem isomorphic to MetricSample', () => {
    const item = schemas['MetricBatchItem']
    expect(item?.required ?? []).not.toContain('labels')
    const itemLabels = item?.properties?.['labels']
    const sampleLabels = schemas['MetricSample']?.properties?.['labels']
    expect(itemLabels).toBeDefined()
    expect(itemLabels?.type).toBe('object')
    expect(itemLabels?.maxProperties).toBe(32)
    expect(itemLabels?.['propertyNames']).toEqual({ type: 'string', minLength: 1, maxLength: 128 })
    expect(itemLabels?.['additionalProperties']).toEqual({ type: 'string', maxLength: 128 })
    expect(sampleLabels?.type).toBe(itemLabels?.type)
    expect(sampleLabels?.maxProperties).toBe(itemLabels?.maxProperties)
    expect(sampleLabels?.['propertyNames']).toEqual(itemLabels?.['propertyNames'])
    expect(sampleLabels?.['additionalProperties']).toEqual(itemLabels?.['additionalProperties'])
    expect(generatedSchema).toMatch(
      /export interface MetricBatchItem \{[\s\S]*?labels\?: Record<string, string> \| undefined;/,
    )
  })
})

describe('profile preferences', () => {
  it('keeps locale and time zone as independent required fields', () => {
    const preferences = schemas['ProfilePreferences']
    expect(preferences?.required).toEqual(expect.arrayContaining(['preferred_locale', 'timezone']))
    expect(preferences?.properties?.preferred_locale).toBeDefined()
    expect(preferences?.properties?.timezone).toBeDefined()

    const update = schemas['ProfilePreferencesUpdate']
    expect(update?.additionalProperties).toBe(false)
    expect(update?.properties?.preferred_locale).toBeDefined()
    expect(update?.properties?.timezone).toBeDefined()
  })

  it('accepts auto plus BCP-47 for locale and auto plus IANA for time zone', () => {
    const locale = schemas['LocalePreference']
    const zone = schemas['TimeZonePreference']
    const localePattern = new RegExp(String(locale?.pattern))
    const zonePattern = new RegExp(String(zone?.pattern))

    for (const value of ['auto', 'zh-CN', 'en-US']) expect(localePattern.test(value)).toBe(true)
    for (const value of ['', 'en_US', 'EN-us', 'zh_CN'])
      expect(localePattern.test(value)).toBe(false)
    // A structurally valid but unsupported tag passes the pattern and is rejected by value.
    expect(localePattern.test('fr-FR')).toBe(true)

    for (const value of ['auto', 'Etc/UTC', 'Asia/Shanghai', 'America/New_York']) {
      expect(zonePattern.test(value)).toBe(true)
    }
    for (const value of ['Asia/', '/UTC', 'Asia//Shanghai', '-bad/zone']) {
      expect(zonePattern.test(value)).toBe(false)
    }
  })
})

describe('evidence export', () => {
  it('declares a manifest with a whole-package digest', () => {
    const manifestSchema = schemas['EvidenceManifest']
    for (const field of [
      'schema_version',
      'exporter_version',
      'export_id',
      'format',
      'core_evidence',
      'redaction',
      'files',
      'package',
      'legal_hold',
    ]) {
      expect(manifestSchema?.required).toContain(field)
    }

    const integrity = schemas['ExportPackageIntegrity']
    expect(integrity?.required).toContain('sha256')
    expect(Object.keys(integrity?.properties ?? {}).sort()).toEqual([
      'integrity_verified_at',
      'range_requests_supported',
      'sha256',
      'sidecar_sha256_available',
      'size_bytes',
    ])

    // Integrity is ZIP-wide only: no per-file digest may appear.
    const fileProps = Object.keys(schemas['ManifestFileEntry']?.properties ?? {})
    for (const forbidden of ['sha256', 'hash', 'checksum', 'digest']) {
      expect(fileProps).not.toContain(forbidden)
    }
  })

  it('records a redaction summary and legal hold without values', () => {
    const redactionProps = Object.keys(schemas['ExportRedactionSummary']?.properties ?? {})
    expect(redactionProps).toEqual(
      expect.arrayContaining([
        'profile',
        'rules_applied',
        'redacted_field_count',
        'second_pass_completed',
      ]),
    )
    for (const forbidden of ['redacted_values', 'values', 'plaintext', 'secrets']) {
      expect(redactionProps).not.toContain(forbidden)
    }
    expect(schemas['ExportLegalHold']?.required).toContain('active')
    expect(Object.keys(schemas['ExportLegalHold']?.properties ?? {})).toContain('next_review_at')
  })

  it('keeps expired terminal and releases a hold only through a guard', () => {
    const exportMachine = machine('ExportLifecycle')
    expect(exportMachine.terminal).toContain('expired')
    expect(exportMachine.transitions.filter((transition) => transition.from === 'expired')).toEqual(
      [],
    )
    expect(exportMachine.guarded).toHaveLength(1)
    const guarded = exportMachine.guarded[0]
    expect(guarded).toBeDefined()
    expect(guarded?.from).toBe('expired')
    expect(guarded?.to).toBe('expired')
    expect(guarded?.trigger).toBe('released')
    expect(guarded?.guard).toBe('legal_hold')
  })

  it('blocks export without complete core evidence', () => {
    const core = schemas['ManifestCoreEvidence']
    expect(core?.required).toEqual(
      expect.arrayContaining(['task_id', 'audit_event_ids', 'complete']),
    )
    expect(schemas['ExportMissingEvidence']?.required).toEqual(
      expect.arrayContaining(['source', 'reason', 'recorded_at']),
    )
  })
})

describe('MCP 2026-07-28 metadata', () => {
  it('declares routing headers as request parameters', () => {
    const parameters = bundle.components.parameters as unknown as Record<string, SchemaLike>
    for (const name of ['McpMethodHeader', 'McpNameHeader', 'McpProtocolVersionHeader']) {
      expect(parameters[name]?.in).toBe('header')
    }
    expect(schemas['McpMethod']?.pattern).toBeDefined()

    const discover = bundle.paths['/api/v1/mcp/discover']?.post
    const refs = (discover?.parameters ?? []).map((parameter) => parameter.$ref ?? '')
    expect(refs.some((ref) => ref.endsWith('/parameters/McpMethodHeader'))).toBe(true)
    expect(refs.some((ref) => ref.endsWith('/parameters/McpProtocolVersionHeader'))).toBe(true)
  })

  it('discovers capabilities without a protocol session', () => {
    const discover = schemas['McpServerDiscoverResult']
    expect(discover?.properties?.session_id).toBeUndefined()
    expect(discover?.required).toEqual(
      expect.arrayContaining(['supported_revisions', 'transports', 'request_metadata']),
    )
    expect(schemas['McpRequestMetadata']?.required).toContain('rejection_codes')
    expect(schemas['McpRequestRejectionCode']?.enum).toContain('version_unsupported')
    expect(schemas['McpRequestRejectionCode']?.enum).toContain('lease_limit_exceeded')
  })

  it('advertises Streamable HTTP only and never HTTP+SSE', () => {
    const transports = schemas['McpTransport']?.enum ?? []
    expect(transports).toEqual(['streamable_http'])
    expect(transports).not.toContain('http_sse')
  })

  it('lists only the 2026 tasks extension methods', () => {
    const extension = schemas['McpTasksExtensionSupport']
    expect(extension?.properties?.extension_id?.const).toBe('io.modelcontextprotocol/tasks')
    const methods = (extension?.properties?.methods?.items?.enum ?? []) as string[]
    expect([...methods].sort()).toEqual(['tasks/cancel', 'tasks/get', 'tasks/update'])
    expect(methods).not.toContain('tasks/result')
    expect(methods).not.toContain('tasks/list')
  })

  it('models a subscription lease as an application entity, not a session', () => {
    const lease = schemas['SubscriptionLease']
    for (const field of [
      'id',
      'agent_id',
      'status',
      'opened_at',
      'idle_timeout_seconds',
      'max_lifetime_seconds',
    ]) {
      expect(lease?.required).toContain(field)
    }
    expect(lease?.properties?.session_id).toBeUndefined()

    const leaseMachine = machine('SubscriptionLeaseLifecycle')
    expect(leaseMachine.terminal).toContain('revoked')
    const revokeTriggers = leaseMachine.transitions
      .filter((transition) => transition.to === 'revoked')
      .map((transition) => transition.trigger)
      .sort()
    expect(revokeTriggers).toEqual(['agent_revoked', 'permission_revoked', 'token_revoked'])
  })
})

describe('audit integrity', () => {
  it('requires collection time and chain linkage', () => {
    const audit = schemas['AuditEvent']
    for (const field of ['recorded_at', 'integrity', 'redaction', 'sequence']) {
      expect(audit?.required).toContain(field)
    }
    const integrity = resolveSchema(String(audit?.properties?.integrity?.$ref))
    expect(integrity.required).toEqual(expect.arrayContaining(['prev_hash', 'hash']))
  })
})
