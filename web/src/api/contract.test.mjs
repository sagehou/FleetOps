/**
 * Contract tests for the generated TypeScript layer.
 *
 * These run with `node --test` and no third-party dependency, which keeps them usable in a
 * plain runner. They check the properties a client adapter depends on: closed enum unions,
 * legal state transitions, and a Profile contract that keeps locale and time zone separate.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '..', '..', '..');

const manifest = JSON.parse(
  readFileSync(path.join(repoRoot, 'contracts', 'generated', 'contract.manifest.json'), 'utf8'),
);
const bundle = JSON.parse(
  readFileSync(path.join(repoRoot, 'contracts', 'generated', 'fleetops.v1.bundle.json'), 'utf8'),
);

const generatedSchema = readFileSync(path.join(repoRoot, 'web', 'src', 'api', 'schema.gen.ts'), 'utf8');

test('manifest is generated from an OpenAPI 3.1 document', () => {
  assert.equal(manifest.openapi, '3.1.0');
  assert.equal(manifest.source, 'api/openapi/fleetops.v1.yaml');
});

test('every enum is emitted as a closed TypeScript union', () => {
  for (const entry of manifest.enums) {
    const union = entry.values.map((value) => JSON.stringify(value)).join(' | ');
    const declaration = `export type ${entry.ts_type} = ${union};`;
    assert.ok(
      generatedSchema.includes(declaration),
      `expected a closed union for ${entry.schema}:\n  ${declaration}`,
    );
  }
});

test('task status union matches the contract exactly', () => {
  const statuses = manifest.enums.find((entry) => entry.schema === 'TaskStatus');
  assert.ok(statuses, 'TaskStatus enum is missing from the manifest');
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
    assert.ok(statuses.values.includes(value), `TaskStatus must include ${value}`);
  }
  // A silently-missing terminal state would let a client render a task as still running.
  const taskMachine = manifest.state_machines.find((machine) => machine.machine === 'TaskLifecycle');
  assert.deepEqual(taskMachine.terminal.sort(), [
    'cancelled',
    'expired',
    'failed',
    'partially_succeeded',
    'succeeded',
  ]);
});

test('no state machine declares a transition out of a terminal state', () => {
  for (const machine of manifest.state_machines) {
    for (const terminal of machine.terminal) {
      const outgoing = machine.transitions.filter((transition) => transition.from === terminal);
      assert.deepEqual(
        outgoing,
        [],
        `${machine.machine} must not leave terminal state ${terminal}`,
      );
    }
  }
});

test('every transition targets a declared state and uses a single-valued trigger', () => {
  for (const machine of manifest.state_machines) {
    const seen = new Map();
    for (const transition of machine.transitions) {
      assert.ok(machine.states.includes(transition.from), `${machine.machine}: unknown from ${transition.from}`);
      assert.ok(machine.states.includes(transition.to), `${machine.machine}: unknown to ${transition.to}`);
      const key = `${transition.from}\u0000${transition.trigger}`;
      assert.ok(!seen.has(key), `${machine.machine}: trigger ${transition.trigger} is ambiguous from ${transition.from}`);
      seen.set(key, transition.to);
    }
  }
});

test('unknown outcome states are declared and are not terminal states', () => {
  const taskMachine = manifest.state_machines.find((machine) => machine.machine === 'TaskLifecycle');
  assert.deepEqual(taskMachine.unknown_states, ['unknown']);
  assert.ok(!taskMachine.terminal.includes('unknown'), 'unknown must stay reconcilable, not terminal');
});

test('generated state machine table is present for every machine', () => {
  for (const machine of manifest.state_machines) {
    assert.ok(
      generatedSchema.includes(`${machine.machine}: {`),
      `generated TS is missing the ${machine.machine} table`,
    );
  }
});

test('profile preferences keep locale and timezone as independent fields', () => {
  const preferences = bundle.components.schemas.ProfilePreferences;
  assert.ok(preferences.required.includes('preferred_locale'));
  assert.ok(preferences.required.includes('timezone'));
  assert.notEqual(preferences.properties.preferred_locale, undefined);
  assert.notEqual(preferences.properties.timezone, undefined);

  const update = bundle.components.schemas.ProfilePreferencesUpdate;
  assert.equal(update.additionalProperties, false);
  assert.ok(update.properties.preferred_locale, 'patch must accept preferred_locale');
  assert.ok(update.properties.timezone, 'patch must accept timezone');
});

test('locale accepts auto and BCP-47, timezone accepts auto and IANA identifiers', () => {
  const locale = bundle.components.schemas.LocalePreference;
  const zone = bundle.components.schemas.TimeZonePreference;
  const localePattern = new RegExp(locale.pattern);
  const zonePattern = new RegExp(zone.pattern);

  for (const value of ['auto', 'zh-CN', 'en-US']) {
    assert.ok(localePattern.test(value), `locale ${value} should be accepted`);
  }
  for (const value of ['auto', 'Etc/UTC', 'Asia/Shanghai', 'America/New_York']) {
    assert.ok(zonePattern.test(value), `timezone ${value} should be accepted`);
  }
  // Structural rejection only: a well-formed but unsupported tag such as fr-FR passes the
  // pattern and is rejected by the service with unsupported_value, so the set of locales can
  // grow through the catalog without a contract or client release.
  for (const value of ['', 'en_US', 'EN-us', 'zh_CN']) {
    assert.ok(!localePattern.test(value), `locale ${value} should fail the structural pattern`);
  }
  assert.ok(localePattern.test('fr-FR'), 'structurally valid tags are rejected by value, not by shape');
  // Structural rejection only: whether `Mars/Olympus` exists is a tz-database question
  // answered by the service (`unsupported_value`), not by a schema pattern.
  for (const value of ['Asia/', '/UTC', 'Asia//Shanghai', '-bad/zone']) {
    assert.ok(!zonePattern.test(value), `timezone ${value} should fail the structural pattern`);
  }
});

test('API v1 exposes the operations the acceptance criteria require', () => {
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
  ];
  const ids = new Set(manifest.operations.map((operation) => operation.operation_id));
  for (const operationId of required) {
    assert.ok(ids.has(operationId), `API v1 is missing operation ${operationId}`);
  }
});

test('every operation is documented with a problem response', () => {
  // A 204 carries no body by definition, so it cannot also describe a problem payload. Every
  // operation must still be able to fail with the shared error model on another status.
  for (const operation of manifest.operations) {
    assert.ok(operation.operation_id.length > 0);
    assert.ok(
      operation.problem_statuses.length > 0,
      `${operation.operation_id} declares no application/problem+json response`,
    );
    // 204 means "no content"; the manifest records it because the response object declares a
    // media type, but a real problem body is only possible on a non-204 status.
    const hasErrorStatus = operation.problem_statuses.some((status) => status.startsWith('4') || status.startsWith('5'));
    assert.ok(
      hasErrorStatus,
      `${operation.operation_id} must document a problem response on a 4xx or 5xx status`,
    );
  }
});

test('audit history is read-only in the contract', () => {
  const auditOperations = manifest.operations.filter((operation) => operation.path.startsWith('/api/v1/audit-events'));
  assert.ok(auditOperations.length > 0, 'audit-events path is missing');
  for (const operation of auditOperations) {
    assert.equal(operation.method, 'GET', 'audit events must not be mutable through the API');
  }
});

test('idempotent create operations declare the Idempotency-Key header', () => {
  const idempotent = ['createNode', 'createNodeGroup', 'createEnrollment', 'submitTask', 'createPlan', 'cancelTask'];
  const bundlePaths = bundle.paths;
  for (const operationId of idempotent) {
    let found = null;
    for (const [routePath, item] of Object.entries(bundlePaths)) {
      for (const [method, operation] of Object.entries(item)) {
        if (operation && operation.operationId === operationId) {
          found = { method, operation };
        }
      }
    }
    assert.ok(found, `${operationId} is missing from the bundled paths`);
    const parameters = found.operation.parameters || [];
    const hasKey = parameters.some(
      (parameter) => parameter.$ref && parameter.$ref.endsWith('/parameters/IdempotencyKey'),
    );
    assert.ok(hasKey, `${operationId} must require an Idempotency-Key header`);
  }
});

test('pagination bounds are declared consistently', () => {
  const limit = bundle.components.schemas.Limit;
  assert.equal(limit.default, 50);
  assert.equal(limit.maximum, 200);
  const pageInfo = bundle.components.schemas.PageInfo;
  assert.ok(pageInfo.required.includes('has_more'));
  assert.ok(pageInfo.required.includes('limit'));
});

test('timestamps are UTC-only in the contract', () => {
  const timestamp = bundle.components.schemas.Timestamp;
  assert.equal(timestamp.format, 'date-time');
  const pattern = new RegExp(timestamp.pattern);
  assert.ok(pattern.test('2026-12-12T05:00:00Z'));
  assert.ok(pattern.test('2026-12-12T05:00:00.123456789Z'));
  assert.ok(!pattern.test('2026-12-12T05:00:00+08:00'), 'a local offset must not pass the UTC pattern');
});

test('node status is never writable through a metadata patch', () => {
  const update = bundle.components.schemas.NodeUpdate;
  assert.equal(update.additionalProperties, false);
  assert.equal(
    update.properties.status,
    undefined,
    'NodeUpdate must not expose status; lifecycle changes go through the transition endpoint',
  );
  const transition = bundle.components.schemas.NodeTransitionRequest;
  assert.ok(transition.properties.trigger, 'transitions are requested by trigger name');
  assert.equal(transition.properties.status, undefined, 'clients must not submit a target state');
});

// ---------------------------------------------------------------------------------------
// Evidence export, MCP metadata and audit integrity (Issue #3 follow-up)
// ---------------------------------------------------------------------------------------

test('evidence export contract declares a manifest with a package digest', () => {
  const evidence = bundle.components.schemas;
  assert.ok(evidence.EvidenceManifest, 'EvidenceManifest schema is missing');
  const required = evidence.EvidenceManifest.required;
  for (const field of ['schema_version', 'exporter_version', 'export_id', 'format', 'core_evidence', 'redaction', 'files', 'package', 'legal_hold']) {
    assert.ok(required.includes(field), `EvidenceManifest must require ${field}`);
  }
  // Integrity is whole-package only: a per-file hash field would contradict the spec.
  const packageIntegrity = evidence.ExportPackageIntegrity;
  assert.ok(packageIntegrity.required.includes('sha256'));
  assert.deepEqual(Object.keys(packageIntegrity.properties).sort(), [
    'integrity_verified_at',
    'range_requests_supported',
    'sha256',
    'sidecar_sha256_available',
    'size_bytes',
  ]);
  const fileProps = Object.keys(evidence.ManifestFileEntry.properties);
  for (const forbidden of ['sha256', 'hash', 'checksum', 'digest']) {
    assert.ok(!fileProps.includes(forbidden), `ManifestFileEntry must not carry ${forbidden}`);
  }
});

test('evidence manifest records redaction summary and legal hold', () => {
  const evidence = bundle.components.schemas;
  const redactionProps = Object.keys(evidence.ExportRedactionSummary.properties);
  assert.ok(redactionProps.includes('profile'));
  assert.ok(redactionProps.includes('rules_applied'));
  assert.ok(redactionProps.includes('redacted_field_count'));
  assert.ok(redactionProps.includes('second_pass_completed'));
  // Counts and paths only: no field may carry a removed value.
  for (const forbidden of ['redacted_values', 'values', 'plaintext', 'secrets']) {
    assert.ok(!redactionProps.includes(forbidden), `redaction summary must not expose ${forbidden}`);
  }
  const hold = evidence.ExportLegalHold;
  assert.ok(hold.required.includes('active'));
  assert.ok(Object.keys(hold.properties).includes('next_review_at'));
});

test('export lifecycle keeps expired terminal and releases a hold through a guard', () => {
  const machine = manifest.state_machines.find((m) => m.machine === 'ExportLifecycle');
  assert.ok(machine, 'ExportLifecycle is missing');
  assert.ok(machine.terminal.includes('expired'), 'expired must remain terminal');
  assert.deepEqual(
    machine.transitions.filter((t) => t.from === 'expired'),
    [],
    'expired must have no ordinary transition',
  );
  assert.equal(machine.guarded.length, 1);
  assert.deepEqual(machine.guarded[0], {
    from: 'expired',
    to: 'expired',
    trigger: 'released',
    guard: 'legal_hold',
    description: machine.guarded[0].description,
  });
});

test('MCP metadata declares routing headers and no protocol session', () => {
  const mcp = bundle.components.schemas;
  const headerParams = bundle.components.parameters;
  // Routing metadata is HTTP header parameters, not a JSON body field.
  for (const name of ['McpMethodHeader', 'McpNameHeader', 'McpProtocolVersionHeader']) {
    assert.ok(headerParams[name], `${name} parameter is missing`);
    assert.equal(headerParams[name].in, 'header');
  }
  assert.ok(mcp.McpMethod.pattern, 'McpMethod must constrain its shape');
  const discoverOp = bundle.paths['/api/v1/mcp/discover'].post;
  const refs = (discoverOp.parameters || []).map((p) => p.$ref || '');
  assert.ok(refs.some((r) => r.endsWith('/parameters/McpMethodHeader')));
  assert.ok(refs.some((r) => r.endsWith('/parameters/McpProtocolVersionHeader')));
  // The discover response carries the per-request metadata contract, including the
  // rejection codes a client can pre-validate against.
  assert.ok(mcp.McpServerDiscoverResult.required.includes('request_metadata'));
  assert.ok(mcp.McpRequestMetadata.required.includes('rejection_codes'));
  assert.ok(mcp.McpRequestRejectionCode.enum.includes('version_unsupported'));
  assert.ok(mcp.McpRequestRejectionCode.enum.includes('lease_limit_exceeded'));

  const discover = mcp.McpServerDiscoverResult;
  assert.ok(discover, 'McpServerDiscoverResult is missing');
  assert.equal(discover.properties.session_id, undefined, 'discovery must not return a session id');
  assert.ok(discover.required.includes('supported_revisions'));
  assert.ok(discover.required.includes('transports'));

  const transports = mcp.McpTransport.enum;
  assert.deepEqual(transports, ['streamable_http']);
  assert.ok(!transports.includes('http_sse'), 'HTTP+SSE must not be advertised');
});

test('MCP tasks extension uses 2026 methods only', () => {
  const extension = bundle.components.schemas.McpTasksExtensionSupport;
  assert.equal(extension.properties.extension_id.const, 'io.modelcontextprotocol/tasks');
  const methods = extension.properties.methods.items.enum;
  assert.deepEqual([...methods].sort(), ['tasks/cancel', 'tasks/get', 'tasks/update']);
  assert.ok(!methods.includes('tasks/result'), 'pre-2026 tasks/result must not be listed');
  assert.ok(!methods.includes('tasks/list'), 'pre-2026 tasks/list must not be listed');
});

test('subscription lease is an application entity, not a protocol session', () => {
  const lease = bundle.components.schemas.SubscriptionLease;
  assert.ok(lease, 'SubscriptionLease is missing');
  for (const field of ['id', 'agent_id', 'status', 'opened_at', 'idle_timeout_seconds', 'max_lifetime_seconds']) {
    assert.ok(lease.required.includes(field), `SubscriptionLease must require ${field}`);
  }
  assert.equal(lease.properties.session_id, undefined, 'a lease must not be a session');
  assert.equal(lease.properties.missed_updates_on_reconnect.const ?? lease.properties.missed_updates_on_reconnect.enum[0], 'not_replayed');

  const leaseMachine = manifest.state_machines.find((m) => m.machine === 'SubscriptionLeaseLifecycle');
  assert.ok(leaseMachine, 'SubscriptionLeaseLifecycle is missing');
  assert.ok(leaseMachine.terminal.includes('revoked'));
  const revokeTriggers = leaseMachine.transitions.filter((t) => t.to === 'revoked').map((t) => t.trigger).sort();
  assert.deepEqual(revokeTriggers, ['agent_revoked', 'permission_revoked', 'token_revoked']);
});

test('audit events require collection time and chain integrity', () => {
  const audit = bundle.components.schemas.AuditEvent;
  for (const field of ['recorded_at', 'integrity', 'redaction', 'sequence']) {
    assert.ok(audit.required.includes(field), `AuditEvent must require ${field}`);
  }
  // `integrity` is a $ref, so resolve the named schema before asserting on its shape.
  const integrityRef = audit.properties.integrity.$ref;
  const integrityName = integrityRef.split('/').pop();
  const integrity = bundle.components.schemas[integrityName];
  assert.ok(integrity.required.includes('prev_hash'));
  assert.ok(integrity.required.includes('hash'));
});
