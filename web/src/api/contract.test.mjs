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
