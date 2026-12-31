#!/usr/bin/env node
// FleetOps contract generator (Issue #3).
//
// Source of truth: api/openapi/fleetops.v1.yaml (bundled to JSON first so that every
// external fragment is resolved once). Outputs, all deterministic byte-for-byte:
//
//   - Go: enum and state-machine vocabulary  -> internal/domain/contract/*.gen.go
//   - Go: API DTOs from the component schemas -> internal/api/generated/*.gen.go
//   - TS: API DTOs and operation map          -> web/src/api/schema.gen.ts
//   - JSON: contract manifest (state machines, enums, operations) -> contracts/generated/*
//
// The generator is deliberately dependency-free: it consumes only the bundled JSON, so
// CI can regenerate and diff without installing anything but Node itself.

import fs from 'node:fs';
import path from 'node:path';

const REPO_ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..', '..');
const DEFAULT_BUNDLE = path.join(REPO_ROOT, 'contracts', 'generated', 'fleetops.v1.bundle.json');
const HEADER_SOURCE = 'api/openapi/fleetops.v1.yaml';

function fail(message) {
  process.stderr.write(`contract-gen: ${message}\n`);
  process.exit(1);
}

function parseArgs(argv) {
  const args = { bundle: DEFAULT_BUNDLE, out: REPO_ROOT, write: false, check: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    switch (arg) {
      case '--bundle':
        args.bundle = path.resolve(argv[++i]);
        break;
      case '--out':
        args.out = path.resolve(argv[++i]);
        break;
      case '--write':
        args.write = true;
        break;
      case '--check':
        args.check = true;
        break;
      case '--help':
        process.stdout.write(
          'usage: contract-gen.mjs [--bundle <file>] [--out <dir>] (--write | --check)\n',
        );
        process.exit(0);
        break;
      default:
        fail(`unknown argument: ${arg}`);
    }
  }
  if (args.write === args.check) {
    fail('pass exactly one of --write or --check');
  }
  return args;
}

// ---------------------------------------------------------------------------------------
// Naming helpers
// ---------------------------------------------------------------------------------------

const GO_KEYWORDS = new Set([
  'break', 'case', 'chan', 'const', 'continue', 'default', 'defer', 'else', 'fallthrough',
  'for', 'func', 'go', 'goto', 'if', 'import', 'interface', 'map', 'package', 'range',
  'return', 'select', 'struct', 'switch', 'type', 'var',
]);

// Initialisms Go linters expect to be all-caps.
const INITIALISMS = new Map(
  [
    'id', 'url', 'uri', 'api', 'http', 'https', 'ip', 'tls', 'uuid', 'ttl', 'etag', 'mfa',
    'json', 'yaml', 'sql', 'db', 'os', 'cpu', 'mcp', 'jwt', 'totp', 'mtls', 'dns', 'arn',
    'aes', 'sha', 'rsa', 'ml', 'kex',
  ].map((word) => [word, word.toUpperCase()]),
);

function splitWords(name) {
  return name
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .split(/[\s_.\-/]+/)
    .filter(Boolean);
}

function goExportName(name) {
  const words = splitWords(name);
  const out = words.map((word) => {
    const lower = word.toLowerCase();
    if (INITIALISMS.has(lower)) return INITIALISMS.get(lower);
    // Appendix words such as `aes256` or `sha256` keep the acronym upper-case and the digits
    // attached, so generated identifiers read `ExportFormatAES256Zip` rather than `Aes256`.
    const numeric = /^([a-z]{2,5})(\d+)$/.exec(lower);
    if (numeric && INITIALISMS.has(`${numeric[1]}`)) {
      return `${INITIALISMS.get(numeric[1])}${numeric[2]}`;
    }
    return lower.charAt(0).toUpperCase() + lower.slice(1);
  });
  const joined = out.join('');
  if (/^[0-9]/.test(joined)) return `X${joined}`;
  return joined;
}

function goLocalName(name) {
  const exported = goExportName(name);
  const local = exported.charAt(0).toLowerCase() + exported.slice(1);
  return GO_KEYWORDS.has(local) ? `${local}Val` : local;
}

function tsName(name) {
  return name;
}

function goConstName(value) {
  return value
    .split(/[^A-Za-z0-9]+/)
    .filter(Boolean)
    .map((word) => goExportName(word))
    .join('');
}

// ---------------------------------------------------------------------------------------
// Bundle access helpers
// ---------------------------------------------------------------------------------------

function resolveRef(bundle, ref) {
  if (!ref || typeof ref !== 'string' || !ref.startsWith('#/')) {
    fail(`unsupported $ref: ${String(ref)}`);
  }
  let node = bundle;
  for (const rawPart of ref.slice(2).split('/')) {
    const part = rawPart.replace(/~1/g, '/').replace(/~0/g, '~');
    node = node[part];
    if (node === undefined) fail(`unresolvable $ref: ${ref}`);
  }
  return node;
}

// Strip a schema down to a single-level view (resolving a top-level $ref only).
function deref(bundle, schema) {
  if (!schema) return { name: null, schema: {} };
  if (schema.$ref) {
    const name = schema.$ref.split('/').pop();
    return { name, schema: resolveRef(bundle, schema.$ref) };
  }
  return { name: null, schema };
}

function isNullType(node) {
  const type = node.type;
  if (type === 'null') return true;
  if (Array.isArray(type) && type.length === 1 && type[0] === 'null') return true;
  return false;
}

// Types given as an array mix real types with `null` for optional-nullable fields.
function normalizedTypes(node) {
  const raw = node.type;
  if (raw === undefined) return null;
  const list = Array.isArray(raw) ? raw : [raw];
  const real = list.filter((entry) => entry !== 'null');
  return { list: real, nullable: real.length !== list.length };
}

// ---------------------------------------------------------------------------------------
// Go type rendering for API DTOs
// ---------------------------------------------------------------------------------------

function goTypeFor(bundle, schema, ctx) {
  const { name, schema: node } = deref(bundle, schema);
  if (name) return goExportName(name);

  if (node.const !== undefined) {
    if (typeof node.const === 'string') return 'string';
    if (typeof node.const === 'number') return Number.isInteger(node.const) ? 'int64' : 'float64';
    if (typeof node.const === 'boolean') return 'bool';
    return 'any';
  }

  const types = normalizedTypes(node);
  if (!types) {
    if (node.enum) {
      const kind = node.enum.every((value) => typeof value === 'string')
        ? 'string'
        : node.enum.every((value) => Number.isInteger(value))
          ? 'int64'
          : 'any';
      return kind;
    }
    if (node.items) return `[]${goTypeFor(bundle, node.items, ctx)}`;
    if (node.properties || node.additionalProperties !== undefined) return 'map[string]any';
    if (node.oneOf || node.anyOf || node.allOf) {
      fail(`composition at ${ctx} is not supported by the contract generator`);
    }
    return 'any';
  }

  if (types.list.length > 1) {
    fail(`multi-type schema at ${ctx} is not supported by the contract generator`);
  }
  const type = types.list[0];

  switch (type) {
    case 'string': {
      const format = node.format;
      if (format === 'date-time') return 'time.Time';
      if (format === 'uuid') return 'string';
      return 'string';
    }
    case 'integer':
      return node.format === 'int32' ? 'int32' : 'int64';
    case 'number':
      return 'float64';
    case 'boolean':
      return 'bool';
    case 'array':
      return `[]${goTypeFor(bundle, node.items || {}, `${ctx}[]`)}`;
    case 'object': {
      if (!node.properties && node.additionalProperties !== undefined) {
        if (node.additionalProperties === true || node.additionalProperties === undefined) {
          return 'map[string]any';
        }
        if (node.additionalProperties === false) return 'map[string]any';
        return `map[string]${goTypeFor(bundle, node.additionalProperties, `${ctx}{}`)}`;
      }
      fail(`anonymous object at ${ctx} should have been promoted to a named schema`);
      return 'any';
    }
    default:
      fail(`unsupported type "${type}" at ${ctx}`);
      return 'any';
  }
}

function normalizeDoc(text) {
  if (!text) return [];
  return String(text)
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

// renderGoStruct emits a struct that is already gofmt-aligned.
//
// gofmt aligns the code and tag columns of consecutive field lines, and a comment line does
// not break a block. Replicating that here keeps the committed generated file byte-identical
// to a formatted one, so `gofmt -l` is clean without a post-processing step.
function renderGoStruct(bundle, schemaName, node) {
  const required = new Set(node.required || []);
  const header = [];
  header.push(`// ${goExportName(schemaName)} is the generated Go form of the \`${schemaName}\` schema.`);
  for (const docLine of normalizeDoc(node.description)) header.push(`// ${docLine}`);
  header.push(`type ${goExportName(schemaName)} struct {`);

  // Build entries first so the widest name and type decide the columns for the whole block.
  const entries = [];
  const props = node.properties || {};
  for (const [propName, rawProp] of Object.entries(props)) {
    const { name: refName, schema: prop } = deref(bundle, rawProp);
    const isRequired = required.has(propName);
    let goType = goTypeFor(bundle, rawProp, `${schemaName}.${propName}`);
    const types = normalizedTypes(prop);
    const nullable = types ? types.nullable : false;
    const isContainer =
      goType.startsWith('[]') || goType.startsWith('map[') || goType === 'any';
    if (!isRequired && !isContainer && !nullable) {
      goType = `*${goType}`;
    }
    // With omitzero a nil slice is omitted but an explicit [] survives a round trip.
    const preserveEmpty = prop['x-fleetops-preserve-empty'] === true && goType.startsWith('[]');
    const omitempty = isRequired ? '' : preserveEmpty ? ',omitzero' : ',omitempty';
    // A field that merely references a named schema inherits that type's documentation, so
    // repeating it here would duplicate the same paragraph across every use site.
    const docLines = refName ? [] : normalizeDoc(prop.description);
    entries.push({
      name: goExportName(propName),
      goType,
      tag: `\`json:"${propName}${omitempty}"\``,
      docLines,
    });
  }

  // gofmt aligns each run of consecutive field lines independently and treats a comment
  // line as part of the run; a blank line or a closing brace ends it. Computing the widths
  // per run (instead of once per struct) is what makes the output byte-identical.
  const body = [];
  let run = [];
  const flush = () => {
    if (run.length === 0) return;
    const nameWidth = Math.max(...run.map((entry) => entry.name.length));
    const typeWidth = Math.max(...run.map((entry) => entry.goType.length));
    for (const entry of run) {
      const name = entry.name.padEnd(nameWidth, ' ');
      const type = entry.goType.padEnd(typeWidth, ' ');
      body.push(`\t${name} ${type} ${entry.tag}`.replace(/\s+$/, ''));
    }
    run = [];
  };
  for (const entry of entries) {
    for (const line of entry.docLines) body.push(`\t// ${line}`);
    run.push(entry);
  }
  flush();
  return [...header, ...body, '}'].join('\n');
}

function renderGoAlias(bundle, schemaName, node) {
  if (node.enum) {
    const goName = goExportName(schemaName);
    const lines = [];
    lines.push(`// ${goName} is the generated Go form of the \`${schemaName}\` enum.`);
    for (const docLine of normalizeDoc(node.description)) lines.push(`// ${docLine}`);
    lines.push(`type ${goName} string`);
    lines.push('');
    lines.push('// Allowed values for the generated enum.');
    lines.push('const (');
    const seen = new Set();
    const constants = [];
    for (const value of node.enum) {
      let constName = `${goName}${goConstName(value)}`;
      if (seen.has(constName)) constName = `${constName}Alt`;
      seen.add(constName);
      constants.push({ constName, value });
    }
    const nameWidth = Math.max(...constants.map((entry) => entry.constName.length));
    const typeWidth = goName.length;
    for (const entry of constants) {
      lines.push(`\t${entry.constName.padEnd(nameWidth)} ${goName.padEnd(typeWidth)} = ${JSON.stringify(entry.value)}`);
    }
    lines.push(')');
    return lines.join('\n');
  }
  const goName = goExportName(schemaName);
  const lines = [];
  lines.push(`// ${goName} is the generated Go form of the \`${schemaName}\` schema.`);
  for (const docLine of normalizeDoc(node.description)) lines.push(`// ${docLine}`);
  if (node.type === 'string' && node.format === 'date-time') {
    // Alias rather than a distinct type: the wire form stays RFC 3339 and no
    // conversion is needed between domain and transport layers.
    lines.push(`type ${goName} = time.Time`);
    return lines.join('\n');
  }
  lines.push(`type ${goName} ${goTypeFor(bundle, node, schemaName)}`);
  return lines.join('\n');
}

// `type: object` with `additionalProperties` only, or a scalar/array shortcut.
function goSchemaKind(schema) {
  const types = normalizedTypes(schema);
  if (schema.enum) return 'enum';
  if (schema.const !== undefined) return 'alias';
  if (!types) {
    if (schema.properties) return 'struct';
    return 'alias';
  }
  if (types.list.length !== 1) return 'alias';
  if (types.list[0] === 'object' && schema.properties) return 'struct';
  return 'alias';
}

// ---------------------------------------------------------------------------------------
// TypeScript rendering
// ---------------------------------------------------------------------------------------

function tsTypeFor(bundle, schema, ctx) {
  const { name, schema: node } = deref(bundle, schema);
  if (name) return tsName(name);

  if (node.const !== undefined) return JSON.stringify(node.const);

  // An enum is a closed union of literals even when it also declares a scalar type,
  // so UI code gets exhaustiveness checking instead of a bare `string`.
  if (Array.isArray(node.enum)) {
    const union = node.enum.map((value) => JSON.stringify(value)).join(' | ');
    const types = normalizedTypes(node);
    return types && types.nullable ? `${union} | null` : union;
  }

  const types = normalizedTypes(node);
  if (!types) {
    if (node.items) return `${tsTypeFor(bundle, node.items, ctx)}[]`;
    if (node.properties || node.additionalProperties) return 'Record<string, unknown>';
    if (node.oneOf || node.anyOf || node.allOf) {
      fail(`composition at ${ctx} is not supported by the contract generator`);
    }
    return 'unknown';
  }
  if (types.list.length > 1) {
    return types.list.map((type) => tsTypeFor(bundle, { ...node, type }, ctx)).join(' | ');
  }
  const type = types.list[0];
  let out;
  switch (type) {
    case 'string':
      out = 'string';
      break;
    case 'integer':
    case 'number':
      out = 'number';
      break;
    case 'boolean':
      out = 'boolean';
      break;
    case 'array':
      out = `${tsTypeFor(bundle, node.items || {}, `${ctx}[]`)}[]`;
      break;
    case 'object': {
      if (!node.properties && node.additionalProperties !== undefined) {
        out =
          node.additionalProperties && node.additionalProperties !== true
            ? `Record<string, ${tsTypeFor(bundle, node.additionalProperties, `${ctx}{}`)}>`
            : 'Record<string, unknown>';
        break;
      }
      fail(`anonymous object at ${ctx} should have been promoted to a named schema`);
      out = 'unknown';
      break;
    }
    default:
      fail(`unsupported type "${type}" at ${ctx}`);
      out = 'unknown';
  }
  return types.nullable ? `${out} | null` : out;
}

// escapeTsDoc keeps generated JSDoc from being closed early by contract prose.
//
// A description containing "*/" (or a newline carrying one) would terminate the block comment
// and produce a file that does not parse, so the sequence is neutralized at generation time
// rather than left as a trap for whoever edits the YAML next.
function escapeTsDoc(line) {
  return String(line).replace(/\*\//g, '*\\/');
}

function renderTsInterface(bundle, schemaName, node) {
  const required = new Set(node.required || []);
  const lines = [];
  lines.push('/**');
  for (const docLine of normalizeDoc(node.description)) lines.push(` * ${escapeTsDoc(docLine)}`);
  lines.push(' */');
  lines.push(`export interface ${tsName(schemaName)} {`);
  for (const [propName, rawProp] of Object.entries(node.properties || {})) {
    const { name: refName, schema: prop } = deref(bundle, rawProp);
    const docLines = refName ? [] : normalizeDoc(prop.description);
    if (docLines.length > 0) {
      lines.push('  /**');
      for (const line of docLines) lines.push(`   * ${escapeTsDoc(line)}`);
      lines.push('   */');
    }
    // `exactOptionalPropertyTypes` (enabled by the Web workspace) distinguishes "absent" from
    // "present but undefined", so an optional property must also admit `undefined`. Without it
    // a client could not build a partial patch from a value it only conditionally has.
    const propertyType = tsTypeFor(bundle, rawProp, `${schemaName}.${propName}`);
    if (required.has(propName)) {
      lines.push(`  ${propName}: ${propertyType};`);
    } else {
      lines.push(`  ${propName}?: ${propertyType} | undefined;`);
    }
  }
  lines.push('}');
  return lines.join('\n');
}

function renderTsAlias(bundle, schemaName, node) {
  const lines = [];
  lines.push('/**');
  for (const docLine of normalizeDoc(node.description)) lines.push(` * ${escapeTsDoc(docLine)}`);
  lines.push(' */');
  lines.push(`export type ${tsName(schemaName)} = ${tsTypeFor(bundle, node, schemaName)};`);
  return lines.join('\n');
}

// ---------------------------------------------------------------------------------------
// Contract manifest (state machines and enums consumed by Go domain tests and TS UI)
// ---------------------------------------------------------------------------------------

function buildManifest(bundle) {
  const schemas = bundle.components.schemas || {};
  const enums = [];
  const machines = [];
  for (const schemaName of Object.keys(schemas).sort()) {
    const node = schemas[schemaName];
    if (!node || typeof node !== 'object') continue;
    if (Array.isArray(node.enum)) {
      enums.push({
        schema: schemaName,
        go_type: goExportName(schemaName),
        ts_type: schemaName,
        values: node.enum.slice(),
        extensible: node['x-fleetops-extensible'] === true,
      });
    }
    const expiry = node['x-fleetops-approval-expiry-seconds'];
    if (expiry) {
      for (const [level, seconds] of Object.entries(expiry)) {
        if (!Array.isArray(node.enum) || !node.enum.includes(level)) {
          fail(`${schemaName}: approval expiry for unknown level ${level}`);
        }
        if (!Number.isInteger(seconds) || seconds <= 0) {
          fail(`${schemaName}: approval expiry for ${level} must be a positive integer`);
        }
      }
    }
    const machine = node['x-fleetops-state-machine'];
    if (machine) {
      if (!node.enum) fail(`state machine ${schemaName} must also declare enum values`);
      const known = new Set(node.enum);
      const transitions = (machine.transitions || []).map((transition) => {
        if (!known.has(transition.from)) fail(`${schemaName}: unknown from-state ${transition.from}`);
        if (!known.has(transition.to)) fail(`${schemaName}: unknown to-state ${transition.to}`);
        if (!transition.trigger) fail(`${schemaName}: transition without trigger`);
        return {
          from: transition.from,
          to: transition.to,
          trigger: transition.trigger,
          description: transition.description || '',
        };
      });
      const seen = new Set();
      for (const transition of transitions) {
        const key = `${transition.from}\u0000${transition.trigger}`;
        if (seen.has(key)) {
          fail(`${schemaName}: trigger ${transition.trigger} is ambiguous from ${transition.from}`);
        }
        seen.add(key);
      }
      for (const state of machine.terminal || []) {
        if (!known.has(state)) fail(`${schemaName}: unknown terminal state ${state}`);
        if (transitions.some((transition) => transition.from === state)) {
          fail(`${schemaName}: terminal state ${state} must not have outgoing transitions`);
        }
      }
      if (!known.has(machine.initial)) fail(`${schemaName}: unknown initial state ${machine.initial}`);
      // A guarded transition leaves a state that is terminal for ordinary purposes (a Legal
      // Hold keeps a completed export alive until it is explicitly released). Modelled as a
      // guard rather than by dropping `expired` from the terminal set, so the ordinary rule
      // "terminal is immutable" still holds everywhere else.
      const guarded = (machine.guarded || []).map((entry) => {
        if (!known.has(entry.from)) fail(`${schemaName}: guarded transition from unknown state ${entry.from}`);
        if (!known.has(entry.to)) fail(`${schemaName}: guarded transition to unknown state ${entry.to}`);
        if (!entry.guard) fail(`${schemaName}: guarded transition without a guard name`);
        if (!entry.trigger) fail(`${schemaName}: guarded transition without a trigger`);
        if (!(machine.terminal || []).includes(entry.from)) {
          fail(`${schemaName}: guarded transition must start from a terminal state, got ${entry.from}`);
        }
        const conflicting = transitions.find(
          (transition) => transition.from === entry.from && transition.trigger === entry.trigger,
        );
        if (conflicting) {
          fail(`${schemaName}: trigger ${entry.trigger} from ${entry.from} is declared both guarded and unguarded`);
        }
        return {
          from: entry.from,
          to: entry.to,
          trigger: entry.trigger,
          guard: entry.guard,
          description: entry.description || '',
        };
      });
      machines.push({
        schema: schemaName,
        machine: machine.machine,
        go_type: goExportName(schemaName),
        initial: machine.initial,
        terminal: (machine.terminal || []).slice(),
        unknown_states: (machine.unknown_states || []).slice(),
        states: node.enum.slice(),
        triggers: Array.from(new Set([
          ...transitions.map((transition) => transition.trigger),
          ...guarded.map((entry) => entry.trigger),
        ])).sort(),
        guarded,
        transitions,
      });
    }
  }
  const operations = [];
  for (const [routePath, item] of Object.entries(bundle.paths || {})) {
    for (const method of ['get', 'post', 'put', 'patch', 'delete']) {
      const op = item[method];
      if (!op) continue;
      if (!op.operationId) fail(`${method.toUpperCase()} ${routePath} is missing operationId`);
      // A shared response is stored as a $ref in the bundle, so resolve it before deciding
      // whether the operation can return the common problem document.
      const problems = [];
      for (const [status, response] of Object.entries(op.responses || {})) {
        const resolved = response && response.$ref ? resolveRef(bundle, response.$ref) : response;
        const content = resolved && resolved.content && resolved.content['application/problem+json'];
        if (content) problems.push(status);
      }
      operations.push({
        operation_id: op.operationId,
        method: method.toUpperCase(),
        path: routePath,
        tag: (op.tags && op.tags[0]) || 'default',
        deprecated: op.deprecated === true,
        problem_statuses: problems.sort(),
      });
    }
  }
  operations.sort((a, b) => a.operation_id.localeCompare(b.operation_id));
  const approvalExpiry = [];
  for (const schemaName of enums.map((entry) => entry.schema).sort()) {
    const expiry = schemas[schemaName] && schemas[schemaName]['x-fleetops-approval-expiry-seconds'];
    if (!expiry) continue;
    approvalExpiry.push({ schema: schemaName, seconds_by_level: { ...expiry } });
  }
  return {
    openapi: bundle.openapi,
    api_version: bundle.info.version,
    source: HEADER_SOURCE,
    enums,
    state_machines: machines.sort((a, b) => a.schema.localeCompare(b.schema)),
    approval_expiry: approvalExpiry,
    operations,
  };
}

function renderManifestJson(manifest) {
  return `${JSON.stringify(manifest, null, 2)}\n`;
}

// ---------------------------------------------------------------------------------------
// Go contract vocabulary (enums + transition tables) used by internal/domain
// ---------------------------------------------------------------------------------------

function renderGoContractFile(manifest) {
  const out = [];
  out.push('// Code generated by tools/contract-gen from api/openapi/fleetops.v1.yaml. DO NOT EDIT.');
  out.push('');
  out.push('package contract');
  out.push('');
  out.push('import (');
  out.push('\t"fmt"');
  out.push('\t"strings"');
  out.push(')');
  out.push('');
  out.push('// SourceDigest identifies the contract revision these constants were generated from.');
  out.push(`const SourceDigest = ${JSON.stringify(manifest.source)}`);
  out.push('');

  for (const enumDef of manifest.enums) {
    const goType = enumDef.go_type;
    const constPrefix = goType;
    out.push(`// ${goType} is the generated form of the ${enumDef.schema} schema.`);
    if (enumDef.values.every((value) => typeof value === 'string')) {
      out.push(`type ${goType} string`);
      out.push('');
    } else {
      fail(`${enumDef.schema}: only string enums are supported`);
    }
    out.push(`// ${goType} values generated from the ${enumDef.schema} schema.`);
    out.push(`//`);
    out.push(`// These constants are wire and persisted values: never rename or translate them.`);
    out.push(`const (`);
    const seen = new Set();
    const constants = [];
    for (const value of enumDef.values) {
      let constName = `${constPrefix}${goConstName(value)}`;
      if (seen.has(constName)) constName = `${constName}Alt`;
      seen.add(constName);
      constants.push({ constName, value });
    }
    // gofmt aligns the identifier and type columns inside one const block.
    const nameWidth = Math.max(...constants.map((entry) => entry.constName.length));
    const typeWidth = Math.max(...constants.map(() => goType.length));
    for (const entry of constants) {
      out.push(`\t${entry.constName.padEnd(nameWidth)} ${goType.padEnd(typeWidth)} = ${JSON.stringify(entry.value)}`);
    }
    out.push(')');
    out.push('');
    out.push(`// ${constPrefix}Values lists every legal ${enumDef.schema} value once.`);
    out.push(`var ${constPrefix}Values = []${goType}{`);
    for (const value of enumDef.values) out.push(`\t${JSON.stringify(value)},`);
    out.push('}');
    out.push('');
    if (enumDef.schema === 'ErrorCode' || enumDef.extensible) {
      out.push(`// ${constPrefix}Extensible reports whether unknown values must be tolerated by clients.`);
      out.push(`const ${constPrefix}Extensible = ${enumDef.extensible ? 'true' : 'false'}`);
      out.push('');
    }
  }

  for (const machine of manifest.state_machines) {
    const goType = machine.go_type;
    out.push(`// ${machine.machine} declares the legal ${machine.schema} transitions.`);
    out.push('// A state may only change through a documented trigger; anything else is rejected.');
    out.push(`type ${machine.machine}Transition struct {`);
    out.push('\tFrom    ' + goType);
    out.push('\tTo      ' + goType);
    out.push('\tTrigger string');
    out.push('}');
    out.push('');
    out.push(`// ${machine.machine}Initial is the only state a new ${machine.schema} may start in.`);
    out.push(`const ${machine.machine}Initial ${goType} = ${JSON.stringify(machine.initial)}`);
    out.push('');
    // gofmt collapses an empty composite literal onto one line, so emit it that way rather
    // than relying on a formatter pass that CI would otherwise report as drift.
    const emitStringSlice = (varName, doc, values) => {
      out.push(doc);
      if (values.length === 0) {
        out.push(`var ${varName} = []${goType}{}`);
        return;
      }
      out.push(`var ${varName} = []${goType}{`);
      for (const value of values) out.push(`\t${JSON.stringify(value)},`);
      out.push('}');
    };
    emitStringSlice(`${machine.machine}Terminal`, `// ${machine.machine}Terminal lists states with no outgoing transitions.`, machine.terminal);
    out.push('');
    emitStringSlice(`${machine.machine}Unknown`, `// ${machine.machine}Unknown lists states whose real-world outcome is unconfirmed.`, machine.unknown_states);
    out.push('');
    out.push(`// ${machine.machine}Triggers lists every declared trigger name once.`);
    out.push(`var ${machine.machine}Triggers = []string{`);
    for (const trigger of machine.triggers) out.push(`\t${JSON.stringify(trigger)},`);
    out.push('}');
    out.push('');
    if (machine.guarded.length > 0) {
      out.push(`// ${machine.machine}GuardedTransition is a transition that leaves a terminal state only`);
      out.push('// when an external guard (such as Legal Hold) is satisfied. Ordinary triggers never');
      out.push('// leave a terminal state, so immutability holds unless the guard applies.');
      out.push(`type ${machine.machine}GuardedTransition struct {`);
      out.push('\tFrom    ' + goType);
      out.push('\tTo      ' + goType);
      out.push('\tTrigger string');
      out.push('\tGuard   string');
      out.push('}');
      out.push('');
      out.push(`// ${machine.machine}Guarded lists every guarded transition.`);
      out.push(`var ${machine.machine}Guarded = []${machine.machine}GuardedTransition{`);
      for (const entry of machine.guarded) {
        out.push(
          `\t{From: ${JSON.stringify(entry.from)}, To: ${JSON.stringify(entry.to)}, Trigger: ${JSON.stringify(entry.trigger)}, Guard: ${JSON.stringify(entry.guard)}},`,
        );
      }
      out.push('}');
      out.push('');
      out.push(`// ${machine.machine}IsGuarded reports whether leaving the state requires a guard.`);
      out.push(`func ${machine.machine}IsGuarded(state ${goType}) bool {`);
      out.push('\tfor _, entry := range ' + machine.machine + 'Guarded {');
      out.push('\t\tif entry.From == state {');
      out.push('\t\t\treturn true');
      out.push('\t\t}');
      out.push('\t}');
      out.push('\treturn false');
      out.push('}');
      out.push('');
      out.push(`// ${machine.machine}GuardedTarget resolves a guarded transition, reporting which guard`);
      out.push('// must be satisfied first. It never applies the transition itself.');
      out.push(`func ${machine.machine}GuardedTarget(from ${goType}, trigger string) (${goType}, string, bool) {`);
      out.push('\tfor _, entry := range ' + machine.machine + 'Guarded {');
      out.push('\t\tif entry.From == from && entry.Trigger == trigger {');
      out.push('\t\t\treturn entry.To, entry.Guard, true');
      out.push('\t\t}');
      out.push('\t}');
      out.push('\treturn from, "", false');
      out.push('}');
      out.push('');
    }
    out.push(`// ${machine.machine}Transitions is the complete transition table.`);
    out.push(`var ${machine.machine}Transitions = []${machine.machine}Transition{`);
    for (const transition of machine.transitions) {
      out.push(
        `\t{From: ${JSON.stringify(transition.from)}, To: ${JSON.stringify(transition.to)}, Trigger: ${JSON.stringify(transition.trigger)}},`,
      );
    }
    out.push('}');
    out.push('');
    out.push(`// ${machine.machine}Next resolves the target state for a trigger from the current state.`);
    out.push(`func ${machine.machine}Next(from ${goType}, trigger string) (${goType}, error) {`);
    out.push('\tfor _, transition := range ' + machine.machine + 'Transitions {');
    out.push('\t\tif transition.From == from && transition.Trigger == trigger {');
    out.push('\t\t\treturn transition.To, nil');
    out.push('\t\t}');
    out.push('\t}');
    out.push('\treturn from, fmt.Errorf("transition rejected: %s cannot apply trigger %q", from, trigger)');
    out.push('}');
    out.push('');
    out.push(`// ${machine.machine}CanTransition reports whether the trigger is legal from the state.`);
    out.push(`func ${machine.machine}CanTransition(from ${goType}, trigger string) bool {`);
    out.push('\t_, err := ' + machine.machine + `Next(from, trigger)`);
    out.push('\treturn err == nil');
    out.push('}');
    out.push('');
    out.push(`// ${machine.machine}IsTerminal reports whether the state accepts no further transitions.`);
    out.push(`func ${machine.machine}IsTerminal(state ${goType}) bool {`);
    out.push('\tfor _, terminal := range ' + machine.machine + 'Terminal {');
    out.push('\t\tif terminal == state {');
    out.push('\t\t\treturn true');
    out.push('\t\t}');
    out.push('\t}');
    out.push('\treturn false');
    out.push('}');
    out.push('');
    out.push(`// ${machine.machine}IsKnown reports whether the value is a declared state.`);
    out.push(`func ${machine.machine}IsKnown(state ${goType}) bool {`);
    out.push(`\tfor _, candidate := range ${goType}Values {`);
    out.push('\t\tif candidate == state {');
    out.push('\t\t\treturn true');
    out.push('\t\t}');
    out.push('\t}');
    out.push('\treturn false');
    out.push('}');
    out.push('');
    out.push(`// ${machine.machine}IsUnknownOutcome reports whether the state needs reconciliation.`);
    out.push(`func ${machine.machine}IsUnknownOutcome(state ${goType}) bool {`);
    out.push('\tfor _, unknown := range ' + machine.machine + 'Unknown {');
    out.push('\t\tif unknown == state {');
    out.push('\t\t\treturn true');
    out.push('\t\t}');
    out.push('\t}');
    out.push('\treturn false');
    out.push('}');
    out.push('');
    out.push(`// Parse${goType} validates untrusted input against the declared ${machine.schema} values.`);
    out.push(`func Parse${goType}(raw string) (${goType}, error) {`);
    out.push(`\tstate := ${goType}(strings.TrimSpace(raw))`);
    out.push(`\tif !${machine.machine}IsKnown(state) {`);
    out.push(`\t\treturn "", fmt.Errorf("unknown ${machine.schema} value %q", raw)`);
    out.push('\t}');
    out.push('\treturn state, nil');
    out.push('}');
    out.push('');
  }

  for (const entry of manifest.approval_expiry) {
    const goType = goExportName(entry.schema);
    out.push(`// ${goType}ApprovalExpirySeconds is the approval window per ${entry.schema} level.`);
    out.push('// Risk policy is fixed by the contract: a longer window would silently weaken approval.');
    out.push(`var ${goType}ApprovalExpirySeconds = map[${goType}]int{`);
    // gofmt aligns the values of a multi-line map literal by their colon.
    const keys = Object.entries(entry.seconds_by_level);
    const keyWidth = Math.max(...keys.map(([level]) => JSON.stringify(level).length + 1));
    for (const [level, seconds] of keys) {
      const key = `${JSON.stringify(level)}:`;
      out.push(`\t${key.padEnd(keyWidth)} ${seconds},`);
    }
    out.push('}')
    out.push('');
  }

  // Parse helpers for plain enums that are not state machines.
  const machineSchemas = new Set(manifest.state_machines.map((machine) => machine.schema));
  for (const enumDef of manifest.enums) {
    if (machineSchemas.has(enumDef.schema)) continue;
    const goType = enumDef.go_type;
    out.push(`// Parse${goType} validates untrusted input against the declared ${enumDef.schema} values.`);
    out.push(`func Parse${goType}(raw string) (${goType}, error) {`);
    out.push(`\tvalue := ${goType}(strings.TrimSpace(raw))`);
    out.push(`\tfor _, candidate := range ${goType}Values {`);
    out.push('\t\tif candidate == value {');
    out.push('\t\t\treturn value, nil');
    out.push('\t\t}');
    out.push('\t}');
    out.push(`\treturn "", fmt.Errorf("unknown ${enumDef.schema} value %q", raw)`);
    out.push('}');
    out.push('');
  }

  return `${out.join('\n').replace(/\n+$/, '')}\n`;
}

// ---------------------------------------------------------------------------------------
// Go API DTOs
// ---------------------------------------------------------------------------------------

function renderGoApiFile(bundle, schemaNames) {
  const out = [];
  out.push('// Code generated by tools/contract-gen from api/openapi/fleetops.v1.yaml. DO NOT EDIT.');
  out.push('');
  out.push('// Package generated holds the transport DTOs for FleetOps API v1.');
  out.push('//');
  out.push('// Adapters (REST, MCP, CLI) may use these types at their boundary. Application');
  out.push('// services use the domain model instead, so a wire-format change never edits');
  out.push('// business rules and a domain rule never depends on an HTTP shape.');
  out.push('package generated');
  out.push('');
  const usesTime = schemaNames.some((name) => {
    const node = bundle.components.schemas[name];
    return JSON.stringify(node).includes('date-time');
  });
  if (usesTime) {
    out.push('import "time"');
    out.push('');
  }
  for (const schemaName of schemaNames) {
    const node = bundle.components.schemas[schemaName];
    if (goSchemaKind(node) === 'struct') {
      out.push(renderGoStruct(bundle, schemaName, node));
    } else {
      if (goSchemaKind(node) === 'enum' && !normalizedTypes(node)) continue;
      out.push(renderGoAlias(bundle, schemaName, node));
    }
    out.push('');
  }
  return `${out.join('\n').replace(/\n+$/, '')}\n`;
}

// ---------------------------------------------------------------------------------------
// TypeScript output
// ---------------------------------------------------------------------------------------

function renderTsFile(bundle, manifest) {
  const out = [];
  out.push('/**');
  out.push(' * Code generated by tools/contract-gen from api/openapi/fleetops.v1.yaml. DO NOT EDIT.');
  out.push(' *');
  out.push(' * These types are the single source of truth for API v1 payloads. UI and client');
  out.push(' * adapters must import them instead of redeclaring DTOs.');
  out.push(' */');
  out.push('');
  // No blanket eslint-disable here: the Web workspace lints with --max-warnings 0, and an
  // unnecessary directive is itself reported. If a rule ever needs suppression, scope it to the
  // specific construct rather than the whole generated file.
  const schemaNames = Object.keys(bundle.components.schemas).sort();
  for (const schemaName of schemaNames) {
    const node = bundle.components.schemas[schemaName];
    if (goSchemaKind(node) === 'struct') {
      out.push(renderTsInterface(bundle, schemaName, node));
    } else {
      out.push(renderTsAlias(bundle, schemaName, node));
    }
    out.push('');
  }

  // State machine tables so UI code renders only legal actions.
  out.push('/**');
  out.push(' * Legal state transitions declared by the contract.');
  out.push(' * UI code must render actions from this table instead of guessing.');
  out.push(' */');
  out.push('export const stateMachines = {');
  for (const machine of manifest.state_machines) {
    out.push(`  ${machine.machine}: {`);
    out.push(`    schema: ${JSON.stringify(machine.schema)},`);
    out.push(`    initial: ${JSON.stringify(machine.initial)} as ${machine.go_type},`);
    out.push(`    terminal: ${JSON.stringify(machine.terminal)} as ${machine.go_type}[],`);
    out.push(`    unknown: ${JSON.stringify(machine.unknown_states)} as ${machine.go_type}[],`);
    out.push('    transitions: [');
    for (const transition of machine.transitions) {
      out.push(
        `      { from: ${JSON.stringify(transition.from)}, to: ${JSON.stringify(transition.to)}, trigger: ${JSON.stringify(transition.trigger)} },`,
      );
    }
    out.push(`    ] as ReadonlyArray<{ from: ${machine.go_type}; to: ${machine.go_type}; trigger: string }>,`);
    out.push('  },');
  }
  out.push('} as const;');
  out.push('');
  out.push('/**');
  out.push(' * API v1 operations with their method and path, generated from the OpenAPI document.');
  out.push(' */');
  out.push('export type ApiOperationId =');
  manifest.operations.forEach((operation) => {
    out.push(`  | ${JSON.stringify(operation.operation_id)}`);
  });
  out.push('  ;');
  out.push('');
  out.push('export const apiOperations: ReadonlyArray<{');
  out.push('  operationId: ApiOperationId;');
  out.push('  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";');
  out.push('  path: string;');
  out.push('  tag: string;');
  out.push('  deprecated: boolean;');
  out.push('}> = [');
  for (const operation of manifest.operations) {
    out.push(
      `  { operationId: ${JSON.stringify(operation.operation_id)}, method: ${JSON.stringify(operation.method)}, path: ${JSON.stringify(operation.path)}, tag: ${JSON.stringify(operation.tag)}, deprecated: ${operation.deprecated} },`,
    );
  }
  out.push('];');
  out.push('');
  return `${out.join('\n').replace(/\n+$/, '')}\n`;
}

// ---------------------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------------------

function collectApiSchemas(bundle) {
  // Every component schema that is a transport DTO. Enum vocabularies are emitted into
  // the Go contract package as well; DTO enums still need their own type for wire use.
  return Object.keys(bundle.components.schemas).sort();
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (!fs.existsSync(args.bundle)) {
    fail(`bundle not found: ${args.bundle} (run tools/contract-gen/bundle.sh first)`);
  }
  const bundle = JSON.parse(fs.readFileSync(args.bundle, 'utf8'));
  if (bundle.openapi !== '3.1.0') fail(`expected OpenAPI 3.1.0, found ${bundle.openapi}`);
  const manifest = buildManifest(bundle);
  const schemaNames = collectApiSchemas(bundle);

  const outputs = new Map();
  outputs.set('contracts/generated/contract.manifest.json', renderManifestJson(manifest));
  // The Web workspace is its own TypeScript root and may not import from outside `web/`,
  // so the manifest the contract tests assert against is mirrored beside the generated types.
  outputs.set('web/src/api/contract.manifest.json', renderManifestJson(manifest));
  // Same reason: the contract tests assert on schema detail, so the resolved document is
  // mirrored too. Both mirrors are generated artefacts, never hand-edited.
  outputs.set('web/src/api/contract.bundle.json', `${JSON.stringify(bundle, null, 2)}\n`);
  outputs.set('internal/domain/contract/vocabulary.gen.go', renderGoContractFile(manifest));
  outputs.set('internal/api/generated/models.gen.go', renderGoApiFile(bundle, schemaNames));
  outputs.set('web/src/api/schema.gen.ts', renderTsFile(bundle, manifest));

  let stale = 0;
  for (const [relative, content] of outputs) {
    const target = path.join(args.out, relative);
    if (args.check) {
      if (!fs.existsSync(target)) {
        process.stderr.write(`contract-gen: missing generated file ${relative}\n`);
        stale += 1;
        continue;
      }
      const existing = fs.readFileSync(target, 'utf8');
      if (existing !== content) {
        process.stderr.write(`contract-gen: stale generated file ${relative}\n`);
        stale += 1;
      }
    } else {
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, content);
      process.stdout.write(`wrote ${relative}\n`);
    }
  }
  if (args.check) {
    if (stale > 0) {
      fail(`${stale} generated file(s) are out of date; run make contracts-generate`);
    }
    process.stdout.write('contract-gen: generated files are up to date\n');
  }
}

main();
