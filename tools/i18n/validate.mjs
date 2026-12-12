#!/usr/bin/env node
/**
 * Locale catalog validator (Issue #57).
 *
 * Runs with plain `node` — no build step and no dependencies — because CI must be able to
 * validate catalogs before (and independently of) the Web build. Node strips the TypeScript
 * types on import, and every catalog module imports types only, so nothing needs bundling.
 *
 * What it proves, for every catalog under web/src/i18n/catalog/locales:
 *
 *   1. Metadata: the tag is canonical BCP-47, matches the file name, has a native name, a valid
 *      direction, and a plural rule consistent with the locale's CLDR categories.
 *   2. Structure: leaves are non-empty strings or plural messages with `other`, and plural
 *      categories are categories that locale's plural rule can actually select.
 *   3. Parity: key set, leaf kind (string vs plural) and placeholder set (name and kind) match
 *      the canonical locale exactly, so a missing translation is a CI failure.
 *   4. Placeholders: every template parses, and every plural variant of one key carries the
 *      same placeholders.
 *   5. Usage: every key a translation call site names exists, every catalog key is used by some
 *      source file, and no call site concatenates or interpolates a key. (A literal map such as
 *      ERROR_KEYS is allowed: its values are literals, so the key stays visible here.)
 *   6. Capability: the locale list and endonyms advertised by the API
 *      (internal/domain/health.go) equal the shipped catalogs, with exactly one default.
 *
 * Exemptions are explicit and reviewable: tools/i18n/unused-allowlist.json maps an unused key
 * to the reason it is intentionally unused. Anything not exempted must be used.
 *
 * Exit codes: 0 all checks passed, 1 findings, 2 the validator itself could not run.
 */

import fs from 'node:fs';
import path from 'node:path';

import { canonicalizeLocale, isWellFormedLocalePreference } from '../../web/src/api/locale.ts';
import { findTemplateProblems, parsePlaceholders } from '../../web/src/i18n/catalog/placeholder.ts';

const REPO_ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..', '..');
const LOCALES_DIR = path.join(REPO_ROOT, 'web/src/i18n/catalog/locales');
const SOURCE_DIR = path.join(REPO_ROOT, 'web/src');
const ALLOWLIST_FILE = path.join(REPO_ROOT, 'tools/i18n/unused-allowlist.json');
const CAPABILITY_FILE = path.join(REPO_ROOT, 'internal/domain/health.go');
const CANONICAL_TAG = 'en-US';
const PLURAL_RULES = { 'one-other': ['one', 'other'], 'other-only': ['other'] };

/** @typedef {{ file: string, message: string }} Finding */

const findings = [];
const addFinding = (file, message) =>
  findings.push({ file: path.relative(REPO_ROOT, file), message });

/** Colour only when attached to a terminal; CI logs stay plain. */
const useColour = process.stdout.isTTY === true;
const paint = (code, text) => (useColour ? `\u001B[${code}m${text}\u001B[0m` : text);

/** Recursively lists files with one of the given extensions. */
function walk(dir, extensions, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walk(full, extensions, out);
    } else if (extensions.some((extension) => entry.name.endsWith(extension))) {
      out.push(full);
    }
  }
  return out;
}

/** True when a catalog value is a plural message rather than a nested namespace. */
function isPluralMessage(value) {
  return typeof value === 'object' && value !== null && typeof value.other === 'string';
}

/** Flattens a catalog to `dotted.key -> leaf`. */
function flatten(node, prefix = '', out = new Map()) {
  for (const [segment, value] of Object.entries(node)) {
    const key = prefix === '' ? segment : `${prefix}.${segment}`;
    if (typeof value === 'string' || isPluralMessage(value)) {
      out.set(key, value);
    } else if (typeof value === 'object' && value !== null) {
      flatten(value, key, out);
    } else {
      out.set(key, undefined);
    }
  }
  return out;
}

/** Every message variant of one leaf. */
function variantsOf(leaf) {
  return isPluralMessage(leaf) ? Object.values(leaf) : [leaf];
}

/** The placeholder signature of one message, order-independent. */
function placeholderSignature(message) {
  return parsePlaceholders(message)
    .map((spec) => `${spec.name}:${spec.kind}`)
    .sort()
    .join(',');
}

/** The placeholder signature of a whole leaf: variants must agree with each other. */
function leafSignature(leaf, file, key) {
  const signatures = new Set(variantsOf(leaf).map(placeholderSignature));
  if (signatures.size > 1) {
    addFinding(
      file,
      `${key}: plural variants carry different placeholders (${[...signatures].join(' | ')})`,
    );
  }
  return signatures.values().next().value ?? '';
}

/** Checks a leaf's template syntax, plural categories and non-emptiness. */
function checkLeaf(file, locale, tag, key, leaf) {
  if (typeof leaf === 'string') {
    if (leaf.trim() === '') addFinding(file, `${key}: empty message`);
  } else if (isPluralMessage(leaf)) {
    const categories = PLURAL_RULES[locale.metadata.pluralRule];
    for (const [category, message] of Object.entries(leaf)) {
      if (typeof message !== 'string') {
        addFinding(file, `${key}.${category}: plural variant is not a string`);
        continue;
      }
      if (message.trim() === '') addFinding(file, `${key}.${category}: empty plural variant`);
      if (!categories.includes(category)) {
        addFinding(
          file,
          `${key}.${category}: ${tag} plural rule "${locale.metadata.pluralRule}" never selects "${category}" (allowed: ${categories.join(', ')})`,
        );
      }
    }
  } else {
    addFinding(file, `${key}: leaf is neither a string nor a plural message`);
    return;
  }
  for (const message of variantsOf(leaf)) {
    for (const problem of findTemplateProblems(String(message))) {
      addFinding(file, `${key}: ${problem}`);
    }
  }
}

/** Checks the picker metadata of one catalog module. */
function checkMetadata(file, tag, metadata) {
  const expected = path.basename(file, '.ts');
  if (typeof metadata !== 'object' || metadata === null) {
    addFinding(file, 'module does not export `metadata`');
    return null;
  }
  if (metadata.tag !== expected) {
    addFinding(file, `metadata.tag "${metadata.tag}" does not match the file name "${expected}"`);
  }
  if (metadata.tag !== tag) {
    addFinding(file, `metadata.tag "${metadata.tag}" is not the canonical spelling "${tag}"`);
  }
  if (typeof metadata.nativeName !== 'string' || metadata.nativeName.trim() === '') {
    addFinding(file, 'metadata.nativeName is missing');
  }
  if (metadata.direction !== 'ltr' && metadata.direction !== 'rtl') {
    addFinding(file, `metadata.direction "${metadata.direction}" is not ltr or rtl`);
  }
  const categories = PLURAL_RULES[metadata.pluralRule];
  if (categories === undefined) {
    addFinding(file, `metadata.pluralRule "${metadata.pluralRule}" is unknown`);
    return null;
  }
  const cldr = new Intl.PluralRules(tag).resolvedOptions().pluralCategories;
  const missing = categories.filter((category) => !cldr.includes(category));
  if (missing.length > 0) {
    addFinding(
      file,
      `metadata.pluralRule "${metadata.pluralRule}" claims ${missing.join(', ')}, but ${tag} CLDR categories are ${cldr.join(', ')}`,
    );
  }
  return metadata;
}

/**
 * Loads every catalog module.
 *
 * A module that fails to import is reported rather than thrown, so one broken catalog still
 * lets the report name every other problem.
 */
async function loadCatalog(file) {
  const tag = path.basename(file, '.ts');
  if (!isWellFormedLocalePreference(tag) || tag === 'auto') {
    addFinding(file, `file name "${tag}" is not a canonical BCP-47 tag`);
    return null;
  }
  if (canonicalizeLocale(tag) !== tag) {
    addFinding(
      file,
      `file name "${tag}" is not the canonical spelling "${canonicalizeLocale(tag)}"`,
    );
    return null;
  }
  let module;
  try {
    module = await import(new URL(`file://${file}`).href);
  } catch (error) {
    addFinding(file, `cannot be imported by node: ${error.message}`);
    return null;
  }
  if (typeof module.messages !== 'object' || module.messages === null) {
    addFinding(file, 'module does not export `messages`');
    return null;
  }
  const metadata = checkMetadata(file, tag, module.metadata);
  return metadata === null ? null : { tag, file, metadata, messages: module.messages };
}

/**
 * Removes comments while leaving string literals intact.
 *
 * Without this, a doc comment that mentions `t('errors.not_found')` would count as a call site
 * and a key could pass the unused check without ever being rendered. The scanner walks the
 * source once, tracking whether it is inside a string, so a `//` inside a URL literal is not
 * mistaken for a comment.
 */
function stripComments(source) {
  let out = '';
  let index = 0;
  let quote = null;
  while (index < source.length) {
    const char = source[index];
    const next = source[index + 1];
    if (quote !== null) {
      out += char;
      if (char === '\\' && index + 1 < source.length) {
        out += source[index + 1];
        index += 2;
        continue;
      }
      if (char === quote) quote = null;
      index += 1;
      continue;
    }
    if (char === '/' && next === '/') {
      while (index < source.length && source[index] !== '\n') index += 1;
      continue;
    }
    if (char === '/' && next === '*') {
      index += 2;
      while (index < source.length && !(source[index] === '*' && source[index + 1] === '/'))
        index += 1;
      index += 2;
      continue;
    }
    if (char === "'" || char === '"' || char === '`') quote = char;
    out += char;
    index += 1;
  }
  return out;
}

/**
 * Collects the keys named by translation call sites and the string literals of the source.
 *
 * A key is "used" when it appears as a complete literal anywhere outside the catalog
 * directory — that covers both `t('errors.not_found')` and an `ERROR_KEYS`-style map whose
 * values are keys, without needing to evaluate the code.
 */
function scanUsage(catalogsDir) {
  const literalPattern = /(['"])([A-Za-z][A-Za-z0-9_-]*(?:\.[A-Za-z][A-Za-z0-9_-]*)+)\1/g;
  const callPatterns = [/\bt\(\s*(['"])([^'"]+)\1/g, /\bt\(\s*`/g, /\bt\(\s*[^'"\s][^,)]*\+/g];
  const literals = new Set();
  const calledKeys = new Set();
  const dynamicCalls = [];

  for (const file of walk(SOURCE_DIR, ['.ts', '.tsx'])) {
    if (file.startsWith(catalogsDir + path.sep)) continue;
    if (/\.test\.(ts|tsx)$/.test(file)) continue;
    const source = stripComments(fs.readFileSync(file, 'utf8'));
    for (const match of source.matchAll(literalPattern)) {
      literals.add(match[2]);
    }
    for (const match of source.matchAll(callPatterns[0])) {
      calledKeys.add(match[2]);
    }
    for (const [index, pattern] of callPatterns.entries()) {
      // Entry 0 is the literal-call collector above; these are the shapes that hide a key.
      if (index === 0) continue;
      for (const match of source.matchAll(pattern)) {
        dynamicCalls.push({ file, snippet: match[0] });
      }
    }
  }
  return { literals, calledKeys, dynamicCalls };
}

/**
 * Reports user-visible text written directly into a component.
 *
 * This is a heuristic, deliberately narrow: it flags JSX text nodes that contain letters and the
 * attributes that render into the page (`title`, `placeholder`, `alt`, `aria-label`). Class names,
 * test ids and roles are not user-visible copy, so they are not flagged — a checker that cries
 * wolf gets switched off.
 */
function checkHardcodedStrings() {
  // `(?=<\/)` requires a closing tag: that is what separates a JSX text node from a generic
  // argument list such as `createTranslator<AppCatalog>(...)`, which has the same `>` on its left.
  const jsxText = />([^<>{}]*[A-Za-z\u4e00-\u9fff][^<>{}]*)(?=<\/)/g;
  const visibleAttribute =
    /\b(title|placeholder|alt|aria-label)\s*=\s*(['"])([^'"]*[A-Za-z\u4e00-\u9fff][^'"]*)\2/g;
  const problems = [];
  for (const file of walk(SOURCE_DIR, ['.tsx'])) {
    if (/\.test\.tsx$/.test(file)) continue;
    const source = stripComments(fs.readFileSync(file, 'utf8'));
    for (const match of source.matchAll(jsxText)) {
      const text = match[1].trim();
      if (text === '') continue;
      problems.push({ file, text });
    }
    for (const match of source.matchAll(visibleAttribute)) {
      problems.push({ file, text: `${match[1]}="${match[3]}"` });
    }
  }
  return problems;
}

/**
 * Compares the shipped catalogs with the instance locale capability.
 *
 * The API advertises the supported set (and each locale's endonym) to clients that have not
 * signed in yet; the Web and CLI catalogs render it. Two lists of the same fact drift, so the
 * capability is checked against the catalogs instead of being trusted: a locale added to one
 * side only fails here rather than at runtime, where a user would see a language the instance
 * cannot render. The source is parsed narrowly on purpose — if the declaration is restructured,
 * this check fails loudly and the pattern gets updated with it.
 */
function checkCapabilityConsistency(locales) {
  if (!fs.existsSync(CAPABILITY_FILE)) {
    addFinding(CAPABILITY_FILE, 'the instance locale capability is missing');
    return;
  }
  const source = fs.readFileSync(CAPABILITY_FILE, 'utf8');
  const block = source.match(
    /func DefaultInstanceLocaleConfig\(\) InstanceLocaleConfig \{[\s\S]*?\n\}/,
  );
  if (block === null) {
    addFinding(
      CAPABILITY_FILE,
      'cannot find DefaultInstanceLocaleConfig(); update the i18n capability check with it',
    );
    return;
  }
  const declared = new Map();
  let defaults = 0;
  for (const entry of block[0].matchAll(/\{([^}]*)\}/g)) {
    const fields = entry[1];
    const tag = /Tag:\s*"([^"]*)"/.exec(fields);
    const nativeName = /NativeName:\s*"([^"]*)"/.exec(fields);
    if (tag === null || nativeName === null) continue;
    if (/IsDefault:\s*true/.test(fields)) defaults += 1;
    declared.set(tag[1], nativeName[1]);
  }
  if (defaults !== 1) {
    addFinding(
      CAPABILITY_FILE,
      `exactly one locale must be marked IsDefault, found ${String(defaults)}`,
    );
  }
  const shipped = new Map(locales.map((locale) => [locale.tag, locale.metadata.nativeName]));
  for (const [tag, nativeName] of shipped) {
    if (!declared.has(tag)) {
      addFinding(
        CAPABILITY_FILE,
        `${tag}: the catalog exists but the capability does not advertise it`,
      );
    } else if (declared.get(tag) !== nativeName) {
      addFinding(
        CAPABILITY_FILE,
        `${tag}: capability native name "${declared.get(tag)}" does not match the catalog's "${nativeName}"`,
      );
    }
  }
  for (const tag of declared.keys()) {
    if (!shipped.has(tag)) {
      addFinding(CAPABILITY_FILE, `${tag}: advertised by the capability but no catalog ships it`);
    }
  }
}

/** Reads the explicit unused-key exemptions. */
function readAllowlist() {
  if (!fs.existsSync(ALLOWLIST_FILE)) return new Map();
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(ALLOWLIST_FILE, 'utf8'));
  } catch (error) {
    addFinding(ALLOWLIST_FILE, `is not valid JSON: ${error.message}`);
    return new Map();
  }
  const allowlist = new Map();
  for (const [key, reason] of Object.entries(parsed)) {
    if (typeof reason !== 'string' || reason.trim() === '') {
      addFinding(ALLOWLIST_FILE, `${key}: an exemption needs a written reason`);
      continue;
    }
    allowlist.set(key, reason);
  }
  return allowlist;
}

/** Compares a locale against the canonical catalog. */
function checkParity(file, tag, canonical, locale) {
  for (const [key, expected] of canonical) {
    if (!locale.has(key)) {
      addFinding(file, `${key}: missing (present in ${CANONICAL_TAG})`);
      continue;
    }
    const actual = locale.get(key);
    if (isPluralMessage(expected) !== isPluralMessage(actual)) {
      addFinding(
        file,
        `${key}: is ${isPluralMessage(actual) ? 'a plural message' : 'a plain string'} but ${CANONICAL_TAG} has ${isPluralMessage(expected) ? 'a plural message' : 'a plain string'}`,
      );
      continue;
    }
    const expectedSignature = leafSignature(expected, file, key);
    const actualSignature = leafSignature(actual, file, key);
    if (expectedSignature !== actualSignature) {
      addFinding(
        file,
        `${key}: placeholders "${actualSignature}" do not match ${CANONICAL_TAG} "${expectedSignature}"`,
      );
    }
  }
  for (const key of locale.keys()) {
    if (!canonical.has(key)) addFinding(file, `${key}: not present in ${CANONICAL_TAG}`);
  }
  if (tag === CANONICAL_TAG) return;
}

async function main() {
  const files = fs
    .readdirSync(LOCALES_DIR)
    .filter((name) => name.endsWith('.ts'))
    .sort()
    .map((name) => path.join(LOCALES_DIR, name));

  if (files.length === 0) {
    console.error(`no locale catalogs found in ${path.relative(REPO_ROOT, LOCALES_DIR)}`);
    process.exit(2);
  }

  const locales = [];
  for (const file of files) {
    const locale = await loadCatalog(file);
    if (locale !== null) locales.push(locale);
  }

  const canonicalLocale = locales.find((locale) => locale.tag === CANONICAL_TAG);
  if (canonicalLocale === undefined) {
    console.error(`the canonical catalog ${CANONICAL_TAG}.ts is missing`);
    process.exit(2);
  }

  const canonical = flatten(canonicalLocale.messages);
  for (const [key, leaf] of canonical) {
    checkLeaf(canonicalLocale.file, canonicalLocale, CANONICAL_TAG, key, leaf);
  }

  checkCapabilityConsistency(locales);

  for (const locale of locales) {
    const flat = flatten(locale.messages);
    if (locale.tag !== CANONICAL_TAG) {
      for (const [key, leaf] of flat) {
        checkLeaf(locale.file, locale, locale.tag, key, leaf);
      }
    }
    checkParity(locale.file, locale.tag, canonical, flat);
  }

  const { literals, calledKeys, dynamicCalls } = scanUsage(LOCALES_DIR);
  for (const call of dynamicCalls) {
    addFinding(
      call.file,
      `translation key is built by concatenation or interpolation ("${call.snippet.trim()}"): pass a literal key so it stays type-checked and visible to the unused-key check`,
    );
  }
  for (const key of calledKeys) {
    if (!canonical.has(key)) {
      addFinding(
        path.join(SOURCE_DIR, 'i18n'),
        `${key}: translation call names a key no catalog defines`,
      );
    }
  }
  for (const problem of checkHardcodedStrings()) {
    addFinding(
      problem.file,
      `user-visible text "${problem.text}" is written inline: put it in every locale catalog and render it through the translator`,
    );
  }

  const allowlist = readAllowlist();
  for (const key of canonical.keys()) {
    if (literals.has(key) || allowlist.has(key)) continue;
    addFinding(
      canonicalLocale.file,
      `${key}: unused by any source file (add a call site, remove the key, or exempt it with a reason in tools/i18n/unused-allowlist.json)`,
    );
  }
  for (const key of allowlist.keys()) {
    if (!canonical.has(key)) addFinding(ALLOWLIST_FILE, `${key}: exemption for an unknown key`);
  }

  if (findings.length > 0) {
    for (const finding of findings) {
      console.error(`${paint(31, 'error')} ${finding.file}: ${finding.message}`);
    }
    console.error(
      `\ni18n: ${String(findings.length)} problem${findings.length === 1 ? '' : 's'} in ${String(locales.length)} locale catalogs`,
    );
    process.exit(1);
  }

  const keyCount = canonical.size;
  const tags = locales.map((locale) => locale.tag).join(', ');
  console.log(
    `${paint(32, 'i18n: ok')} ${String(keyCount)} keys x ${String(locales.length)} locales (${tags})`,
  );
}

await main();
