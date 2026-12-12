/**
 * Tests for the client-side locale negotiation rules.
 *
 * The point of these tests is the priority order and the independence of the two preferences,
 * not browser behaviour: no real browser or system locale is involved.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  FALLBACK_LOCALE,
  canonicalizeLocale,
  isExplicitLocale,
  isSupportedLocale,
  isWellFormedLocalePreference,
  isWellFormedTimeZonePreference,
  localeOnlyPatch,
  resolveLocale,
  timeZoneOnlyPatch,
  validatePreferencePatch,
} from './locale.ts';

const SUPPORTED = ['zh-CN', 'en-US'];

test('canonicalizes equivalent locale spellings to one value', () => {
  assert.equal(canonicalizeLocale('zh-cn'), 'zh-CN');
  assert.equal(canonicalizeLocale('ZH-CN'), 'zh-CN');
  assert.equal(canonicalizeLocale('en-us'), 'en-US');
  assert.equal(canonicalizeLocale('zh-Hant-TW'), 'zh-Hant-TW');
});

test('accepts auto and structurally valid BCP-47 tags only', () => {
  assert.ok(isWellFormedLocalePreference('auto'));
  assert.ok(isWellFormedLocalePreference('zh-CN'));
  assert.ok(!isWellFormedLocalePreference('zh_CN'));
  assert.ok(!isWellFormedLocalePreference(''));
  // A language-only tag is structurally valid BCP-47; support is a separate check.
  assert.ok(isWellFormedLocalePreference('fr'));
  assert.ok(!isSupportedLocale('fr', SUPPORTED));
});

test('accepts auto and structurally valid IANA identifiers only', () => {
  assert.ok(isWellFormedTimeZonePreference('auto'));
  assert.ok(isWellFormedTimeZonePreference('Etc/UTC'));
  assert.ok(isWellFormedTimeZonePreference('America/New_York'));
  assert.ok(!isWellFormedTimeZonePreference(''));
  assert.ok(!isWellFormedTimeZonePreference('/UTC'));
  assert.ok(!isWellFormedTimeZonePreference('Asia/'));
});

test('supported locale matching is case-insensitive', () => {
  assert.ok(isSupportedLocale('zh-cn', SUPPORTED));
  assert.ok(isSupportedLocale('EN-US', SUPPORTED));
  assert.ok(!isSupportedLocale('fr-FR', SUPPORTED));
});

test('explicit selection wins over saved preference and browser languages', () => {
  const resolved = resolveLocale({
    explicit: 'zh-CN',
    profile: 'en-US',
    accepted: ['en-US'],
    supported: SUPPORTED,
  });
  assert.equal(resolved, 'zh-CN');
});

test('saved profile preference wins over browser languages', () => {
  const resolved = resolveLocale({
    profile: 'zh-CN',
    accepted: ['en-US', 'en-GB'],
    supported: SUPPORTED,
  });
  assert.equal(resolved, 'zh-CN');
});

test('browser languages are used when nothing is saved', () => {
  const resolved = resolveLocale({
    profile: 'auto',
    accepted: ['fr-FR', 'zh-CN', 'en-US'],
    supported: SUPPORTED,
  });
  assert.equal(resolved, 'zh-CN');
});

test('quality weights in Accept-Language values do not break matching', () => {
  const resolved = resolveLocale({
    accepted: ['fr-FR;q=0.9', 'zh-CN;q=0.8'],
    supported: SUPPORTED,
  });
  assert.equal(resolved, 'zh-CN');
});

test('unsupported languages fall back to en-US', () => {
  const resolved = resolveLocale({ accepted: ['fr-FR', 'de-DE'], supported: SUPPORTED });
  assert.equal(resolved, FALLBACK_LOCALE);
  assert.equal(resolveLocale({ supported: SUPPORTED }), FALLBACK_LOCALE);
});

test('a stale local selection for a removed locale is ignored, not thrown', () => {
  const resolved = resolveLocale({ explicit: 'ja-JP', accepted: ['zh-CN'], supported: SUPPORTED });
  assert.equal(resolved, 'zh-CN');
});

test('isExplicitLocale distinguishes a saved choice from automatic detection', () => {
  assert.ok(!isExplicitLocale({ preferred_locale: 'auto' }));
  assert.ok(isExplicitLocale({ preferred_locale: 'zh-CN' }));
});

test('preference validation reports unsupported values separately from malformed ones', () => {
  const issues = validatePreferencePatch({ preferred_locale: 'fr-FR' }, SUPPORTED);
  assert.deepEqual(issues, [{ field: 'preferred_locale', code: 'unsupported_value' }]);

  const malformed = validatePreferencePatch({ preferred_locale: 'en_US' }, SUPPORTED);
  assert.deepEqual(malformed, [{ field: 'preferred_locale', code: 'invalid_format' }]);

  const badZone = validatePreferencePatch({ timezone: 'Asia/' }, SUPPORTED);
  assert.deepEqual(badZone, [{ field: 'timezone', code: 'invalid_format' }]);

  assert.deepEqual(validatePreferencePatch({ preferred_locale: 'zh-CN', timezone: 'Asia/Shanghai' }, SUPPORTED), []);
});

test('single-field patches never carry the sibling preference', () => {
  // This is what keeps the two preferences independent: a patch for one field must not send a
  // stale copy of the other, which would silently overwrite a newer server-side value.
  const localePatch = localeOnlyPatch('zh-CN');
  assert.deepEqual(Object.keys(localePatch), ['preferred_locale']);

  const zonePatch = timeZoneOnlyPatch('Asia/Shanghai');
  assert.deepEqual(Object.keys(zonePatch), ['timezone']);
});
