#!/usr/bin/env node
// Resolves every external $ref in api/openapi/fleetops.v1.yaml into one JSON document.
// The bundled output is committed so code generation and contract tests are deterministic
// and never depend on a network fetch or on a particular bundler version at test time.

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const REPO_ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..', '..');
const SOURCE = path.join(REPO_ROOT, 'api', 'openapi', 'fleetops.v1.yaml');
const TARGET = path.join(REPO_ROOT, 'contracts', 'generated', 'fleetops.v1.bundle.json');

function main() {
  if (!fs.existsSync(SOURCE)) {
    process.stderr.write(`bundle: missing ${path.relative(REPO_ROOT, SOURCE)}\n`);
    process.exit(1);
  }
  fs.mkdirSync(path.dirname(TARGET), { recursive: true });
  // --ext json keeps the output stable and language-neutral; the CLI writes no timestamps.
  // `npx` resolves a local install when one exists and otherwise fetches the pinned CLI.
  // Passing --no-install here would break a clean CI checkout, so the version is pinned
  // through the environment instead.
  const cliVersion = process.env.REDOCLY_CLI_VERSION;
  const cliSpec = cliVersion ? `@redocly/cli@${cliVersion}` : '@redocly/cli';
  execFileSync('npx', ['--yes', cliSpec, 'bundle', SOURCE, '-o', TARGET, '--ext', 'json'], {
    stdio: 'inherit',
    cwd: REPO_ROOT,
    env: process.env,
  });
  const bundle = JSON.parse(fs.readFileSync(TARGET, 'utf8'));
  if (bundle.openapi !== '3.1.0') {
    process.stderr.write(`bundle: expected OpenAPI 3.1.0, found ${bundle.openapi}\n`);
    process.exit(1);
  }
  process.stdout.write(`bundled ${path.relative(REPO_ROOT, TARGET)}\n`);
}

main();
