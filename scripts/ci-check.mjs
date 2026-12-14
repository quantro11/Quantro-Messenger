#!/usr/bin/env node
/**
 * Quantro Messenger v19.0 — Unified Static Linter, Security Analyzer, Build & Test Gate
 * Single source of truth used both locally and in .github/workflows/ci.yml.
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const nodeBin = process.execPath;

const dirsToCheck = ['api', 'js', 'scripts'];
let checked = 0;
const lintErrors = [];

for (const dir of dirsToCheck) {
  const full = path.join(ROOT, dir);
  if (!fs.existsSync(full)) continue;
  for (const name of fs.readdirSync(full)) {
    if (!/\.(m?js)$/.test(name)) continue;
    const filePath = path.join(full, name);
    execFileSync(nodeBin, ['--check', filePath], { stdio: 'inherit' });
    const src = fs.readFileSync(filePath, 'utf8');
    if (/\bdebugger\s*;/.test(src)) lintErrors.push(`${dir}/${name}: forbidden debugger statement`);
    if (dir === 'js' && /\b(eval|Function)\s*\(/.test(src)) lintErrors.push(`${dir}/${name}: forbidden eval/Function`);
    if (dir === 'js' && /\b(alert|confirm|prompt)\s*\(/.test(src)) lintErrors.push(`${dir}/${name}: forbidden native browser dialog`);
    checked++;
  }
}

if (lintErrors.length) {
  console.error('[ci-check] STATIC LINT FAILED:\n - ' + lintErrors.join('\n - '));
  process.exit(1);
}
console.log(`[ci-check] Syntax & static lint OK across ${checked} JS/MJS files.`);

execFileSync(nodeBin, [path.join(ROOT, 'scripts', 'migrate.mjs')], { cwd: ROOT, stdio: 'inherit' });

const testFiles = fs.readdirSync(path.join(ROOT, 'test'))
  .filter((f) => f.endsWith('.test.js'))
  .sort()
  .map((f) => path.join(ROOT, 'test', f));

execFileSync(nodeBin, ['--test', ...testFiles], {
  cwd: ROOT,
  env: { ...process.env, NODE_ENV: 'test' },
  stdio: 'inherit',
});
console.log('[ci-check] ALL QUALITY, LINT & SECURITY GATES PASSED.');
