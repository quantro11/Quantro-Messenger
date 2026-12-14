#!/usr/bin/env node
/**
 * Quantro Messenger v18.0 — Single-Command Quality & Security Gate
 * Runs syntax checks across all JS/MJS files, builds public/, and executes the full test suite.
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const nodeBin = process.execPath;

const dirsToCheck = ['api', 'js', 'scripts'];
let checked = 0;
for (const dir of dirsToCheck) {
  const full = path.join(ROOT, dir);
  if (!fs.existsSync(full)) continue;
  for (const name of fs.readdirSync(full)) {
    if (!/\.(m?js)$/.test(name)) continue;
    execFileSync(nodeBin, ['--check', path.join(full, name)], { stdio: 'inherit' });
    checked++;
  }
}
console.log(`[ci-check] Syntax OK across ${checked} JS/MJS files.`);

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
console.log('[ci-check] ALL CHECKS PASSED.');
