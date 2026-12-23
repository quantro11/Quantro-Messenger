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

// Guard 1: Vercel Hobby 12-Serverless-Function cap (exclude private _*.js helpers)
const apiFunctions = fs.readdirSync(path.join(ROOT, 'api'))
  .filter((f) => f.endsWith('.js') && !f.startsWith('_'));
if (apiFunctions.length > 12) {
  console.error(`[ci-check] VERCEL HOBBY LIMIT EXCEEDED: ${apiFunctions.length}/12 serverless functions in api/ (${apiFunctions.join(', ')})`);
  process.exit(1);
}

// Guard 2: Keep /tanitim/downloads APK checksum in sync with /downloads
const rootSumsPath = path.join(ROOT, 'downloads', 'SHA256SUMS.txt');
const tanitimSumsPath = path.join(ROOT, 'tanitim', 'downloads', 'SHA256SUMS.txt');
if (fs.existsSync(rootSumsPath) && fs.existsSync(tanitimSumsPath)) {
  const rootSums = fs.readFileSync(rootSumsPath, 'utf8').trim();
  const tanitimSums = fs.readFileSync(tanitimSumsPath, 'utf8').trim();
  if (rootSums !== tanitimSums) {
    console.error('[ci-check] APK PARITY FAILED: tanitim/downloads/SHA256SUMS.txt is out of sync with downloads/SHA256SUMS.txt');
    process.exit(1);
  }
}

console.log(`[ci-check] Syntax, static lint, Vercel 12-fn cap (${apiFunctions.length}/12) & APK parity OK across ${checked} JS/MJS files.`);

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
