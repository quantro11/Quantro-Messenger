import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const nodeBin = process.execPath;

const testFiles = fs.readdirSync(path.join(ROOT, 'test'))
  .filter((f) => f.endsWith('.test.js'))
  .sort()
  .map((f) => path.join(ROOT, 'test', f));

if (!testFiles.length) throw new Error('No tests found');
execFileSync(nodeBin, ['--test', ...testFiles], {
  cwd: ROOT,
  env: { ...process.env, NODE_ENV: 'test' },
  stdio: 'inherit',
});
