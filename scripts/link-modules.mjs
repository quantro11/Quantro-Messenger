// Link browser modules without executing browser code or contacting external services.
import { SourceTextModule } from 'node:vm';
import { readFileSync } from 'node:fs';

const modules = new Map();
function load(url) {
  if (url.protocol !== 'file:') throw new Error('Expected packaged module: ' + url.href);
  if (!modules.has(url.href)) {
    modules.set(url.href, new SourceTextModule(readFileSync(url, 'utf8'), { identifier: url.href }));
  }
  return modules.get(url.href);
}
for (const entry of ['../js/app.js', '../sw.js']) {
  const root = load(new URL(entry, import.meta.url));
  await root.link((specifier, parent) => load(new URL(specifier, parent.identifier)));
}
console.log('[ci-check] Linked ' + modules.size + ' browser modules.');
