import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, writeFileSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';

const files = ['package.json', 'package-lock.json', 'index.html', 'tsconfig.json', 'vite.config.ts', 'scripts/manifest.mjs'];
function walk(path) {
  for (const item of readdirSync(path, { withFileTypes: true })) {
    const name = join(path, item.name).replaceAll('\\', '/');
    if (item.isDirectory()) walk(name); else files.push(name);
  }
}
walk('src');
walk('public');
walk('fonts');
// Font files are binary; everything else is hashed with normalised line endings.
const source = path => path.endsWith('.woff2') ? readFileSync(path) : readFileSync(path).toString().replaceAll('\r\n', '\n');
const hashes = Object.fromEntries(files.sort().map(path => [path, createHash('sha256').update(source(path)).digest('hex')]));
const assets = JSON.parse(readFileSync('../dist/asset-manifest.json', 'utf8'));
const referenced = new Set(Object.values(assets).flatMap(item => [item.file, ...(item.css || []), ...(item.assets || [])]));
for (const entry of readdirSync('../dist/assets', { withFileTypes: true })) {
  if (entry.isFile() && !referenced.has('assets/' + entry.name)) unlinkSync('../dist/assets/' + entry.name);
}
const notices = ['LICENSE', 'THIRD_PARTY_NOTICES'];
for (const name of notices) writeFileSync(`../dist/${name}.txt`, readFileSync(`../../${name}`));
const outputPaths = ['index.html', 'favicon.svg', 'asset-manifest.json', ...notices.map(name=>`${name}.txt`), ...referenced];
const output = Object.fromEntries(outputPaths.sort().map(path => [path, createHash('sha256').update(readFileSync('../dist/' + path)).digest('hex')]));
writeFileSync('../dist/build-manifest.json', JSON.stringify({ schema: 1, source: hashes, output }, null, 2) + '\n');
