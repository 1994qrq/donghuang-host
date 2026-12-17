"""Fail a release when embedded assets do not correspond to their source."""
import hashlib
import json
from pathlib import Path

root = Path(__file__).resolve().parents[1]
manifest = root / "hostweb/dist/build-manifest.json"
if not manifest.exists():
    raise SystemExit("Build the console first: npm ci --prefix hostweb/ui && npm run build --prefix hostweb/ui")
metadata=json.loads(manifest.read_text(encoding="utf8"))
ui = root / 'hostweb/ui'
dist = manifest.parent
sources = {'package.json', 'package-lock.json', 'index.html', 'tsconfig.json', 'vite.config.ts', 'scripts/manifest.mjs'}
for directory in ['src', 'public', 'fonts']:
    sources.update(path.relative_to(ui).as_posix() for path in (ui / directory).rglob('*') if path.is_file())
if sources != set(metadata['source']):
    raise SystemExit('UI input file list changed; rebuild the console')
outputs = {path.relative_to(dist).as_posix() for path in dist.rglob('*') if path.is_file()}
if outputs != set(metadata.get('output', {})) | {'build-manifest.json'}:
    raise SystemExit('Unexpected or missing embedded files; rebuild the console')
for name in ('LICENSE', 'THIRD_PARTY_NOTICES'):
    if (root/name).read_bytes() != (dist/(name+'.txt')).read_bytes():
        raise SystemExit('Embedded notices are stale; rebuild the console')
for name, expected in metadata["source"].items():
    path = root / "hostweb/ui" / name
    data = path.read_bytes() if name.endswith(".woff2") else path.read_text(encoding="utf8").replace("\r\n", "\n").encode()
    if hashlib.sha256(data).hexdigest() != expected:
        raise SystemExit(f"Embedded UI is stale ({name}); run npm run build --prefix hostweb/ui")
for name,expected in metadata.get('output',{}).items():
    if hashlib.sha256((root/'hostweb/dist'/name).read_bytes()).hexdigest()!=expected:
        raise SystemExit(f"Embedded UI output changed ({name}); rebuild the UI")
print("Embedded host UI source and output hashes verified")
