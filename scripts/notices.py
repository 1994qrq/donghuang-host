import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

root = Path(__file__).resolve().parents[1]
ui = root / 'hostweb/ui'
report = root / 'THIRD_PARTY_NOTICES'
manifest = root / 'third-party-manifest.json'
font_names = ['LICENSES.md', 'OFL-Cinzel.txt', 'OFL-JetBrainsMono.txt', 'OFL-MaShanZheng.txt', 'OFL-NotoSerifCJK.txt']
text_name = re.compile(r'(?:licen[cs]e|copying|notice|copyright|patents|authors|third[-_]party|attribution)(?:[.-][\w.-]+)?', re.I)


def contents(path):
    if path.is_symlink() or not path.is_file() or not path.stat().st_size:
        raise SystemExit('Missing or invalid input: ' + str(path))
    return path.read_text(encoding='utf-8').replace('\r\n', '\n')


def digest(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def inventory():
    modules = contents(root / 'go.mod')
    if re.search(r'^\s*(replace|exclude)\s', modules, re.M):
        raise SystemExit('Review replaced or excluded Go dependencies before building')
    versions = dict(re.findall(r'^\s*(?:require\s+)?([\w.-]+/\S+)\s+(v\S+)', modules, re.M))
    locked = json.loads(contents(ui / 'package-lock.json'))['packages']
    bundles = {name: {'version': meta['version'], 'license': meta['license'], 'integrity': meta['integrity']} for name, meta in locked.items() if name and not meta.get('dev')}
    if not versions or not bundles:
        raise SystemExit('Empty dependency inventory')
    return {'go': versions, 'node': bundles, 'toolchain': 'go' + re.search(r'^go\s+(\S+)', modules, re.M)[1],
            'inputs': {name: digest(contents(root / name)) for name in ('go.mod', 'go.sum', 'hostweb/ui/package-lock.json', 'hostweb/ui/package.json', 'licenses/react-remove-scroll-bar-2.3.8.txt')},
            'fonts': {name: digest(contents(ui / 'fonts' / name)) for name in font_names}}


def render(dependencies, goroot, gomodcache):
    parts = ['Donghuang — third-party notices',
             'This inventory includes the Go toolchain, all modules required by go.mod (including build-only dependencies), non-development npm lockfile entries and bundled font materials. Listing does not imply every component is linked on every platform. Third-party materials retain their respective terms. Versions identify upstream sources.']
    def append(label, text):
        parts.extend(['=' * 72 + '\n' + label, text])

    def collect(label, folder, extra=()):
        docs = sorted(entry for entry in folder.iterdir() if entry.is_file() and text_name.fullmatch(entry.name))
        if not any(re.match(r'(?i)licen[cs]e|copying', entry.name) for entry in docs):
            raise SystemExit('No license: ' + label)
        for item in docs + [folder / name for name in extra]:
            append(label + ' / ' + item.relative_to(folder).as_posix(), contents(item))

    if contents(goroot / 'VERSION').splitlines()[0] != dependencies['toolchain']:
        raise SystemExit('Use the Go toolchain specified in go.mod')
    collect('Go ' + dependencies['toolchain'], goroot)
    for name, version in sorted(dependencies['go'].items()):
        location = re.sub('[A-Z]', lambda match: '!' + match[0].lower(), name + '@' + version)
        extra = ['rules/LICENSE'] if name.endswith('/crs/v4') else []
        collect('Go module ' + name + ' ' + version, gomodcache / location, extra)
    for path, meta in sorted(dependencies['node'].items()):
        folder = ui / path
        package = json.loads(contents(folder / 'package.json'))
        if package['version'] != meta['version'] or package['license'] != meta['license']:
            raise SystemExit('Install the matching lockfile first: ' + path)
        name = package['name'] + '@' + package['version']
        if name == 'react-remove-scroll-bar@2.3.8':
            if package['license'] != 'MIT' or not contents(folder / 'README.md').strip().endswith('MIT'):
                raise SystemExit('Review scroll-bar license metadata')
            append('npm ' + name, contents(root / 'licenses/react-remove-scroll-bar-2.3.8.txt'))
        else:
            collect('npm ' + name, folder)
    for name in font_names:
        append('hostweb/ui/fonts/' + name, contents(ui / 'fonts' / name))
    return '\n\n'.join(parts) + '\n'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--refresh', action='store_true')
    parser.add_argument('--go', default=os.getenv('DONGHUANG_GO', 'go'))
    args = parser.parse_args()
    dependencies = inventory()
    if args.refresh:
        settings = json.loads(subprocess.check_output([args.go, 'env', '-json', 'GOROOT', 'GOMODCACHE'], cwd=root))
        text = render(dependencies, Path(settings['GOROOT']), Path(settings['GOMODCACHE']))
        report.write_bytes(text.encode('utf-8'))
        dependencies['notice_sha256'] = digest(text)
        manifest.write_bytes((json.dumps(dependencies, indent=2, sort_keys=True) + '\n').encode('utf-8'))
    dependencies['notice_sha256'] = digest(contents(report))
    if dependencies != json.loads(contents(manifest)):
        raise SystemExit('Third-party notices stale: run npm ci, go mod download and python3 scripts/notices.py --refresh, then review the diff')
    print('Notices verified:', len(dependencies['go']), 'Go modules,', len(dependencies['node']), 'npm entries,', len(font_names)-1, 'font licenses')


if __name__ == '__main__':
    main()
