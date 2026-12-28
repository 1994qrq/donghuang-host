"""Give cross-built Linux release files explicit Unix archive permissions."""
from pathlib import Path
import sys
import tarfile
import os
import gzip

root = Path(__file__).resolve().parents[1]
package = Path(sys.argv[1]).resolve()
if package.parent != (root / 'dist').resolve() or package.name not in {'donghuang-host-linux-amd64', 'donghuang-host-linux-arm64'}:
    raise SystemExit('Package directory must be an expected host release under dist.')
names = ['donghuang-host', 'host.json', 'donghuang-host.service', '99-donghuang-host.rules', 'install.sh', 'uninstall.sh', 'verify-netns.sh', 'README.md', 'ARCH', 'SHA256SUMS']
names += ['audit-refresh.py', 'donghuang-audit-refresh.service', 'donghuang-audit-refresh.timer']
names += ['service-control.py', 'donghuang-service-control.service', 'donghuang-service-control.path']
names += ['repair-control.py', 'repair_policy.py', 'repair_container.py', 'repair-authorize.py', 'repair_authority.py', 'repair_host.py', 'repair_packages.py', 'repair_service_autonomy.py', 'autonomy-check.py', 'donghuang-repair-control.service']
names += ['repair-package-rules.json']
names += ['VERSION', 'update.py', 'deploy-gateway.py']
names += ['release-store.py', 'update-control.py', 'donghuang-update-control.service', 'donghuang-update-control.timer', 'donghuang-update-control.path']
names += ['resource-profile.py', 'console-admin.py', 'bootstrap.sh', 'THIRD-PARTY.txt', 'snapshot-read-limit', 'snapshot-item-limit', 'state-codec-gzip', 'state-delta-port-sweeps', 'state-delta-sensor-gzip']
names += ['state-delta-event-batches', 'snapshot-codec-gzip']
names += ['syslog-copies.py']
names += ['LICENSE', 'COMMERCIAL-LICENSE.md', 'THIRD_PARTY_NOTICES', 'LICENSES.md', 'OFL-Cinzel.txt', 'OFL-JetBrainsMono.txt', 'OFL-MaShanZheng.txt', 'OFL-NotoSerifCJK.txt']
checksummed = {line.split(maxsplit=1)[1].lstrip('*') for line in (package / 'SHA256SUMS').read_text().splitlines() if line.strip()}
if checksummed != set(names) - {'SHA256SUMS'}:
    raise SystemExit('Package/checksum manifest mismatch: ' + ', '.join(sorted(checksummed ^ (set(names) - {'SHA256SUMS'}))))
epoch = int(os.environ.get('SOURCE_DATE_EPOCH', '0'))
if not 0 <= epoch <= 0xffffffff:
    raise SystemExit('Invalid SOURCE_DATE_EPOCH')
with open(str(package)+'.tar.gz','wb') as output, gzip.GzipFile(filename='',mode='wb',fileobj=output,mtime=epoch) as compressed, tarfile.open(fileobj=compressed,mode='w') as archive:
    for name in names:
        path = package / name
        if path.is_symlink() or not path.is_file():
            raise SystemExit('Invalid release file: ' + name)
        info = archive.gettarinfo(str(path), arcname=package.name + '/' + name)
        info.mode = 0o755 if name in {'donghuang-host', 'install.sh', 'uninstall.sh', 'verify-netns.sh'} else 0o644
        info.uid = info.gid = 0
        info.mtime = epoch
        info.uname = info.gname = 'root'
        with path.open('rb') as content:
            archive.addfile(info, content)
