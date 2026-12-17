"""Installer admission and dependency scheduling, without any system mutations."""
from pathlib import Path
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which('bash'), 'requires Bash')
class PlatformAdmission(unittest.TestCase):
    def shell(self, code):
        return subprocess.run(['bash', '-c', '. deploy/linux/bootstrap.sh\n' + code], cwd=ROOT,
                              capture_output=True, encoding='utf-8', timeout=20)

    def test_legacy_host_rejected_before_privileged_or_online_work(self):
        # Replay the customer's OS/manager facts, not an assertion that the
        # developer machine is CentOS; the VM matrix exercises the real image.
        fixture = '''read_platform() {
            dh_os=Linux; dh_id=centos; dh_name='CentOS Linux 7 (Core)'; dh_release=7
            dh_cpu=x86_64; arch=amd64; family=rpm; dh_systemd=219; dh_init='systemd 219'
        }
        package_manager() { echo /usr/bin/yum; }
        fetch() { echo UNEXPECTED_DOWNLOAD; exit 90; }
        trusted_command_paths() { echo UNEXPECTED_INSTALL; exit 91; }
        packages() { echo UNEXPECTED_TRANSACTION; exit 92; }
        '''
        for args, rc in [('--doctor', 2), ('', 1)]:
            with self.subTest(args=args):
                r=self.shell(fixture+'install_main '+args); text=r.stdout+r.stderr
                self.assertEqual(r.returncode,rc,text)
                for phrase in ['CentOS Linux 7', 'systemd 219', 'StateDirectory=', '235', 'Rocky Linux 9']:
                    self.assertIn(phrase,text)
                self.assertNotIn('UNEXPECTED_',text)
                if args: self.assertIn('/usr/bin/yum',text)

    def test_running_manager_boundary_independent_of_distro(self):
        setup="dh_os=Linux; dh_id=rocky; dh_name='Rocky Linux'; dh_release=9; dh_cpu=x86_64; arch=amd64; family=rpm; "
        for version in ['', '219', '234', '235', '252']:
            with self.subTest(version=version):
                r=self.shell(setup+f"dh_systemd='{version}'; dh_init='systemd unavailable or {version}'; platform_reason")
                self.assertEqual(r.returncode,0,r.stderr)
                self.assertEqual(bool(r.stdout.strip()),version in ('','219','234'))

    def test_no_transaction_if_nothing_missing_or_no_frontend(self):
        r=self.shell("package_manager() { echo unexpected >&2; return 1; }; packages")
        self.assertEqual((r.returncode,r.stdout,r.stderr),(0,'',''))
        r=self.shell("family=rpm; dh_name=Rocky; package_manager() { return 1; }; packages nftables python3.11")
        self.assertEqual(r.returncode,1);self.assertIn('nftables python3.11',r.stderr);self.assertIn('dnf 或 yum',r.stderr)


if __name__=='__main__': unittest.main()
