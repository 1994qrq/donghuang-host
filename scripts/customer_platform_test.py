"""Installer admission and dependency scheduling, without any system mutations."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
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

    def test_progress_line_names_speed_and_time_left(self):
        for done,rate,want in ((5000000,1887436,['17%','4.8 / 27.1 MB','1.8 MB/s','还要 13 秒']),(5000000,40000,['39 KB/s','还要 9 分 45 秒']),(0,0,['0%','等待数据'])):
            r=self.shell('progress_line %d 28400000 %d'%(done,rate));self.assertEqual(r.returncode,0,r.stderr)
            for part in want:self.assertIn(part,r.stdout)

    @unittest.skipUnless(sys.platform=='linux' and shutil.which('curl'),'needs curl on Linux')
    def test_a_dropped_download_carries_on_where_it_stopped(self):
        body=bytes(range(256))*4096;asked=[]
        class Server(BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_GET(self):
                found=re.fullmatch(r'bytes=(\d+)-',self.headers.get('Range') or '');start=int(found[1]) if found else 0
                if self.path!='/ok':self.send_error(404);return
                asked.append(start);part=body[start:]
                self.send_response(206 if found else 200);self.send_header('Content-Length',str(len(part)))
                if found:self.send_header('Content-Range','bytes %d-%d/%d'%(start,len(body)-1,len(body)))
                self.end_headers();self.wfile.write(part[:400000] if len(asked)<3 else part)
        server=ThreadingHTTPServer(('127.0.0.1',0),Server);threading.Thread(target=server.serve_forever,daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as folder:
                run='''transfer() { curl --disable --fail --location "$@"; }; sleep() { command sleep 0.1; }
                rc=0; download http://127.0.0.1:%d/%s %s/out %d || rc=$?; exit $rc'''
                r=self.shell(run%(server.server_port,'ok',folder,len(body)))
                self.assertEqual(r.returncode,0,r.stderr);self.assertEqual(Path(folder,'out').read_bytes(),body)
                self.assertEqual(asked,[0,400000,800000]);self.assertIn('接着下载',r.stderr);self.assertIn('下载完成',r.stderr)
                self.assertNotEqual(self.shell(run%(server.server_port,'missing',folder+'/..',9)).returncode,0)
        finally:server.shutdown();server.server_close()

    def test_a_long_step_shows_its_output_only_when_it_fails(self):
        r=self.shell("quietly 正在安装 bash -c 'echo pages of output'");self.assertEqual(r.returncode,0);self.assertNotIn('pages',r.stdout+r.stderr);self.assertIn('好了',r.stderr)
        r=self.shell("rc=0; quietly 正在安装 bash -c 'echo no such package; exit 3' || rc=$?; exit $rc");self.assertEqual(r.returncode,3);self.assertIn('no such package',r.stderr)

    @unittest.skipUnless(sys.platform=='linux','reads /proc/net/tcp')
    def test_port_in_use_is_seen(self):
        import socket
        with socket.socket() as taken:
            taken.bind(('127.0.0.1',0));taken.listen();port=taken.getsockname()[1]
            self.assertEqual(self.shell('port_busy %d'%port).returncode,0)
        self.assertEqual(self.shell('port_busy %d'%port).returncode,1)


if __name__=='__main__': unittest.main()
