#!/usr/bin/env python3
"""When Donghuang may keep rsyslog from copying its audit records, and when not."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'deploy/linux/syslog-copies.py'
STOCK = '''module(load="imuxsock"
       SysSock.Use="off")
module(load="imjournal"
       UsePid="system"
       StateFile="imjournal.state")
module(load="builtin:omfile" Template="RSYSLOG_TraditionalFileFormat")
include(file="/etc/rsyslog.d/*.conf" mode="optional")
#*.* @@remote-host:514
*.info;mail.none;authpriv.none;cron.none                /var/log/messages
mail.*                                                  -/var/log/maillog
*.emerg                                                 :omusrmsg:*
kern.*                                                  /var/log/kern
'''
OWN = ['-w /srv/site -p wa -k donghuang_web_write', '-a always,exit -F arch=b64 -S execve -F key=donghuang_service_exec']


class Host:
    """A host whose commands only answer; nothing outside a scratch folder changes."""

    def __init__(self, folder, main=STOCK, rules=OWN, auditd=False):
        spec = importlib.util.spec_from_file_location('syslog_copies', SCRIPT)
        self.tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.tool)
        self.tool.MAIN, self.tool.FOLDER = folder / 'rsyslog.conf', folder / 'rsyslog.d'
        self.tool.OURS = self.tool.FOLDER / '10-donghuang.conf'
        self.tool.FOLDER.mkdir()
        self.tool.MAIN.write_text(main, encoding='utf-8')
        self.rules, self.auditd, self.accepts, self.restarts, self.running = rules, auditd, True, 0, True
        self.tool.run = self.run

    def run(self, *args):
        code, out = 0, ''
        if args[0] == 'auditctl':
            out = '\n'.join(self.rules) + '\n'
        elif args[0] == 'rsyslogd':
            code = 0 if self.accepts else 1
        elif args[:2] == ('systemctl', 'try-restart'):
            self.restarts += 1
        elif args[:2] == ('systemctl', 'is-failed'):
            code = 1
        elif args[:2] == ('systemctl', 'is-active'):
            code = 0 if (self.auditd if 'auditd.service' in args else self.running) else 3
        return subprocess.CompletedProcess(args, code, out, '')


class SyslogCopiesTest(unittest.TestCase):
    def host(self, **options):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        return Host(Path(folder.name), **options)

    def test_the_rule_names_our_records_the_way_the_journal_does(self):
        # The journal keeps the quotes: _AUDIT_FIELD_KEY="donghuang_user_exec" with
        # both marks in the value. A comparison with the start of it never matched.
        rule = self.host().tool.RULE
        self.assertIn('$!_AUDIT_FIELD_KEY contains "donghuang_"', rule)
        self.assertNotIn('startswith "donghuang_', rule)

    def test_a_stock_host_gets_the_rule_once(self):
        host = self.host()
        self.assertEqual(host.tool.install(), 'active')
        self.assertEqual(host.tool.OURS.read_text(encoding='utf-8'), host.tool.RULE)
        self.assertEqual(host.tool.install(), 'active')
        self.assertEqual(host.restarts, 1)
        self.assertEqual([p.name for p in host.tool.FOLDER.iterdir()], ['10-donghuang.conf'])

    def test_hosts_that_decide_for_themselves_are_left_alone(self):
        for name, extra in {
            'forwards': '*.* @@logs.example:514\n',
            'forwards ': 'local0.* @logs.example\n',
            'forwards  ': 'action(type="omfwd" target="logs.example")\n',
            'forwards   ': 'module(load="omelasticsearch")\n',
            'routes_audit': ':programname, isequal, "audit" /var/log/audit-copy.log\n',
        }.items():
            with self.subTest(extra=extra):
                host = self.host()
                (host.tool.FOLDER / '50-owner.conf').write_text(extra, encoding='utf-8')
                self.assertEqual(host.tool.install(), name.strip())
                self.assertFalse(host.tool.OURS.exists())
                self.assertEqual(host.restarts, 0)

    def test_someone_elses_audit_rules_keep_their_copies(self):
        host = self.host(rules=OWN + ['-w /etc/hosts -p wa -k owner'])
        self.assertEqual(host.tool.install(), 'other_audit_rules')
        self.assertFalse(host.tool.OURS.exists())

    def test_the_rule_goes_when_the_host_starts_to_forward(self):
        host = self.host()
        host.tool.install()
        (host.tool.FOLDER / '50-owner.conf').write_text('*.* @@logs.example:514\n', encoding='utf-8')
        self.assertEqual(host.tool.install(), 'forwards')
        self.assertFalse(host.tool.OURS.exists())
        self.assertEqual(host.restarts, 2)

    def test_a_rejected_rule_leaves_nothing_behind(self):
        host = self.host()
        host.accepts = False
        self.assertEqual(host.tool.install(), 'rejected')
        self.assertEqual(list(host.tool.FOLDER.iterdir()), [])

    def test_nothing_is_installed_where_nothing_is_copied(self):
        self.assertEqual(self.host(main='$IncludeConfig /etc/rsyslog.d/*.conf\n*.*;auth,authpriv.none -/var/log/syslog\n', auditd=True).tool.install(), 'no_copies')
        stopped = self.host()
        stopped.running = False
        self.assertEqual(stopped.tool.install(), 'no_rsyslog')
        self.assertEqual(self.host(main='*.info /var/log/messages\n').tool.install(), 'custom')

    def test_removal_touches_only_our_file(self):
        host = self.host()
        host.tool.install()
        self.assertTrue(host.tool.ours() and host.tool.drop())
        self.assertFalse(host.tool.OURS.exists())
        host.tool.OURS.write_text('*.* /var/log/owner.log\n', encoding='utf-8')
        with self.assertRaises(SystemExit):
            host.tool.install()
        self.assertTrue(host.tool.OURS.exists())


if __name__ == '__main__':
    unittest.main()
