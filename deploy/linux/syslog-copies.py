#!/usr/bin/env python3
"""Keep rsyslog from writing a second copy of Donghuang's own audit records.

The records stay in the system journal, where Donghuang reads them. Without this
rule rsyslog copies every one into /var/log/messages and /var/log/kern, which can
fill a small disk. A host that forwards its logs, routes audit records itself or
has audit rules of its own is left exactly as it is.
"""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

MAIN = Path('/etc/rsyslog.conf')
FOLDER = Path('/etc/rsyslog.d')
OURS = FOLDER / '10-donghuang.conf'
MARK = '# Donghuang syslog copies v1'
# The kernel writes these beside a system call that an audit rule selected. They
# do not name the rule, so they are only dropped where every rule is ours.
BESIDE = ('PATH', 'CWD', 'EXECVE', 'SOCKADDR', 'PROCTITLE')
NUMBERS = {'PATH': 1302, 'SOCKADDR': 1306, 'CWD': 1307, 'EXECVE': 1309, 'PROCTITLE': 1327}
RULE = MARK + '''
# 东皇钟自己的审计记录保留在系统日志（journalctl）里，这里不再抄一份到 /var/log/messages。
# 要恢复：删除本文件，再执行 systemctl restart rsyslog
# Donghuang's own audit records stay in the journal and are not copied here.
# To undo: delete this file, then run systemctl restart rsyslog
if ($!_TRANSPORT == "audit" and ($!_AUDIT_FIELD_KEY startswith "donghuang_" or $!_AUDIT_TYPE_NAME == [%s])) then stop
if ($syslogtag startswith "kernel" and ($msg contains " key=\\"donghuang_" or $msg contains "DH-PROBE IN=" or $msg contains "DH-OUT IN="%s)) then stop
''' % (', '.join('"%s"' % name for name in BESIDE),
       ''.join(' or $msg contains "audit: type=%d "' % NUMBERS[name] for name in BESIDE))
# Anything that sends a log elsewhere: @host, @@host, or an output module other
# than plain files, users' terminals and discard.
SENDS = re.compile(r'(?:^|[\s;])@{1,2}[\w\[(]|\bom(?!file\b|usrmsg\b|discard\b)[a-z0-9]+\b|\$ActionForward', re.I)
INCLUDES = re.compile(r'''(?:\$IncludeConfig\s+|include\s*\(\s*file\s*=\s*["'])/etc/rsyslog\.d/\*\.conf''', re.I)


def run(*args):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=90)
    except (OSError, subprocess.TimeoutExpired) as error:
        return subprocess.CompletedProcess(args, 127, '', str(error))


def lines(path):
    for line in path.read_text(encoding='utf-8', errors='replace').splitlines():
        line = line.strip()
        if line and not line.startswith('#'):
            yield line


def refusal(files, audit_rules):
    """Why this host keeps its copies, or an empty string."""
    text = [line for path in files for line in lines(path)]
    if any(SENDS.search(line) for line in text):
        return 'forwards'
    if any(re.search(r'\baudit\b|_AUDIT_|_TRANSPORT', line) for line in text):
        return 'routes_audit'
    if any(rule.strip() and 'donghuang_' not in rule and rule.strip() != 'No rules' for rule in audit_rules):
        return 'other_audit_rules'
    return ''


def ours():
    if not os.path.lexists(OURS):
        return False
    if OURS.is_symlink() or not OURS.read_text(encoding='utf-8', errors='replace').startswith(MARK):
        raise SystemExit('/etc/rsyslog.d/10-donghuang.conf is not ours; left as it is.')
    return True


def restart():
    # A stopped rsyslog stays stopped.
    return run('systemctl', 'try-restart', 'rsyslog.service').returncode == 0 and run('systemctl', 'is-failed', '--quiet', 'rsyslog.service').returncode != 0


def drop():
    OURS.unlink()
    return restart()


def install():
    present = ours()
    if run('systemctl', 'is-active', '--quiet', 'rsyslog.service').returncode or not MAIN.is_file():
        return 'no_rsyslog'
    if not FOLDER.is_dir() or not any(INCLUDES.search(line) for line in lines(MAIN)):
        return 'custom'
    listed = run('auditctl', '-l')
    if listed.returncode:
        return 'no_audit'
    others = [path for path in sorted(FOLDER.glob('*.conf')) if path != OURS]
    # Only an rsyslog that reads the journal copies every record. Elsewhere the
    # kernel prints them, and only while no auditd takes them.
    reads_journal = any('imjournal' in line for path in [MAIN, *others] for line in lines(path))
    if not present and not reads_journal and run('systemctl', 'is-active', '--quiet', 'auditd.service').returncode == 0:
        return 'no_copies'
    why = refusal([MAIN, *others], listed.stdout.splitlines())
    if why:
        if present:
            drop()
        return why
    if present and OURS.read_text(encoding='utf-8') == RULE:
        return 'active'
    before = OURS.read_text(encoding='utf-8') if present else None
    write(RULE)
    if run('rsyslogd', '-N1', '-f', str(MAIN)).returncode == 0 and restart():
        return 'active'
    if before is None:
        OURS.unlink()
    else:
        write(before)
    restart()
    return 'rejected'


def write(text):
    descriptor, name = tempfile.mkstemp(dir=FOLDER, prefix='.donghuang-')
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8') as out:
            out.write(text)
        os.chmod(name, 0o644)
        os.replace(name, OURS)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise


SAYS = {
    'active': '东皇钟的审计记录不再重复写进 /var/log/messages，原件在系统日志里。 / Donghuang\'s audit records are no longer copied to /var/log/messages. The originals stay in the journal.',
    'forwards': '这台服务器会转发日志，未改动 rsyslog。东皇钟的审计记录会在 /var/log 里多存一份，请留意磁盘。 / This host forwards its logs, so rsyslog was left alone. Donghuang\'s audit records are stored twice; watch the disk.',
    'routes_audit': '这台服务器自己安排了审计日志的去处，未改动 rsyslog。东皇钟的审计记录可能多存一份，请留意磁盘。 / This host routes audit records itself, so rsyslog was left alone. Records may be stored twice; watch the disk.',
    'other_audit_rules': '这台服务器有别的审计规则，未改动 rsyslog。东皇钟的审计记录会多存一份，请留意磁盘。 / This host has other audit rules, so rsyslog was left alone. Donghuang\'s records are stored twice; watch the disk.',
    'custom': 'rsyslog 的配置方式和系统默认不同，未改动。东皇钟的审计记录可能多存一份，请留意磁盘。 / rsyslog is configured in its own way and was left alone. Records may be stored twice; watch the disk.',
    'rejected': 'rsyslog 不接受去重规则，已恢复原样。东皇钟的审计记录会多存一份，请留意磁盘。 / rsyslog did not accept the rule and was restored. Donghuang\'s records are stored twice; watch the disk.',
}


def main():
    if sys.argv[1:] == ['--install']:
        state = install()
        if state in SAYS:
            print(SAYS[state])
    elif sys.argv[1:] == ['--remove']:
        if ours() and not drop():
            raise SystemExit('Removed the Donghuang rule; rsyslog did not restart. Check systemctl status rsyslog.')
    elif sys.argv[1:] == ['--print']:
        sys.stdout.write(RULE)
    else:
        raise SystemExit('Usage: syslog-copies.py --install | --remove | --print')


if __name__ == '__main__':
    main()
