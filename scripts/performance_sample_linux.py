#!/usr/bin/env python3
"""Bounded, read-only numeric attribution. Never reads cmdline, environ or state contents.

Example: sudo python3 scripts/performance_sample_linux.py --unit donghuang-host.service \
  --samples 13 --interval 5 --output /root/donghuang-performance.jsonl
Missing/denied counters remain explicitly unavailable, never zero-filled.
"""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import sys
import time

PROC = Path('/proc')
VM_KEYS = {'pswpin', 'pswpout', 'pgmajfault', 'pgfault', 'pgpgin', 'pgpgout'}
MEM_KEYS = {'MemTotal', 'MemAvailable', 'SwapTotal', 'SwapFree', 'Dirty', 'Writeback'}
STATUS_KEYS = {'VmRSS', 'VmHWM', 'VmSwap', 'RssAnon', 'RssFile', 'RssShmem', 'Threads'}
SMAPS_KEYS = {'Rss', 'Pss', 'Pss_Anon', 'Pss_File', 'Pss_Shmem', 'Swap', 'SwapPss'}


@contextmanager
def stdout_destination():
    yield sys.stdout


def text(path, limit=65536):
    with path.open('rb') as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError('counter exceeds read budget')
    return data.decode('ascii', 'replace')


def attempt(fn):
    try:
        return {'available': True, 'value': fn()}
    except (OSError, ValueError, IndexError, subprocess.SubprocessError) as error:
        return {'available': False, 'error_type': type(error).__name__}


def fields(path, wanted=None):
    result = {}
    for line in text(path).splitlines():
        values = line.replace(':', ' ').split()
        if len(values) >= 2 and (wanted is None or values[0] in wanted):
            result[values[0]] = int(values[1])
    return result


def process_stat(base):
    raw = text(base / 'stat')
    tail = raw[raw.rindex(')') + 1:].split()
    return {'start_ticks': int(tail[19]), 'major_faults': int(tail[9]),
            'user_ticks': int(tail[11]), 'system_ticks': int(tail[12]),
            'resident_pages': int(tail[21])}


def process(pid, pss=False):
    base = PROC / str(pid)
    first = process_stat(base)
    result = {'pid': pid, 'stat': first, 'memory_kib': attempt(lambda: fields(base/'status', STATUS_KEYS)),
              'io_bytes_and_calls': attempt(lambda: fields(base/'io'))}
    if pss:
        result['smaps_rollup_kib'] = attempt(lambda: fields(base/'smaps_rollup', SMAPS_KEYS))
    if process_stat(base)['start_ticks'] != first['start_ticks']:
        raise ValueError('PID reused during sample')
    return result


def pressure(path):
    result = {}
    for line in text(path).splitlines():
        parts = line.split()
        result[parts[0]] = {k: float(v) for k, v in (part.split('=', 1) for part in parts[1:])}
    return result


def cgroup(pid):
    for line in text(PROC / str(pid) / 'cgroup').splitlines():
        _, controllers, relative = line.split(':', 2)
        if controllers == '' or 'memory' in controllers.split(','):
            root = Path('/sys/fs/cgroup') if controllers == '' else Path('/sys/fs/cgroup/memory')
            parts = Path(relative.lstrip('/')).parts
            if '..' in parts:
                raise ValueError('invalid cgroup path')
            base = root.joinpath(*parts).resolve()
            if os.path.commonpath([str(root.resolve()), str(base)]) != str(root.resolve()):
                raise ValueError('cgroup escaped hierarchy')
            names = ('memory.current', 'memory.swap.current', 'memory.max', 'memory.swap.max', 'memory.events', 'memory.stat') if controllers == '' else ('memory.usage_in_bytes', 'memory.limit_in_bytes', 'memory.memsw.usage_in_bytes', 'memory.memsw.limit_in_bytes', 'memory.failcnt', 'memory.stat')
            return {'version': 2 if controllers == '' else 1,
                    'counters': {name: attempt(lambda name=name: text(base/name, 16384).strip()) for name in names}}
    raise ValueError('memory cgroup unavailable')


def unit_pid(unit):
    result = subprocess.run(['systemctl', 'show', unit, '--property=MainPID', '--value'],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=3, check=True)
    pid = int(result.stdout)
    if pid <= 0:
        raise ValueError('unit is not running')
    return pid


def sample(pids, all_processes, pss, top):
    started = time.monotonic()
    found, errors = [], {}
    candidates = sorted(int(p.name) for p in PROC.iterdir() if p.name.isdigit()) if all_processes else sorted(pids)
    partial = len(candidates) > 8192
    for pid in candidates[:8192]:
        if time.monotonic() - started > 3:
            partial = True
            break
        try:
            item = process(pid, pss and pid in pids)
            item['role'] = 'target' if pid in pids else 'other'
            found.append(item)
        except (OSError, ValueError, IndexError) as error:
            kind = type(error).__name__
            errors[kind] = errors.get(kind, 0) + 1
    def memory(row):
        m = row['memory_kib'].get('value', {})
        return m.get('VmRSS', 0) + m.get('VmSwap', 0)
    targets = [row for row in found if row['pid'] in pids]
    others = sorted((row for row in found if row['pid'] not in pids), key=memory, reverse=True)[:top]
    if pss:
        for row in others:
            # A process may exit or be reused; replace only a complete rechecked sample.
            fresh = attempt(lambda row=row: process(row['pid'], True))
            if fresh['available'] and fresh['value']['stat']['start_ticks'] == row['stat']['start_ticks']:
                row['smaps_rollup_kib'] = fresh['value']['smaps_rollup_kib']
            else:
                row['smaps_rollup_kib'] = {'available': False, 'error_type': 'ProcessChanged'}
    return {'monotonic': started, 'unix_time': time.time(), 'processes': targets + others,
            'enumerated': len(found), 'partial': partial, 'errors': errors,
            'memory_kib': attempt(lambda: fields(PROC/'meminfo', MEM_KEYS)),
            'vm_counters': attempt(lambda: fields(PROC/'vmstat', VM_KEYS)),
            'pressure': {name: attempt(lambda name=name: pressure(PROC/'pressure'/name)) for name in ('cpu', 'io', 'memory')},
            'cgroups': {str(pid): attempt(lambda pid=pid: cgroup(pid)) for pid in pids},
            'sampling_duration_ms': (time.monotonic()-started)*1000}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--unit')
    parser.add_argument('--pid', action='append', type=int, default=[])
    parser.add_argument('--all-processes', action='store_true', help='numeric counters only; retain targets and top RSS+Swap processes')
    parser.add_argument('--top', type=int, default=8)
    parser.add_argument('--samples', type=int, default=13)
    parser.add_argument('--interval', type=float, default=5)
    parser.add_argument('--pss-every', type=int, default=6)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if sys.platform != 'linux': parser.error('Linux /proc is required')
    if not 1 <= args.samples <= 120 or not 1 <= args.interval <= 60 or not 1 <= args.pss_every <= 120 or not 0 <= args.top <= 16 or len(args.pid)>32 or any(pid<=0 for pid in args.pid):
        parser.error('sample budget out of range')
    if not args.pid and not args.unit: parser.error('--pid or --unit is required')
    # Refuse existing files and links; samples contain operational metadata.
    if str(args.output) == '-':
        destination = stdout_destination()
    else:
        fd = os.open(str(args.output), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        destination = os.fdopen(fd, 'w')
    with destination as out:
        out.write(json.dumps({'kind': 'header', 'schema': 1, 'scope': 'read_only_numeric_attribution',
                              'page_bytes': os.sysconf('SC_PAGE_SIZE'), 'clock_ticks': os.sysconf('SC_CLK_TCK'),
                              'samples': args.samples, 'interval': args.interval, 'all_processes': args.all_processes,
                              'does_not_read': ['cmdline', 'environ', 'host_state_contents', 'model_configuration']})+'\n')
        for i in range(args.samples):
            begin = time.monotonic()
            pids = set(args.pid)
            unit = attempt(lambda: unit_pid(args.unit)) if args.unit else None
            if unit and unit['available']: pids.add(unit['value'])
            row = sample(pids, args.all_processes, i % args.pss_every == 0, args.top)
            row.update(kind='sample', sequence=i, unit_lookup=unit)
            out.write(json.dumps(row, separators=(',', ':'))+'\n')
            out.flush()
            if i+1 < args.samples: time.sleep(max(0, args.interval-(time.monotonic()-begin)))
    if str(args.output) != '-': print(json.dumps({'saved': str(args.output), 'samples': args.samples, 'read_only': True}))


if __name__ == '__main__': main()
