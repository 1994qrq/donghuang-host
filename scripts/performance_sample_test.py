#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest import mock

spec=importlib.util.spec_from_file_location('sample',Path(__file__).with_name('performance_sample_linux.py'))
sample=importlib.util.module_from_spec(spec);spec.loader.exec_module(sample)


class AttributionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.proc=Path(self.tmp.name)

    def write_process(self,pid,start,rss=12,swap=4):
        base=self.proc/str(pid);base.mkdir(exist_ok=True)
        values=['0']*22
        for index,value in {9:7,11:8,12:9,19:start,21:3}.items():values[index]=str(value)
        (base/'stat').write_text(str(pid)+' (name ) with spaces) '+' '.join(values))
        (base/'status').write_text('VmRSS: '+str(rss)+' kB\nVmSwap: '+str(swap)+' kB\n')
        (base/'io').write_text('read_bytes: 40\nwrite_bytes: 20\n')
        return base

    def test_parse_stat_uses_final_closing_parenthesis(self):
        base=self.write_process(123,100)
        stat=sample.process_stat(base)
        self.assertEqual(stat['start_ticks'],100)
        self.assertEqual(stat['major_faults'],7)
        self.assertEqual(stat['resident_pages'],3)

    def test_missing_and_denied_are_not_zero_counters(self):
        missing=sample.attempt(lambda:sample.fields(self.proc/'missing'))
        self.assertFalse(missing['available']);self.assertNotIn('value',missing)
        denied=sample.attempt(lambda:(_ for _ in ()).throw(PermissionError()))
        self.assertEqual(denied['error_type'],'PermissionError')

    def test_pid_reuse_discards_mixed_sample(self):
        self.write_process(123,100)
        with mock.patch.object(sample,'PROC',self.proc),mock.patch.object(sample,'process_stat',side_effect=[{'start_ticks':100},{'start_ticks':101}]):
            with self.assertRaises(ValueError):sample.process(123)

    def test_no_cmdline_or_environment_read(self):
        self.write_process(123,100)
        (self.proc/'123/cmdline').write_text('PRIVATE_COMMAND_VALUE')
        (self.proc/'123/environ').write_text('PRIVATE_ENV_VALUE')
        with mock.patch.object(sample,'PROC',self.proc):
            data=sample.process(123,True)
        self.assertFalse(data['smaps_rollup_kib']['available'])
        self.assertNotIn('PRIVATE',str(data))


if __name__=='__main__':unittest.main()
