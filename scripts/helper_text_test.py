#!/usr/bin/env python3
"""What the helpers say reaches the console in Chinese. An English console reads
it through the tables in hostweb/ui/src, so every sentence here needs an entry."""
import ast
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
# The others speak only in the terminal, or only to an administrator who asked
# the repair executor for one job.
HELPERS = ('update-control.py', 'release-store.py', 'service-control.py', 'audit-refresh.py', 'repair_authority.py')
HAN = re.compile('[\u4e00-\u9fff]')
VALUE = re.compile(r'%[sd]|\{\d+\}')


def readings():
    console = ROOT / 'hostweb/ui/src'
    pair = re.compile(r'\["((?:[^"\\]|\\.)*)", "')
    return [VALUE.sub('\0', json.loads('"%s"' % zh))
            for table in [*console.glob('*-text.ts'), console / 'readings.ts']
            for zh in pair.findall(table.read_text(encoding='utf-8'))]


def sentences(path):
    tree = ast.parse(path.read_text(encoding='utf-8'))
    quoted = {id(node.body[0].value) for node in ast.walk(tree)
              if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef)) and isinstance(node.body[0], ast.Expr)}
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in quoted and HAN.search(node.value):
            yield node.lineno, VALUE.sub('\0', node.value)


class HelperTextTest(unittest.TestCase):
    def test_every_sentence_has_an_english_reading(self):
        known, missing, checked = readings(), [], 0
        for name in HELPERS:
            for line, text in sentences(ROOT / 'deploy/linux' / name):
                checked += 1
                text = text.strip('；。')
                if not any(text in zh for zh in known):
                    missing.append('%s:%d %r' % (name, line, text))
        self.assertGreater(checked, 200)
        self.assertEqual([], missing, 'add these to hostweb/ui/src/helper-text.ts')


if __name__ == '__main__':
    unittest.main()
