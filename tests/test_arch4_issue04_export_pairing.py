import json
import os
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.test import SimpleTestCase

from utils import export as report


class ExportPairingTests(SimpleTestCase):
    def test_json_sort_keeps_decisions_paired(self):
        with TemporaryDirectory() as td:
            sid = 'sid-pair'
            receipt = {
                'code': 1001,
                'result': {
                    'vulnerabilities': [
                        {'id': '9001', 'rule_name': 'B', 'file_path': 'b', 'line_number': 2},
                        {'id': '9000', 'rule_name': 'A', 'file_path': 'a', 'line_number': 1},
                    ],
                    'decisions': [
                        {'code': 'A2', 'basis': '第2条', 'pending': True},
                        {'code': 'A1', 'basis': '第1条', 'pending': False},
                    ],
                    'coverage': {'complete': True},
                },
            }
            with open(os.path.join(td, sid + '_data'), 'w', encoding='utf8') as fh:
                json.dump(receipt, fh)
            target = os.path.join(td, 'out.json')
            with patch.object(report, 'RUNNING_PATH', td):
                self.assertTrue(report.write_to_file('target', sid, 'json', target))
            data = json.load(open(target, encoding='utf8'))[sid]
            pairs = [(v['line_number'], d['basis'], d['pending'])
                     for v, d in zip(data['vulnerabilities'], data['decisions'])]
            self.assertEqual(pairs, [(1, '第1条', False), (2, '第2条', True)])
