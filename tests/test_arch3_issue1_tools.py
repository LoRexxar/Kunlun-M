import io
import json
import sqlite3
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from django.test import SimpleTestCase

from tools import audit_findings as af
from tools import verdict_migrate as vm


def make_db(with_origin):
    c = sqlite3.connect(':memory:')
    c.execute('CREATE TABLE index_scantask (id INTEGER PRIMARY KEY, project_id INTEGER, '
              'task_name TEXT, target_path TEXT, is_finished INTEGER, exit_code INTEGER, '
              'finished_at TEXT, created_at TEXT)')
    c.execute('CREATE TABLE index_scanresulttask (id INTEGER PRIMARY KEY, scan_task_id INTEGER, '
              'scan_project_id INTEGER, cvi_id TEXT, language TEXT, vulfile_path TEXT, '
              'source_code TEXT, result_type TEXT, verification_status TEXT, '
              'verification_notes TEXT, verified_by TEXT, verified_at TEXT, vul_hash TEXT, '
              'is_active INTEGER)')
    origin = ', origin_key TEXT NOT NULL' if with_origin else ''
    c.execute('CREATE TABLE verdict_event (id INTEGER PRIMARY KEY AUTOINCREMENT, '
              'vul_id INTEGER, old_status TEXT, new_status TEXT, source TEXT, actor TEXT, '
              'notes TEXT, cvi_id TEXT, scan_project_id INTEGER, pattern_hash TEXT, '
              'created_at TEXT%s)' % origin)
    c.execute("INSERT INTO index_scantask VALUES (1,1,'书','书',1,0,'2026-01-02 00:00:00','2026-01-01 00:00:00')")
    c.execute("INSERT INTO index_scanresulttask VALUES (2,1,1,'9000','php','book:1','title','book','fp','',"
              "'test','2026-01-01 00:00:00','" + 'b' * 32 + "',1)")
    c.commit()
    return c


class ToolSchemaCompatTests(SimpleTestCase):
    def test_verdict_migrate_inserts_origin_key_only_when_column_exists(self):
        for with_origin in (False, True):
            with self.subTest(with_origin=with_origin):
                c = make_db(with_origin)
                row = dict(id=2, scan_task_id=1, scan_project_id=1, cvi_id='9000',
                           verification_status='', scan_task_id_dummy=1)
                src = dict(id=2, scan_task_id=1, event_id=1, new_status='fp', notes='',
                           actor='test', created_at='2026-01-01 00:00:00', pattern_hash='p',
                           event_origin_key='source-origin')
                with patch.object(vm, 'plan', return_value=[(row, src)]):
                    out = vm.migrate(c, [1], [2], dry_run=False)
                self.assertEqual(dict(out), {'fp': 1})
                status, notes, by, when = c.execute(
                    'SELECT verification_status, verification_notes, verified_by, verified_at '
                    'FROM index_scanresulttask WHERE id=2').fetchone()
                self.assertEqual((status, notes, by), ('fp', '', 'test'))
                if with_origin:
                    origin_key = c.execute(
                        'SELECT origin_key FROM verdict_event ORDER BY id DESC LIMIT 1').fetchone()[0]
                    self.assertTrue(origin_key)
                    self.assertEqual(origin_key, 'source-origin')
                c.close()

    def test_audit_apply_preview_apply_repeat_and_rollback(self):
        c = make_db(True)
        spec = [{'rule': '9000', 'signature': 'book', 'status': 'tp', 'ids': [2]}]
        with TemporaryDirectory() as td:
            path = Path(td) / 'spec.json'
            path.write_text(json.dumps(spec), encoding='utf8')
            with patch.object(af, 'connect', return_value=c):
                out = io.StringIO()
                with redirect_stdout(out):
                    af.cmd_apply(SimpleNamespace(file=str(path), dry_run=True))
                self.assertIn('DRY-RUN would update 1', out.getvalue())
                self.assertEqual(c.execute(
                    'SELECT verification_status FROM index_scanresulttask WHERE id=2').fetchone()[0], 'fp')
                self.assertEqual(c.execute('SELECT COUNT(*) FROM verdict_event').fetchone()[0], 0)
                out = io.StringIO()
                with redirect_stdout(out):
                    af.cmd_apply(SimpleNamespace(file=str(path), dry_run=False))
                self.assertIn('updated 1 rows', out.getvalue())
                out = io.StringIO()
                with redirect_stdout(out):
                    af.cmd_apply(SimpleNamespace(file=str(path), dry_run=False))
                self.assertEqual(c.execute(
                    'SELECT verification_status FROM index_scanresulttask WHERE id=2').fetchone()[0], 'tp')
                events = c.execute(
                    'SELECT source, new_status, pattern_hash, origin_key FROM verdict_event ORDER BY id').fetchall()
                self.assertEqual(len(events), 1)
                self.assertEqual(events[0][:2], ('audit', 'tp'))
                self.assertEqual(events[0][2], vm.pattern('title'))
                self.assertTrue(events[0][3])
        # 写入异常时不能遗留未结束事务。
        c.execute("UPDATE index_scanresulttask SET verification_status='fp' WHERE id=2")
        c.execute("CREATE TRIGGER fail_event BEFORE INSERT ON verdict_event "
                  "BEGIN SELECT RAISE(ABORT, 'boom'); END")
        c.commit()
        with TemporaryDirectory() as td:
            path = Path(td) / 'spec.json'
            path.write_text(json.dumps(spec), encoding='utf8')
            with patch.object(af, 'connect', return_value=c):
                with self.assertRaises(sqlite3.IntegrityError):
                    af.cmd_apply(SimpleNamespace(file=str(path), dry_run=False))
        self.assertFalse(c.in_transaction)
        self.assertEqual(c.execute(
            'SELECT verification_status FROM index_scanresulttask WHERE id=2').fetchone()[0], 'fp')
        c.close()
