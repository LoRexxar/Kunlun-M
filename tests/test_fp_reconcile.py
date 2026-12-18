"""离线核账和合成内存台账回归。"""
import hashlib
import sqlite3
import unittest

from tools.fp_compare import compare
from tools.verdict_migrate import migrate, pattern


OLD = dict(id=7, scan_project_id=2, cvi_id="42", vulfile_path="root/a/b:10",
           source_code="a" * 60 + "1", version="b" * 64, disposition="规则级验证")


def task(*rows, **kwargs):
    n = len({(r["vulfile_path"], r["source_code"]) for r in rows})
    export = dict(file_sha256="a" * 64, raw_rows=len(rows), unique=n,
                  in_db=n, only_db=0, only_export=0)
    return {**dict(id=10, status="success", export=export, rows=rows,
                   coverage=[dict(OLD, processed=True)]), **kwargs}


class CompareTests(unittest.TestCase):
    def result(self, *batch):
        return compare([OLD], batch)["逐项"][0]["结果"]

    def test_identity(self):
        new = dict(OLD, id=9)
        self.assertEqual(self.result(task(new, new)), "仍见")
        for change in [dict(scan_project_id=9), dict(cvi_id="43"),
                       dict(vulfile_path="other/a/b:10"), dict(source_code="a" * 60 + "2")]:
            self.assertEqual(self.result(task(dict(OLD, **change))), "身份冲突")
        self.assertEqual(self.result(task(new, OLD)), "身份冲突")
        self.assertEqual(self.result(task(OLD), task(OLD, id=11)), "身份冲突")
        sha = hashlib.sha256(OLD["source_code"].encode()).hexdigest()
        self.assertEqual(self.result(task(dict(new, source_code=None, sha256=sha))), "仍见")

    def test_coverage(self):
        self.assertEqual(self.result(task()), "覆盖内未见")
        bad = task()
        bad["export"]["only_db"] = 1
        for item in [bad, task(export=None), task(status="timeout"), task(status="failed"),
                     task(coverage=[]), task(coverage=[OLD]), task(dict(OLD, source_code="")),
                     task(coverage=[dict(OLD, processed=True, version="c"*64)])]:
            self.assertEqual(self.result(item), "缺覆盖证据")
        with self.assertRaises(ValueError):
            compare([OLD], [task(), task()])


class MigrationTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript("""
            CREATE TABLE index_scantask(id INTEGER PRIMARY KEY, target_path);
            INSERT INTO index_scantask VALUES (1,'app'),(2,'app'),(3,'app');
            CREATE TABLE index_scanresulttask(id INTEGER PRIMARY KEY, scan_task_id,
                scan_project_id,cvi_id,vulfile_path,source_code,verification_status,
                is_active,verification_notes,verified_by,verified_at);
            CREATE TABLE verdict_event(id INTEGER PRIMARY KEY,vul_id,old_status,
                new_status,source,actor,notes,cvi_id,scan_project_id,pattern_hash,created_at);
        """)
        self.row(7, 2, "")
        self.row(8, 3, "")

    def row(self, i, tid, status):
        self.db.execute("""INSERT INTO index_scanresulttask VALUES
            (?,?,2,'42',?,?,?,?,'','','')""",
                        (i, tid, OLD["vulfile_path"], OLD["source_code"], status, tid != 1))

    def event(self, i, status):
        self.db.execute("""INSERT INTO verdict_event VALUES
            (NULL,?,'',?,'human','tester','审核','42',2,?,'2026-01-01')""",
                        (i, status, pattern(OLD["source_code"])))

    def apply(self, snapshot=(), **kwargs):
        self.db.commit()
        return migrate(self.db, [2], [1], snapshot, **kwargs)

    def test_same_id(self):
        self.event(7, "tp")
        self.db.execute("UPDATE index_scanresulttask SET verification_status='stale' WHERE id=7")
        self.assertFalse(self.apply())
        self.assertFalse(self.apply([dict(OLD, source_code="different")]))
        self.assertEqual(self.apply([OLD]), {"tp": 1})
        self.assertEqual(self.db.execute("""SELECT old_status,new_status,scan_project_id
            FROM verdict_event WHERE source='migration'""").fetchone(), ("stale", "tp", 2))

    def test_terminal_blocks_both_paths(self):
        self.row(1, 1, "fp")
        self.event(1, "fp")
        self.event(7, "fp")
        for status in ["stale", "deprecated", "pending", ""]:
            self.event(7, status)
            self.assertFalse(self.apply([OLD]))
        self.event(7, "tp")
        self.assertFalse(self.apply([OLD]))

    def test_manual_untouched(self):
        self.event(7, "fp")
        self.db.execute("UPDATE index_scanresulttask SET verification_status='tp'")
        self.assertFalse(self.apply([OLD]))

    def test_exact_cross_row(self):
        self.row(1, 1, "fp")
        self.assertFalse(self.apply())
        self.event(1, "fp")
        self.assertEqual(self.apply(dry_run=True), {"fp": 1})
        self.assertEqual(self.db.execute("SELECT count(*) FROM verdict_event").fetchone(), (1,))
        self.assertEqual(self.apply(), {"fp": 1})
        self.assertFalse(self.apply())
        self.assertEqual(self.db.execute("""SELECT id,verification_status,verified_by
            FROM index_scanresulttask WHERE is_active=1 ORDER BY id""").fetchall(),
                         [(7, "fp", "tester"), (8, "", "")])

    def test_cross_row_rejections(self):
        self.row(1, 1, "fp")
        self.event(1, "fp")
        for sql in ["UPDATE index_scantask SET target_path='app2' WHERE id=1",
                    "UPDATE verdict_event SET scan_project_id=0",
                    "UPDATE verdict_event SET pattern_hash='x'",
                    "UPDATE index_scanresulttask SET scan_project_id=3 WHERE id=7",
                    "UPDATE index_scanresulttask SET source_code='other' WHERE id=7",
                    "UPDATE index_scanresulttask SET verification_status='tp' WHERE id=1"]:
            with self.subTest(sql=sql):
                db = sqlite3.connect(":memory:")
                self.addCleanup(db.close)
                self.db.commit()
                self.db.backup(db)
                db.execute(sql)
                db.commit()
                self.assertFalse(migrate(db, [2], [1]))
        self.event(1, "deprecated")
        self.assertFalse(self.apply())

    def test_ambiguous(self):
        for i in (1, 2):
            self.row(i, 1, "fp")
            self.event(i, "fp")
        self.assertFalse(self.apply())

    def test_rollback_on_event_error(self):
        self.event(7, "fp")
        self.db.execute("""CREATE TRIGGER reject BEFORE INSERT ON verdict_event
            BEGIN SELECT RAISE(ABORT, '拒绝写入'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.apply([OLD])
        self.assertEqual(self.db.execute(
            "SELECT verification_status FROM index_scanresulttask WHERE id=7").fetchone(), ("",))

    def test_scope_and_project_conflict(self):
        self.event(7, "fp")
        self.assertFalse(self.apply([OLD], target_like="other%"))
        self.db.execute("UPDATE verdict_event SET scan_project_id=3")
        self.assertFalse(self.apply([OLD]))
        with self.assertRaises(ValueError):
            migrate(self.db, [2], [2])
