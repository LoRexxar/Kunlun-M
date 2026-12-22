"""离线核账和合成内存台账回归。"""
import hashlib
import sqlite3
import unittest
from datetime import datetime
from types import SimpleNamespace

from web.pattern_suggest import _norm_pattern, _votes, _vote_index, suggest_for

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

    def test_raw_and_deduplicated_details(self):
        other = dict(OLD, id=8, vulfile_path="other:1")
        for rows in ([OLD, other], [OLD, OLD, other]):
            item = task(OLD, OLD, other)
            item["rows"] = rows
            report = compare([OLD], [item])
            self.assertEqual(report["核验行数"], {"raw_rows": 3, "unique": 2})
            self.assertEqual(report["身份统计"], {"仍见": 1})
            self.assertEqual(report["逐项"][0]["匹配任务及ID"], [(10, 7)])
        partial = task(OLD, OLD, OLD, other)
        partial["rows"] = [OLD, OLD, other]
        self.assertFalse(compare([OLD], [partial])["核验行数"])

    def test_ambiguous_details(self):
        for row in (dict(OLD, id=8), dict(OLD, vulfile_path="other:1")):
            report = compare([OLD], [task(OLD, row)])
            self.assertFalse(report["核验行数"])
            self.assertEqual(report["身份统计"], {"身份冲突": 1})
            self.assertFalse(report["逐项"][0]["覆盖任务"])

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


    def test_partial_export_and_path(self):
        self.assertEqual(self.result(task(), task(id=11, status="timeout")), "缺覆盖证据")
        summary = task(OLD)
        del summary["rows"]
        self.assertFalse(compare([OLD], [summary])["核验行数"])
        result = compare([OLD], [task(OLD, status="timeout"), task(OLD, id=20, status="failed")])
        self.assertFalse(result["核验行数"])
        self.assertEqual(result["身份统计"], {"缺覆盖证据": 1})
        for path in ("   ", ":1", "a", "a:0", "a:-1", "a:2x", "a:"):
            row = dict(OLD, vulfile_path=path)
            self.assertEqual(compare([row], [task(row)])["身份统计"], {"旧身份缺证": 1})
        row = dict(OLD, vulfile_path=r"C:\dir:a\b:21")
        self.assertEqual(compare([row], [task(row)])["身份统计"], {"仍见": 1})


def shard(i, *rows, batch="甲", project="2", unit="左", expected=("左", "右"), **kwargs):
    item = task(*rows, id=i, batch=batch, project=project, unit=unit,
                expected_units=list(expected), **kwargs)
    item["export"]["task_id"] = i
    return item


class BatchTests(unittest.TestCase):
    def project(self, *tasks, snapshot=(OLD,)):
        return compare(snapshot, tasks)["批次"]["甲"]["项目"]["2"]

    def test_repeated_runs_and_missing_units(self):
        first = shard(10)
        second = shard(11, batch="乙", unit="右")
        report = compare([OLD], [first, second])["批次"]
        for batch, missing in (("甲", "右"), ("乙", "左")):
            self.assertFalse(report[batch]["完整"])
            project = report[batch]["项目"]["2"]
            self.assertIn("缺分片：" + missing, project["问题"])
            self.assertEqual(project["身份统计"], {"缺覆盖证据": 1})
        full = compare([OLD], [first, second, shard(12, unit="右"), shard(13, batch="乙")])
        for batch in full["批次"].values():
            self.assertTrue(batch["完整"])
            self.assertEqual(batch["项目"]["2"]["身份统计"], {"覆盖内未见": 1})
            self.assertEqual(batch["项目"]["2"]["核验行数"], {"raw_rows": 0, "unique": 0})

    def test_partial_positive_and_naive_absence(self):
        other = dict(OLD, id=8, scan_project_id=3, project="乙项目")
        good = shard(12, project="乙项目", expected=["左"], coverage=[dict(other, processed=True)])
        timeout = shard(11, OLD, unit="右", status="timeout")
        for left, state in [(shard(10), "缺覆盖证据"), (shard(10, OLD), "仍见")]:
            batch = compare([OLD, other], [left, timeout, good])["批次"]["甲"]
            self.assertFalse(batch["完整"])
            self.assertTrue(batch["项目"]["乙项目"]["完整"])
            project = batch["项目"]["2"]
            self.assertFalse(project["完整"])
            self.assertEqual(project["身份统计"], {state: 1})
            self.assertEqual(project["核验行数"]["raw_rows"], len(left["rows"]))

    def test_retry_and_plan_conflict(self):
        report = self.project(shard(10, OLD), shard(11, status="failed"),
                              shard(12, unit="右", expected=["右"]))
        self.assertIn("重复分片：左", report["问题"])
        self.assertIn("预期清单不一致", report["问题"])
        self.assertEqual(report["身份统计"], {"仍见": 1})
        self.assertFalse(report["完整"])
        for expected in ([], ["左", "左"], [" "], [1], "左"):
            with self.assertRaises(ValueError):
                self.project(dict(shard(10), expected_units=expected))

    def test_ownership_and_isolated_coverage(self):
        unknown = shard(10, expected=["左"])
        del unknown["export"]["task_id"]
        valid = shard(11, batch="乙", expected=["左"])
        missing = shard(12, batch="丙", expected=["左"], coverage=[])
        batches = compare([OLD], [unknown, valid, missing])["批次"]
        self.assertTrue(batches["乙"]["完整"])
        self.assertEqual(batches["甲"]["项目"]["2"]["任务"][10]["导出"], "归属缺证")
        for name in ("甲", "丙"):
            report = batches[name]["项目"]["2"]
            self.assertFalse(report["完整"])
            self.assertFalse(report["逐项"][0]["覆盖任务"])
            self.assertEqual(report["身份统计"], {"缺覆盖证据": 1})
        self.assertEqual(compare([OLD], [task()])["身份统计"], {"覆盖内未见": 1})

    def test_invalid_details_never_count(self):
        stale = shard(10, OLD)
        stale["export"]["task_id"] = 9
        summary = shard(10, OLD)
        del summary["rows"]
        short = shard(10, OLD, OLD, dict(OLD, id=8, vulfile_path="other:1"))
        short["rows"] = [OLD, OLD]
        self.assertEqual(self.project(short)["任务"][10]["导出"], "明细不一致")
        for bad in (stale, summary, short, shard(10, dict(OLD, id=True)),
                    shard(10, dict(OLD, source_code="")),
                    dict(shard(10, OLD), rows=[{}]), dict(shard(10), rows=None)):
            self.assertFalse(self.project(bad)["核验行数"])
            project = self.project(bad, shard(11, unit="右", coverage=[]))
            self.assertFalse(project["完整"])
            self.assertEqual(project["核验行数"]["raw_rows"], 0)
            self.assertFalse(project["任务"][10]["有效覆盖条目"])
            self.assertEqual(project["身份统计"], {"缺覆盖证据": 1})
        self.assertEqual(self.project(stale)["任务"][10]["导出"], "归属不符")
        stale["export"]["task_id"] = 10
        self.assertTrue(self.project(stale, shard(11, unit="右"))["完整"])

    def test_incomplete_processing_and_conflict(self):
        second = dict(OLD, id=8, vulfile_path="other:1")
        partial = self.project(shard(10), shard(11, unit="右"), snapshot=[OLD, second])
        self.assertIn("缺完整逐条处理证明", partial["问题"])
        self.assertEqual(partial["身份统计"], {"缺覆盖证据": 2})
        conflict = self.project(shard(10, OLD), shard(11, OLD, unit="右"))
        self.assertFalse(conflict["完整"])
        self.assertEqual(conflict["身份统计"], {"身份冲突": 1})


class MigrationTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript("""
            CREATE TABLE index_scantask(id INTEGER PRIMARY KEY, target_path, project_id,
                is_finished,exit_code,created_at,finished_at);
            INSERT INTO index_scantask VALUES
                (1,'app',2,1,0,'2025-12-01','2025-12-02'),
                (2,'app',2,1,0,'2026-01-02','2026-01-03'),
                (3,'app',2,1,0,'2026-01-04','2026-01-05');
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

    def full_identity(self):
        self.row(1, 1, "fp")
        self.event(1, "fp")
        self.db.executescript("""
            ALTER TABLE index_scanresulttask ADD COLUMN vul_hash TEXT;
            ALTER TABLE index_scanresulttask ADD COLUMN language TEXT;
        """)
        self.db.execute("UPDATE index_scanresulttask SET vul_hash=?, language='php'", ("a" * 32,))

    def test_complete_identity_required(self):
        self.full_identity()
        for field, value in (("vul_hash", "b" * 32), ("language", "python"),
                             ("vul_hash", None), ("language", ""), ("language", "   ")):
            with self.subTest(field=field, value=value):
                self.db.execute(f"UPDATE index_scanresulttask SET {field}=? WHERE id=7", (value,))
                self.assertFalse(self.apply(dry_run=True))
                self.assertFalse(self.apply())
                self.db.execute("UPDATE index_scanresulttask SET vul_hash=?, language='php'", ("a" * 32,))
        self.assertEqual(self.apply(dry_run=True), {"fp": 1})
        self.assertEqual(self.apply(), {"fp": 1})
        self.assertFalse(self.apply())

    def test_frozen_identity(self):
        self.full_identity()
        source = dict(OLD, id=1, language="php", vul_hash="a" * 32)
        for invalid in (dict(vul_hash="b" * 32), dict(language="python"), dict(vul_hash=None)):
            self.assertFalse(self.apply([{**source, **invalid}]))
        self.assertEqual(self.apply([source]), {"fp": 1})

    def test_same_id_with_full_columns(self):
        self.full_identity()
        self.event(7, "fp")
        self.assertFalse(self.apply([dict(OLD, vul_hash="b" * 32)]))
        self.assertFalse(self.apply([dict(OLD, language="python")]))
        self.assertEqual(self.apply([OLD]), {"fp": 1})

    def test_incomplete_schema(self):
        self.row(1, 1, "fp")
        self.event(1, "fp")
        self.db.execute("ALTER TABLE index_scanresulttask ADD COLUMN language TEXT DEFAULT 'php'")
        self.assertFalse(self.apply())
        self.db.execute("ALTER TABLE index_scanresulttask ADD COLUMN vul_hash TEXT DEFAULT ''")
        self.assertFalse(self.apply())
        self.db.execute("UPDATE index_scanresulttask SET vul_hash='invalid'")
        self.assertFalse(self.apply())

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

    def test_task_eligibility(self):
        self.row(1, 1, "fp")
        self.event(1, "fp")
        for tid in (1, 2):
            for value in ("is_finished=2", "exit_code=1", "exit_code=NULL", "finished_at=NULL",
                          "project_id=9", "is_finished=0"):
                with self.subTest(task=tid, value=value):
                    self.db.execute(f"UPDATE index_scantask SET {value} WHERE id=?", (tid,))
                    self.assertFalse(self.apply(dry_run=True))
                    self.assertFalse(self.apply())
                    self.db.execute("""UPDATE index_scantask SET is_finished=1,exit_code=0,
                        project_id=2,finished_at=created_at WHERE id=?""", (tid,))
        self.db.execute("UPDATE index_scantask SET exit_code=1 WHERE id=1")
        self.event(7, "fp")
        self.assertFalse(self.apply([OLD]))
        self.db.execute("UPDATE index_scantask SET is_finished=2 WHERE id=2")
        self.db.commit()
        self.assertFalse(migrate(self.db, [2], snapshot=[OLD]))

    def test_bad_source_not_dropped(self):
        self.row(1, 1, "fp")
        self.event(1, "fp")
        self.db.execute("UPDATE index_scantask SET is_finished=2 WHERE id=2")
        self.event(7, "fp")
        self.db.commit()
        self.assertFalse(migrate(self.db, [3], [1, 2]))

    def test_history_time_and_undo(self):
        self.event(7, "fp")
        for change in ("source='undo'", "source='migration'", "source='inherit-rescan'",
                       "created_at='2026-01-03'", "created_at='invalid'"):
            self.db.execute(f"UPDATE verdict_event SET source='human', {change}")
            self.assertFalse(self.apply([OLD]))
        self.db.execute("UPDATE verdict_event SET created_at='2026-01-01', source='human'")
        self.assertEqual(self.apply([OLD]), {"fp": 1})
        note = self.db.execute("SELECT notes FROM verdict_event WHERE source='migration'").fetchone()[0]
        self.assertIn("同 ID 历史回放", note)
        self.assertNotIn("来源任务 2", note)

    def test_source_event_audit(self):
        self.row(1, 1, "fp")
        self.event(1, "fp")
        self.db.execute("UPDATE verdict_event SET source='undo'")
        self.assertFalse(self.apply())
        self.db.execute("UPDATE verdict_event SET source='human',created_at='2025-01-01'")
        self.assertFalse(self.apply())
        self.db.execute("UPDATE verdict_event SET created_at='2026-01-01'")
        self.assertEqual(self.apply(), {"fp": 1})
        self.assertEqual(self.db.execute("SELECT verified_at FROM index_scanresulttask WHERE id=7")
                         .fetchone()[0], "2026-01-01")
        self.assertIn("来源任务 1", self.db.execute(
            "SELECT notes FROM verdict_event WHERE source='migration'").fetchone()[0])


class DisplayTests(unittest.TestCase):
    v = SimpleNamespace(**OLD)

    def index(self, *pairs):
        events = [dict(vul_id=7, source=source, new_status=status, actor=source,
                       pattern_hash="", cvi_id="42", notes=source, created_at=datetime(2026, 1, 1))
                  for source, status in reversed(pairs)]
        return _vote_index(_votes(events), {7: self.v})

    def test_copies_and_undo(self):
        copies = [("migration", "fp"), ("inherit-rescan", "fp")] * 6
        for events in (copies, [("human", "fp")] + copies,
                       [("human", "fp"), ("undo", "fp"), ("human", "fp")]):
            self.assertFalse(any(self.index(*events).values()))

    def test_independent_dispute(self):
        index = self.index(("human", "fp"), ("audit", "fp"), ("inherit-rescan", "tp"),
                           ("manual", "tp"), ("migration", "tp"))
        suggestion = suggest_for(self.v, index)
        self.assertEqual((suggestion["n"], suggestion["minor_n"]), (2, 1))
        self.assertEqual([e["actor"] for e in suggestion["recent_minor"]], ["manual"])
        key = ("42", _norm_pattern(OLD["source_code"]))
        self.assertEqual(index["module"][key + ("root/a",)], index["exact"][key])

    def test_rule_total(self):
        index = self.index(*([("human%d" % i, "fp") for i in range(9)]
                             + [("audit", "tp"), ("migration", "fp")]))
        other = SimpleNamespace(cvi_id="42", source_code="other", vulfile_path="else:1")
        suggestion = suggest_for(other, index)
        self.assertEqual((suggestion["level"], suggestion["n"]), ("rule", 9))
        self.assertIn("10 条", suggestion["reason"])
        self.assertNotIn("人工", suggestion["reason"])
