"""九项架构回归，直接运行脚本使用独立文件库并保留逐项读回。"""

import tempfile, os, sys, json, types
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

root = Path.cwd()
sys.path.insert(0, str(root))
base = root / ".cache/九项整改交付"
base.mkdir(parents=True, exist_ok=True)
d = Path(tempfile.mkdtemp(dir=base, prefix=Path(__file__).stem + "-")).resolve()
print(d.name, flush=True)
cfg = types.ModuleType("Kunlun_M.settings")
cfg.__file__ = str(d / "Kunlun_M/settings_ci.py")
exec(compile((root / "Kunlun_M/settings_ci.py").read_bytes(), cfg.__file__, "exec"), vars(cfg))
cfg.DATABASES["default"]["NAME"] = str(d / "隔离验收.sqlite3")
cfg.RULES_PATH = str(root / "rules")
Path(cfg.PLUGIN_PATH).mkdir(parents=True, exist_ok=True)
Path(cfg.LOGS_PATH).mkdir(parents=True, exist_ok=True)
sys.modules["Kunlun_M.settings"] = cfg
from django.conf import settings

settings.configure(**{k: v for k, v in vars(cfg).items() if k.isupper()})
import django

django.setup()
from django.db import connection, transaction

assert connection.settings_dict["NAME"] == str(d / "隔离验收.sqlite3")
from django.db.migrations.executor import MigrationExecutor


def test_upgrade_0040():
    original = connection.settings_dict["NAME"]
    connection.close()
    connection.settings_dict["NAME"] = str(d / "旧库升级.sqlite3")
    executor = MigrationExecutor(connection)
    target = [("index", "0040_vendor_snapshot_expected")]
    executor.migrate(target)
    apps = executor.loader.project_state(target).apps

    def model(name):
        return apps.get_model("index", name)

    project = model("Project").objects.create(project_name="旧项目", project_hash="旧")

    def create(state):
        return model("ScanTask").objects.create(
            task_name="旧书",
            project_id=project.pk,
            target_path="书库",
            parameter_config="[]",
            is_finished=state,
        )

    a, b, c = create(1), create(1), create(2)
    result = model("ScanResultTask").objects.create(
        scan_task_id=b.pk,
        scan_project_id=project.pk,
        verification_status="fp",
        verified_by="复核员",
        verification_notes="保留",
    )
    model("ResultAnalysis").objects.create(result=result, task_id=a.pk, analysis="旧说明")
    model("TaskResultStage").objects.create(
        task_id=a.pk, published=True, published_result_id=result.pk, params_json="{}"
    )
    model("TaskResultStage").objects.create(task_id=c.pk, params_json="{}")
    model("TaintChain").objects.create(
        scan_task=a.pk, vul_result=result.pk, node_label="历史", node_name="旧关联"
    )
    model("TaskVendorSnapshot").objects.create(
        task_id=a.pk, project_id=project.pk, name="书", language="txt"
    )

    def state():
        return {
            name: list(model(name).objects.order_by("pk").values())
            for name in (
                "Project",
                "ScanTask",
                "ScanResultTask",
                "TaskResultStage",
                "ResultAnalysis",
                "TaintChain",
                "TaskVendorSnapshot",
            )
        }

    legacy = create(2)
    before = state()
    executor = MigrationExecutor(connection)
    target = [("index", "0041_write_batches")]
    executor.migrate(target)
    batch = executor.loader.project_state(target).apps.get_model("index", "TaskWriteBatch")
    from web.write_batches import digest
    batch.objects.create(task_id=legacy.pk, producer="start", batch_key="all",
                         state="READY", expected_rows=0, payload_digest=digest([]))
    prior = list(batch.objects.values())
    executor = MigrationExecutor(connection)
    target = [("index", "0043_archived_result_receipt")]
    executor.migrate(target)
    history = executor.loader.project_state(target).apps.get_model("index", "ImportBatch")
    detail = dict(section="receipts", id=713, reason="历史配对无法在项目内重导")
    for digest_id in ("原包", "再次打包"):
        history.objects.create(
            target_project_id=project.pk, old_project_hash="旧来源", archive_digest=digest_id,
            report_json=json.dumps(dict(old_project_id=81, missing_evidence=[detail], receipts_missing=1)),
        )
    reports = list(history.objects.order_by("pk").values())
    executor = MigrationExecutor(connection)
    executor.migrate(executor.loader.graph.leaf_nodes())
    assert list(history.objects.order_by("pk").values()) == reports
    assert list(batch.objects.values()) == prior
    assert before == state()
    from web.index import task_lifecycle, models
    from web.task_results import task_rows

    ids = [r["id"] for r in task_rows(models.ScanTask.objects.get(pk=a.pk))]
    assert ids == [result.pk]
    assert not models.ArchivedResultReceipt.objects.exists()
    assert not models.ArchivedResultIdentity.objects.exists()
    gap = models.ArchivedReceiptIssue.objects.get()
    assert gap.project_id == project.pk and not gap.resolved
    assert json.loads(gap.detail) == dict(detail, issue_key=gap.issue_key)
    assert models.TaskWriteBatch.objects.get(task_id=legacy.pk).shard_manifest is None
    old_outcome = task_lifecycle.settle_success(legacy.pk).outcome
    assert old_outcome == "batch_pending"
    outcome = task_lifecycle.settle_success(c.pk).outcome
    assert outcome == "batch_pending" and before == state()
    (d / "升级.json").write_text(
        json.dumps(
            dict(升级前=before, 升级后=state(), 可见=ids, 结算=outcome, 旧批次=prior, 旧批次结算=old_outcome,
                 原报告=reports, 升级后未决=json.loads(gap.detail)),
            default=str,
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf8",
    )
    connection.close()
    connection.settings_dict["NAME"] = original


test_upgrade_0040()
ex = MigrationExecutor(connection)
ex.migrate(ex.loader.graph.leaf_nodes())
from web.index.models import (
    ScanTask,
    ScanResultTask,
    TaskResultStage,
    TaintChain,
    ResultAnalysis,
    ResultAiTriage,
    Project,
    check_update_or_new_scanresult as put,
)
from web.task_results import task_rows, task_result_counts
from web.result_occurrences import persist_results
from web.result_chains import ChainWriter
from Kunlun_M.const import VulnerabilityResult

evidence = {}


def task(name, state=2, path=None):
    return ScanTask.objects.create(
        task_name=name,
        target_path=path or name,
        parameter_config="[]",
        options_json=json.dumps(dict(language="php")),
        is_finished=state,
    )


def add(t, value="原始说明", active=True):
    return put(t.pk, "9000", "php", "chapter.php:7", "图书名", value, False, is_active=active)


from web.api import views_verify
from web.index.models import VerdictEvent, ScanSlot
from web.verdict_ledger import fold_status
from django.test import RequestFactory
from web.result_chains import chain_map
from contextlib import ExitStack
from unittest.mock import Mock


def verify(item, v):
    request = RequestFactory().post(
        "/?apitoken=local-test",
        data=json.dumps(dict(status=v, verified_by="模拟复核员")),
        content_type="application/json",
    )
    request.user = SimpleNamespace(is_authenticated=True, username="模拟复核员")
    with patch("web.index.controller.API_TOKEN", "local-test"):
        response = views_verify.TaskResultVerifyApiView.as_view()(request, result_id=item.pk)
    return json.loads(response.content)


def status(r):
    r.refresh_from_db()
    return dict(
        current=r.verification_status,
        events=list(
            VerdictEvent.objects.filter(vul_id=r.pk).order_by("id").values_list("new_status", flat=True)
        ),
        ledger=fold_status(r.pk),
    )


def settle(t):
    t.is_finished = 1
    t.save(update_fields=["is_finished"])
    t.refresh_from_db()


def book(title="普通标题", line=1, chain=False):
    row = VulnerabilityResult.from_match(("book.txt", line, "书名"), "9000", "php")
    row.analysis = title
    row.chain = [("note", "标题", "book.txt", 1)] if chain else []
    return row


def submit(t, *rows):
    persist_results(t.pk, "demo", list(rows), ChainWriter(t.pk, None))


from core import import_export as ie
from web.index import scan_dispatcher as sd
from django.utils import timezone
import io, contextlib

make_tmp = tempfile.mkdtemp


def local(**params):
    return make_tmp(dir=d, **params)


def output(t, key):
    folder = d / key
    folder.mkdir()
    return ie.export_project(t.project_id, output_dir=str(folder))


from web.index import models as m, task_lifecycle as life
from datetime import timedelta
from django.test.utils import CaptureQueriesContext
from contextlib import contextmanager
import tarfile


def pack(t, name):
    with patch.object(ie, "WORKSPACE_ROOT", str(d / "工作区")), contextlib.redirect_stderr(io.StringIO()):
        return output(t, name)


def req(**params):
    r = RequestFactory().get("/", params)
    r.user = SimpleNamespace(
        is_authenticated=True, is_staff=False, is_superuser=False, username="本机验收"
    )
    return r


def writes(q):
    return [
        " ".join(s["sql"].split()[:2])
        for s in q.captured_queries
        if s["sql"].lstrip().upper().startswith(("UPDATE", "INSERT", "DELETE", "REPLACE"))
    ]


@contextmanager
def isolated():
    with transaction.atomic():
        yield
        transaction.set_rollback(True)


def archive_data(archive):
    with tarfile.open(archive, "r:gz") as tar:
        return {
            member.name: json.load(tar.extractfile(member))
            for member in tar
            if member.name.endswith(".json")
            and (member.name.startswith("db/") or member.name == "manifest.json")
        }


def obj(t):
    return dict(
        记录=t.pk,
        项目=t.project_id,
        可见=[x["id"] for x in task_rows(t)],
        审计冲突=m.audit_result_project_ownership(t.pk)["conflict"],
    )


cases = {
    "改属-仅项目": "R01",
    "改属-同时状态": "R02",
    "改属-同时名称": "R03",
    "改属-已转为历史": "R04",
    "改属-已停用": "R05",
    "改属-已有暂存": "R06",
    "改属-空草稿": "R07",
    "批量中断后结算": "R08",
    "批量中断后重试": "R09",
    "已发布暂存不可变": "R10",
    "独立写入器串行续写": "R11",
    "无本次回执不得借关联认领历史": "R12",
    "归档闭合-正常": "R13",
    "归档闭合-旧任务改属": "R14",
    "归档闭合-历史归属冲突": "R15",
    "清单对照-False": "R16",
    "清单对照-True": "R17",
    "同秒命名冲突": "R18",
    "停用-界面读取前复核": "R19",
    "停用-界面读取后复核": "R20",
    "停用-接口读取前复核": "R21",
    "停用-接口读取后复核": "R22",
    "槽位上限二变1": "R23",
    "槽位上限二变2": "R24",
    "组件来源-正常": "R25",
    "组件来源-扩展变化": "R26",
    "组件来源-新版未知": "R27",
    "组件来源-无来源迟到": "R28",
    "组件身份分隔符": "R29",
    "界面停用双连接": "R30",
    "接口停用双连接": "R31",
    "双连接-顺序对照": "R32",
    "双连接-写链前结算": "R33",
    "外层回滚后原写入器重试": "R34",
    "调度全流程-1": "R35",
    "调度全流程-2": "R36",
    "打包全流程-完整包": "R37",
    "打包全流程-打包中断": "R38",
}


def check(key, vale, **extra):
    key = cases.get(key, key)
    assert key not in evidence, key
    evidence[key] = {"测试": active_test, "通过": bool(vale and extra.get("触发", True)), **extra}
    print(key, evidence[key], flush=True)
    (d / "检查.json").write_text(
        json.dumps(evidence, ensure_ascii=False, default=str, indent=2), encoding="utf8"
    )


import traceback, hashlib
from django.db import connections
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from django.core.exceptions import ValidationError
from web.api.views import TaskResultDetailDelApiView
from web.dashboard.interface.scanresult import ScanResultDelInterfaceView


def together(*calls):
    orig = connection.connection
    assert connection.get_autocommit()
    gate = Barrier(len(calls))

    def thread(fn):
        db = connections["default"]
        db.ensure_connection()
        assert (
            db.get_autocommit()
            and db.connection is not orig
            and Path(db.settings_dict["NAME"]).samefile(d / "隔离验收.sqlite3")
        )
        try:
            gate.wait(timeout=15)
            return fn()
        finally:
            db.close()

    with ThreadPoolExecutor(max_workers=len(calls)) as pool:
        fs = [pool.submit(thread, fn) for fn in calls]
        return [f.result(timeout=35) for f in fs]


def other(fn):
    return together(fn)[0]


def observe(name, func):
    assert name not in evidence
    record = {}
    try:
        ok = func(record)
        assert type(ok) is bool and record
        check(name, ok, **record)
    except Exception:
        record["执行异常"] = traceback.format_exc()[-1000:]
        check(name, False, **record)


def response(fn):
    try:
        val = fn()
        return str(getattr(val, "outcome", val))
    except (RuntimeError, ValueError, ValidationError) as e:
        return type(e).__name__ + "/" + str(e)


def fresh():
    connection.close()
    connection.ensure_connection()


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


from web.api.views import TaskVendorsApiView
from tests.test_result_analysis import TaskAnalysisTests

helper = TaskAnalysisTests()
helper.factory = RequestFactory()


def take(package, force=True):
    with (
        patch.object(ie, "WORKSPACE_ROOT", str(d / "工作区")),
        patch.object(ie.tempfile, "mkdtemp", side_effect=local),
        patch.object(ie.shutil, "rmtree"),
        contextlib.redirect_stderr(io.StringIO()),
    ):
        return ie.import_project(package, force=force)


def summary(z):
    return {
        k: z[k]
        for k in (
            "complete",
            "snapshot_complete",
            "history_complete",
            "warnings",
            "missing_sections",
            "missing_evidence",
        )
        if k in z
    }


def sizes():
    return dict(
        项目=Project.objects.count(),
        任务=ScanTask.objects.count(),
        主记录=ScanResultTask.objects.count(),
        关联=TaintChain.objects.count(),
        事件=VerdictEvent.objects.count(),
    )


from datetime import datetime


def test_R01_R07_assignment():
    for kind in ("仅项目", "同时状态", "同时名称", "已转为历史", "已停用", "已有暂存", "空草稿"):
        with isolated():
            t = task("甲", 4 if kind == "空草稿" else 2 if kind == "已有暂存" else 1)
            other = task("乙", 1)
            if kind != "空草稿":
                r = add(t)
                if kind == "已转为历史":
                    nxt = task("甲", 1)
                    ScanTask.objects.filter(pk=nxt.pk).update(
                        created_at=timezone.now() + timedelta(hours=1)
                    )
                    assert add(nxt, "新版").pk == r.pk and len(task_rows(t)) == 1
                if kind == "已停用":
                    ScanResultTask.objects.filter(pk=r.pk).update(is_active=False)
            before = obj(t)
            t.project_id = other.project_id
            if kind == "同时名称":
                t.task_name = "混入名称"
            fields = ["project_id"] + (
                {"同时名称": ["task_name"], "同时状态": ["is_finished"]}.get(kind, [])
            )
            t.save(update_fields=fields)
            t.refresh_from_db()
            if kind == "已有暂存":
                settle(t)
            after = obj(t)
            assert t.task_name == "甲"
            if kind == "已停用":
                assert not ScanResultTask.objects.get(pk=r.pk).is_active
            elif kind != "空草稿":
                assert len(after["可见"]) == 1 and after["审计冲突"] == 0
                assert ScanResultTask.objects.get().scan_project_id == before["项目"]
            check(
                "改属-" + kind,
                t.project_id == (other.project_id if kind == "空草稿" else before["项目"]),
                保存字段=fields,
                原状态=before,
                现状态=after,
                正式行=list(
                    ScanResultTask.objects.values_list(
                        "pk", "scan_project_id", "scan_task_id", "is_active"
                    )
                ),
                历史说明=list(ResultAnalysis.objects.values_list("result_id", "task_id")),
            )


def test_R08_R10_batch():
    for retry in (False, True):
        with isolated():
            t = task("书店")
            writer = ChainWriter(t.pk, None)
            append = writer.append
            seen = []

            def cut(num, chain):
                seen.append(num)
                if len(seen) == 2:
                    raise RuntimeError("第二项写入中断")
                append(num, chain)

            try:
                with patch.object(writer, "append", side_effect=cut):
                    persist_results(t.pk, "demo", [book("甲", 1, True), book("乙", 2, True)], writer)
            except RuntimeError as e:
                assert str(e) == "第二项写入中断"
            assert len(seen) == 2
            left = list(
                TaskResultStage.objects.filter(task_id=t.pk)
                .order_by("sequence")
                .values_list("sequence", "chain_json")
            )
            if retry:
                submit(t, book("甲", 1, True), book("乙", 2, True))
            settle(t)
            counts = [
                ScanResultTask.objects.count(),
                TaskResultStage.objects.filter(published=True).count(),
                ResultAnalysis.objects.count(),
                TaintChain.objects.count(),
            ]
            assert t.is_finished == (1 if retry else 2)
        check(
            "批量中断" + ("后重试" if retry else "后结算"),
            not left and counts == ([2, 2, 0, 2] if retry else [0, 0, 0, 0]),
            中断后暂存与节点数=[[n, len(json.loads(s))] for n, s in left],
            正式结果及已发布暂存及说明及关联数=counts,
        )
    with isolated():
        t = task("书店")
        submit(t, book("甲", 1, True))
        settle(t)
        stage = TaskResultStage.objects.get()
        before = stage.chain_json
        writer = ChainWriter(t.pk, None)
        writer.staged = True
        try:
            writer.append(stage.pk, [("note", "新说明", "book.txt", 1)])
        except RuntimeError:
            pass
        else:
            raise AssertionError("已发布暂存补写没有明确拒绝")
        stage.refresh_from_db()
        check(
            "已发布暂存不可变",
            stage.chain_json == before,
            发布前=json.loads(before)[0]["node_name"],
            发布后=json.loads(stage.chain_json)[0]["node_name"],
            正式值=TaintChain.objects.get().node_name,
        )


def test_R11_R12_chain():
    with isolated():
        t = task("书店", 1)
        r = add(t)
        x, y = ChainWriter(t.pk, lambda *x: ""), ChainWriter(t.pk, lambda *x: "")
        for w, name in [(x, "甲"), (y, "乙"), (x, "丙")]:
            w.append(r.pk, [("note", name, "页", 1)])
        rows = list(
            TaintChain.objects.order_by("id").values_list("chain_index", "step_order", "node_name")
        )
        check("独立写入器串行续写", len(set((x, y) for x, y, _ in rows)) == 3, 三次写入=rows)
    with isolated():
        a = task("书店", 1)
        b = task("书店", 1)
        r = add(b)
        before = len(task_rows(a))
        writer = ChainWriter(a.pk, lambda *x: "")
        writer.append(r.pk, [("note", "关联", "页", 1)])
        check(
            "无本次回执不得借关联认领历史",
            before == len(task_rows(a)),
            原任务行数=before,
            写链后任务行数=len(task_rows(a)),
            写链后说明=[o["result_type"] for o in task_rows(a)],
        )


def test_R19_R22_review():
    for viewname in ["界面", "接口"]:
        for crossed in [False, True]:
            with isolated():
                t = task("图书凭证", 1)
                r = add(t)
                if not crossed:
                    verify(r, "fp")

                calls = []

                def save(execute, sql, params, many, context):
                    if (
                        sql.upper().startswith("UPDATE")
                        and ScanResultTask._meta.db_table in sql
                        and crossed
                        and not calls
                    ):
                        calls.append(1)
                        result = verify(r, "fp")
                        assert result["code"] == 200 and status(r)["current"] == "fp"
                    return execute(sql, params, many, context)

                with connection.execute_wrapper(save):
                    if viewname == "界面":
                        res = ScanResultDelInterfaceView.get(req(), r.pk)
                    else:
                        with patch("web.index.controller.API_TOKEN", "local-test"):
                            res = TaskResultDetailDelApiView.get(req(apitoken="local-test"), r.pk)
                s = status(r)
                check(
                    "停用-" + viewname + ("读取后复核" if crossed else "读取前复核"),
                    not r.is_active and s["current"] == s["ledger"] == "fp",
                    停用返回=json.loads(res.content).get("code"),
                    活跃=r.is_active,
                    已插入交错=bool(calls),
                    当前及事件=s,
                )


def test_R23_R24_slots():
    for capacity in [1, 2]:
        with isolated():
            a, b, c = [task("任务" + i, 3) for i in "甲乙丙"]
            assert life.claim_task(a.pk, max_concurrency=2).ok
            assert life.claim_task(b.pk, max_concurrency=2).ok
            assert life.cancel_task(a.pk, signal_pid=False).ok
            before = list(ScanSlot.objects.order_by("slot").values_list("slot", "task_id"))
            reply = life.claim_task(c.pk, max_concurrency=capacity)
            running = ScanTask.objects.filter(is_finished=2).count()
            check(
                "槽位上限二变" + str(capacity),
                running <= capacity and reply.ok == (capacity == 2),
                原有槽位=before,
                申请后槽位=list(ScanSlot.objects.order_by("slot").values_list("slot", "task_id")),
                返回=reply.outcome,
                运行任务=running,
            )


def test_R25_R28_projection():
    def declare(number, version, ext):
        item = "执行" + str(number)
        t = task("书目", 3)
        ScanTask.objects.filter(pk=t.pk).update(created_at=timezone.now() - timedelta(days=5 - number))
        assert life.start_task(t.pk, execution_attempt=item).ok
        t.refresh_from_db()
        cur = m.set_active_execution_task(t.pk)
        m.set_execution_attempt(t.pk, item)
        try:
            assert m.update_and_new_project_vendor(t.project_id, "图书组件", version, "txt", "书签", ext)
            assert life.settle_success(t.pk, item).ok
        finally:
            m.clear_execution_attempt(t.pk)
            m.reset_active_execution_task(cur)
        return t

    for variant in ("正常", "扩展变化", "新版未知", "无来源迟到"):
        with isolated():
            a = declare(1, "1", "初版")
            b = declare(
                2,
                "unknown" if variant == "新版未知" else "2",
                "新版" if variant == "扩展变化" else "初版",
            )
            if variant == "无来源迟到":
                m.update_and_new_project_vendor(a.project_id, "图书组件", "0", "txt", "书签", "手动")
            v = m.ProjectVendors.objects.get()
            src = m.TaskVendorSnapshot.objects.get(task_id=v.published_task_id)
            check(
                "组件来源-" + variant,
                v.published_task_id == b.pk and v.version == src.version and v.ext == src.ext,
                当前=[v.published_task_id, v.version, v.ext],
                所指快照=[src.task_id, src.version, src.ext],
                全部快照=list(
                    m.TaskVendorSnapshot.objects.order_by("task_id").values_list(
                        "task_id", "version", "ext"
                    )
                ),
            )


def test_R29_vendor_key():
    with isolated():
        t = task("组件身份", 1)
        for name, language, src, version in [
            ("书单", "txt", "清单,txt,封面", "1"),
            ("书单,txt,清单", "txt", "封面", "2"),
        ]:
            m.update_and_new_project_vendor(t.project_id, name, version, language, src)
        rows = list(m.ProjectVendors.objects.values_list("name", "language", "source", "version"))
        check("组件身份分隔符", len(rows) == 2, 实际=rows)


def test_R13_R15_scope():
    def read_set(items):
        manifest = items["manifest.json"]
        return dict(
            完整=manifest["complete"],
            范围异常=manifest["scope_issues"],
            任务=manifest["scan_ids"],
            说明归属=[r["task_id"] for r in items["db/analyses.json"]],
            自动归属=[r["task_id"] for r in items["db/ai_triages.json"]],
            函数归属=[[r["scan_task_id"], r["project_id"]] for r in items["db/newevilfuncs.json"]],
            节点数=manifest["taint_chain_rows"],
        )

    for label in ["正常", "旧任务改属", "历史归属冲突"]:
        with isolated():
            a = task("第一书店", 1)
            p = a.project_id
            b = task("第一书店", 1)
            c = task("第二书店", 1)
            ScanTask.objects.filter(pk=a.pk).update(created_at=timezone.now() - timedelta(hours=4))
            r = add(a, "早期说明")
            m.NewEvilFunc.objects.create(scan_task_id=a.pk, func_name="读书", project_id=p, svid=9000)
            ResultAiTriage.objects.create(
                task_id=a.pk, result_id=r.pk, ai_verdict="fp", source_task_id=a.pk
            )
            assert add(b, "新版说明").pk == r.pk
            if label == "旧任务改属":
                a.project_id = c.project_id
                a.save(update_fields=["project_id"])
                a.refresh_from_db()
            if label == "历史归属冲突":
                ScanTask.objects.filter(pk=a.pk).update(project_id=c.project_id)
            with CaptureQueriesContext(connection) as queries:
                one = read_set(archive_data(pack(b, label + "主包")))
                two = read_set(archive_data(pack(c, label + "旁包")))

            def enclosed(info, pid):
                ids = set(info["任务"])
                return set(info["说明归属"] + info["自动归属"]) <= ids and all(
                    tid in ids and pj in [0, pid] for tid, pj in info["函数归属"]
                )

            check(
                "归档闭合-" + label,
                enclosed(one, p) and enclosed(two, c.project_id) and not writes(queries),
                甲=one,
                乙=two,
                业务写=writes(queries),
            )


def test_R16_R18_archive():
    with isolated():
        t = task("材料一致性", 1)
        add(t)
        folder = d / "工作区" / str(t.pk)
        folder.mkdir(parents=True, exist_ok=True)
        file = folder / "book.txt"
        real = ie._add_workspace
        for change in [False, True]:
            file.write_bytes(b"one")
            changed = []

            def swap(tar, path, name, item):
                saved = real(tar, path, name, item)
                if change and Path(path).samefile(file) and not changed:
                    file.write_bytes(b"two")
                    changed.append(1)
                return saved

            with patch.object(ie, "_add_workspace", side_effect=swap):
                out = pack(t, "替换" + str(change))
            with tarfile.open(out, "r:gz") as tar:
                manifest = json.load(tar.extractfile("manifest.json"))
                rec = manifest["workspace_files"][0]
                content = tar.extractfile(f"workspace/{t.pk}/book.txt").read()
                ok = hashlib.sha256(content).hexdigest() == rec["sha256"]
            check(
                "清单对照-" + str(change),
                len(changed) == int(change) and ok and rec["size"] == len(content),
                导出自报完整=manifest["complete"],
                长度相同=rec["size"] == len(content),
                清单摘要匹配=ok,
                变化次数=len(changed),
            )
    with isolated():
        t = task("同秒任务", 1)
        add(t)

        class Clock(datetime):
            @classmethod
            def utcnow(cls):
                return cls(2026, 12, 23, 10, 0, 0)

        # 为了不覆盖，将两个输出分别保存在不同目录。
        with patch.object(ie, "datetime", Clock):
            p1 = pack(t, "同秒一")
            m.check_update_or_new_scanresult(t.pk, "9000", "php", "新页:2", "第二条", "补录")
            p2 = pack(t, "同秒二")
        sizes2 = [archive_data(p)["manifest.json"]["result_count"] for p in [p1, p2]]
        check(
            "同秒命名冲突",
            Path(p1).name != Path(p2).name,
            目录隔离=True,
            文件名=[Path(p).name for p in (p1, p2)],
            结果数=sizes2,
        )


def test_R35_R36_dispatch():
    for capacity in (1, 2):
        with isolated():
            first, still, queued = [task(i, 3) for i in ["第一册", "第二册", "第三册"]]
            assert life.claim_task(first.id, max_concurrency=2).ok
            assert life.claim_task(still.id, max_concurrency=2).ok
            assert life.cancel_task(first.id, signal_pid=False).ok
            with (
                patch.object(sd, "cleanup_packages"),
                patch.object(sd, "_reap_dead_processes"),
                patch.object(sd, "_check_target_too_large", return_value=None),
                patch.object(sd, "_build_scan_cmd", return_value=["合成空任务"]),
                patch.object(sd.settings, "WEB_SCAN_MAX_CONCURRENCY", capacity, create=True),
                patch.object(sd.subprocess, "Popen", return_value=Mock(pid=123456789)) as start,
            ):
                count = sd.try_dispatch()
            n = ScanTask.objects.filter(is_finished=2).count()
            check(
                "调度全流程-" + str(capacity),
                n <= capacity and count == int(capacity == 2),
                上限=capacity,
                模拟启动次数=start.call_count,
                运行计数=n,
                槽位=list(ScanSlot.objects.order_by("slot").values_list("slot", "task_id")),
            )


def test_R37_R38_delivery():
    for fail in (False, True):
        with isolated():
            t = task("书籍", 1)
            add(t)
            dest = "打包中断" if fail else "完整包"
            old = ie._add_to_tar

            def hook(tar, data, name):
                if fail and name == "db/results.json":
                    raise OSError("模拟写入失败")
                return old(tar, data, name)

            err = None
            try:
                with patch.object(ie, "_add_to_tar", side_effect=hook):
                    pack(t, dest)
            except OSError as exc:
                err = str(exc)
            files = [p for p in (d / dest).glob("kunlun-export-*.tar.gz")]
            readable = False
            if files:
                try:
                    readable = bool(archive_data(files[0])["manifest.json"]["complete"])
                except (tarfile.ReadError, EOFError, KeyError):
                    pass
            check(
                "打包全流程-" + dest,
                len(files) == int(not fail) and bool(err) == fail and readable != fail,
                捕获错误=err,
                正式文件数=len(files),
                可读且标为完整=readable,
            )


def test_H01_assignment():
    with isolated():
        t = task("合订本", 1)
        r = add(t)
        b = task("第二书库", 1)
        old = [t.project_id, t.task_name]
        t.task_name = "不要部分保存"
        t.project_id = b.project_id
        t.save(update_fields=["is_finished", "task_name", "project_id"])
        t.refresh_from_db()
        new = [t.project_id, t.task_name]
        ids = [i["id"] for i in task_rows(t)]
        check("H01", old == new and ids == [r.pk], 触发=True, 改前=old, 改后=new, 可见=ids)


def test_H02_context():
    with isolated():
        t = task("合成中断")
        seen = []

        def context(file, line):
            seen.append(line)
            if len(seen) == 3:
                raise RuntimeError("第三条读取中断")
            return "页"

        try:
            persist_results(
                t.pk,
                "demo",
                [book("书目" + str(i), i, True) for i in range(1, 4)],
                ChainWriter(t.pk, context),
            )
            raise AssertionError("未命中预定故障")
        except RuntimeError as e:
            assert str(e) == "第三条读取中断"
        rows = [len(json.loads(s.chain_json)) for s in TaskResultStage.objects.filter(task_id=t.pk)]
        check(
            "H02",
            not rows and life.settle_success(t.pk).outcome == "batch_pending",
            触发=len(seen) == 3,
            中断后每条暂存节点数=rows,
        )


def test_H03_review():
    t = task("独立复核", 1)
    r = add(t)
    seen = []

    def review_other():
        db = connections["default"]
        db.ensure_connection()
        try:
            assert db.connection is not parent_conn and db.get_autocommit()
            assert Path(db.settings_dict["NAME"]).samefile(d / "隔离验收.sqlite3")
            return verify(ScanResultTask.objects.get(pk=r.pk), "tp")["code"]
        finally:
            db.close()

    parent_conn = connection.connection

    def before_update(execute, sql, params, many, context):
        if not seen and sql.upper().startswith("UPDATE") and ScanResultTask._meta.db_table in sql:
            with ThreadPoolExecutor(max_workers=1) as pool:
                seen.append(pool.submit(review_other).result(timeout=20))
        return execute(sql, params, many, context)

    with connection.execute_wrapper(before_update), patch("web.index.controller.API_TOKEN", "local-test"):
        res = TaskResultDetailDelApiView.get(req(apitoken="local-test"), r.pk)
    out = status(r)
    code = json.loads(res.content)["code"]
    check(
        "H03",
        not r.is_active
        and code == 200
        and out["current"] == out["ledger"] == "tp"
        and out["events"] == ["tp"],
        触发=seen == [200],
        复核提交=seen,
        停用=code,
        状态=out,
        活跃=r.is_active,
    )


def test_H04_chain():
    with isolated():
        t = task("多步", 1)
        r = add(t)
        x, y = [ChainWriter(t.pk, lambda *args: "") for i in range(2)]
        for w, name in zip([x, y, x, y], "甲乙丙丁"):
            w.append(r.pk, [("note", name + str(n), "页", 1) for n in range(2)])
        steps = list(
            TaintChain.objects.filter(scan_task=t.pk, vul_result=r.pk)
            .order_by("pk")
            .values_list("chain_index", "step_order", "node_name")
        )
        check(
            "H04",
            steps == [(i, n, name + str(n)) for i, name in enumerate("甲乙丙丁") for n in range(2)],
            触发=len(steps) == 8,
            步号与内容=steps,
        )


def test_H05_scope():
    with isolated():
        t = task("甲一", 1)
        b = task("乙一", 1)
        r = add(t)
        ResultAiTriage.objects.create(
            task_id=t.pk, result_id=r.pk, ai_verdict="fp", source_task_id=b.pk, inherited=True
        )
        packet = archive_data(pack(t, "来源范围"))
        meta = packet["manifest.json"]
        src = [v["source_task_id"] for v in packet["db/ai_triages.json"]]
        check(
            "H05",
            not meta["complete"] and bool(meta["scope_issues"]) and b.pk not in src,
            触发=b.pk not in meta["scan_ids"],
            任务=meta["scan_ids"],
            来源=src,
            完整=meta["complete"],
            问题=meta["scope_issues"],
        )


def test_H06_archive():
    with isolated():
        t = task("后半包", 1)
        add(t)
        saved = ie._add_to_tar
        entries = []

        def after_member(tar, payload, name):
            saved(tar, payload, name)
            entries.append(name)
            if name == "db/verdict_events.json":
                raise OSError("末段写入异常")

        try:
            with patch.object(ie, "_add_to_tar", side_effect=after_member):
                pack(t, "末段中断")
            raise AssertionError("错误被吞掉")
        except OSError as e:
            assert str(e) == "末段写入异常"
        files = list((d / "末段中断").glob("kunlun-export-*.tar.gz"))
        check(
            "H06",
            len(files) == 0,
            触发="db/verdict_events.json" in entries,
            写过=entries,
            正式文件数=len(files),
        )


def test_H07_snapshot():
    with isolated():
        for n in [1, 2]:
            t = task("扩展清空", 3)
            ScanTask.objects.filter(pk=t.pk).update(created_at=timezone.now() - timedelta(days=3 - n))
            attempt = "记录" + str(n)
            assert life.start_task(t.pk, execution_attempt=attempt).ok
            t.refresh_from_db()
            cur = m.set_active_execution_task(t.pk)
            m.set_execution_attempt(t.pk, attempt)
            try:
                assert m.update_and_new_project_vendor(
                    t.project_id, "编目", str(n), "txt", "页", "早期" if n == 1 else None
                )
                assert life.settle_success(t.pk, attempt).ok
            finally:
                m.clear_execution_attempt(t.pk)
                m.reset_active_execution_task(cur)
        snap = m.TaskVendorSnapshot.objects.get(task_id=t.pk)
        item = m.ProjectVendors.objects.get(project_id=t.project_id)
        fields = [item.published_task_id, item.version, item.ext]
        target = [snap.task_id, snap.version, snap.ext]
        check(
            "H07",
            fields == target,
            触发=snap.version == "2" and snap.ext is None,
            当前=fields,
            快照=target,
        )


def test_H08_identity():
    with isolated():
        t = task("字段分界", 1)
        a, b = ("书单", "清单,txt,封面"), ("书单,txt,清单", "封面")
        for (name, source), number in [(b, "2"), (a, "1"), (b, "3"), (a, "4")]:
            m.update_and_new_project_vendor(t.project_id, name, number, "txt", source)
        got = list(
            m.ProjectVendors.objects.filter(project_id=t.project_id).values_list(
                "name", "source", "version"
            )
        )
        check("H08", sorted(got) == sorted([(*a, "4"), (*b, "3")]), 触发=True, 结果=got)


def test_H09_capacity():
    with isolated():
        ts = [task("容量" + str(i), 3) for i in range(4)]
        for item in ts[:3]:
            assert life.claim_task(item.pk, max_concurrency=3).ok
        assert life.cancel_task(ts[0].pk, signal_pid=False).ok

        def slots():
            return list(
                ScanSlot.objects.exclude(task_id=None).order_by("slot").values_list("slot", "task_id")
            )

        before = slots()
        res = life.claim_task(ts[3].pk, max_concurrency=2)
        ts[3].refresh_from_db()
        after = slots()
        check(
            "H09",
            not res.ok and before == after and ts[3].is_finished == 3,
            触发=before == [(1, ts[1].pk), (2, ts[2].pk)],
            原槽位=before,
            后槽位=after,
            申请结果=res.outcome,
        )


def test_R30_R31_review():
    for kind in ["界面", "接口"]:
        t = task("判定并发" + kind, 1)
        r = add(t)

        results = []

        def interleave(execute, sql, params, many, context):
            if sql.upper().startswith("UPDATE") and ScanResultTask._meta.db_table in sql and not results:
                results.append(other(lambda: verify(ScanResultTask.objects.get(pk=r.pk), "fp")["code"]))
                assert status(r)["current"] == "fp"
            return execute(sql, params, many, context)

        with connection.execute_wrapper(interleave):
            if kind == "界面":
                resp = ScanResultDelInterfaceView.get(req(), r.pk)
            else:
                with patch("web.index.controller.API_TOKEN", "local-test"):
                    resp = TaskResultDetailDelApiView.get(req(apitoken="local-test"), r.pk)
        current = status(r)
        check(
            kind + "停用双连接",
            current["current"] == current["ledger"] == "fp",
            独立复核返回=results,
            停用返回=json.loads(resp.content)["code"],
            当前及事件=current,
            活跃=r.is_active,
        )


def test_R32_R33_publish():
    for mode in ["顺序对照", "写链前结算"]:
        t = task("关联" + mode)
        w = ChainWriter(t.pk, None)
        append = w.append

        def complete():
            z = ScanTask.objects.get(pk=t.pk)
            settle(z)
            return z.is_finished

        def step(num, chain):
            if mode == "写链前结算":
                assert other(complete) == 2
            append(num, chain)

        with patch.object(w, "append", side_effect=step):
            persist_results(t.pk, "demo", [book("甲", 1, True)], w)
        assert other(complete) == 1
        t.refresh_from_db()
        stage = TaskResultStage.objects.get(task_id=t.pk)
        n = TaintChain.objects.filter(scan_task=t.pk).count()
        check(
            "双连接-" + mode,
            n == 1 and stage.published and len(task_rows(t)) == 1,
            任务状态=t.is_finished,
            暂存已发布=stage.published,
            暂存节点=len(json.loads(stage.chain_json)),
            正式节点=n,
            可见结果=len(task_rows(t)),
        )


def test_R34_rollback():
    t = task("回滚后重试", 1)
    r = add(t)
    w = ChainWriter(t.pk, lambda *x: "")
    try:
        with transaction.atomic():
            w.append(r.pk, [("note", "准备", "页", 1)])
            raise RuntimeError("应用侧中止")
    except RuntimeError:
        pass
    w.append(r.pk, [("note", "重试", "页", 1)])
    indexes = list(TaintChain.objects.filter(scan_task=t.pk).values_list("chain_index", flat=True))
    check("外层回滚后原写入器重试", indexes == [0], 实际组号=indexes)


def test_X01_assignment():
    def history(out, kind):
        t = task("单证" + kind, 4)
        a = task("单证" + kind, 1)
        b = task("旁系" + kind, 1)
        r = add(a)
        if kind == "快照":
            m.TaskVendorSnapshot.objects.create(
                task_id=t.pk, project_id=t.project_id, name="样本", language="txt"
            )
        if kind == "映射":
            m.ImportTaskMap.objects.create(
                task_id=t.pk, project_id=t.project_id, source_run_key="甲" + kind
            )
        if kind == "说明":
            ResultAnalysis.objects.create(task_id=t.pk, result=r, analysis="旧页", is_unconfirm=False)
        if kind == "链":
            TaintChain.objects.create(
                scan_task=t.pk, vul_result=r.pk, node_label="注释", node_name="记录"
            )
        if kind == "函数":
            m.NewEvilFunc.objects.create(
                scan_task_id=t.pk, func_name="章节", project_id=t.project_id, svid=9000
            )
        if kind == "自动来源":
            ResultAiTriage.objects.create(
                task_id=a.pk, result_id=r.pk, ai_verdict="fp", source_task_id=t.pk, inherited=True
            )
        if kind == "声明":
            ScanTask.objects.filter(pk=t.pk).update(vendor_declarations='[{"name":"旧声明"}]')
        if kind == "已发组件":
            m.ProjectVendors.objects.create(
                name="目录", language="txt", project_id=t.project_id, published_task_id=t.pk
            )
        if kind == "仅停用":
            ScanResultTask.objects.filter(pk=r.pk).update(scan_task_id=t.pk, is_active=False)

        def info():
            return [t.project_id, t.task_name, [x["id"] for x in task_rows(t)]]

        old = info()
        t.project_id = b.project_id
        t.task_name = "混合改名"
        out["返回"] = response(
            lambda: t.save(False, False, None, ["task_name", "is_finished", "project_id"])
        )
        t.refresh_from_db()
        now = info()
        out.update(原始=old, 更新=now)
        t.task_name = "仅改名"
        t.save(update_fields=["task_name"])
        t.refresh_from_db()
        return old == now and t.task_name == "仅改名" and t.project_id == a.project_id

    for kind in ["快照", "映射", "说明", "链", "函数", "自动来源", "声明", "已发组件", "仅停用"]:
        observe("X01.孤立证据." + kind, lambda out: history(out, kind))

    def binding(out):
        t = task("唯一补号", 4, path="C:/样本/独立书库")
        expected = t.project_id
        ScanTask.objects.filter(pk=t.pk).update(project_id=0)
        chosen = m.get_and_check_scantask_project_id(t.pk)
        t.refresh_from_db()
        out.update(原号=expected, 返回=chosen, 落库=t.project_id)
        return expected == chosen == t.project_id

    observe("X01.已知唯一项目缺号补绑定", binding)

    def late(out):
        t = task("任务发布交接")
        b = task("后来的项目", 1)
        submit(t, book("初始", 1, True))
        old = t.project_id
        original = t.task_name
        ret = other(lambda: life.settle_success(t.pk).outcome)
        t.project_id = b.project_id
        t.task_name = "混合晚到"
        t.is_finished = 1
        result = response(lambda: t.save(update_fields=["project_id", "task_name", "is_finished"]))
        fresh()
        t.refresh_from_db()
        rec = task_rows(t)
        out.update(
            结算=ret,
            旧对象保存=result,
            项目=[old, t.project_id],
            名称=t.task_name,
            可见=[r["id"] for r in rec],
        )
        return (
            t.project_id == old
            and t.is_finished == 1
            and len(rec) == 1
            and rec[0]["scan_project_id"] == old
            and t.task_name == original
        )

    observe("X01.旧对象在另一连接发布后写入", late)


def test_X03_review():
    def disable(which, r):
        with patch("web.index.controller.API_TOKEN", "local-test"):
            res = (
                ScanResultDelInterfaceView.get(req(), r.pk)
                if which == "界面"
                else TaskResultDetailDelApiView.get(req(apitoken="local-test"), r.pk)
            )
        return json.loads(res.content)["code"]

    def info(r):
        s = status(r)
        return dict(
            **s, 人=r.verified_by, 时间=str(r.verified_at), 备注=r.verification_notes, 确认=r.is_unconfirm
        )

    def review(out, which, mode, verdict):
        name = which + mode + verdict
        t = task(name, 1)
        r = add(t)
        u = task(name, 1)
        details = []
        sqls = []

        def action():
            if mode == "换主":
                return ScanResultTask.objects.filter(pk=r.pk).update(scan_task_id=u.pk)
            return verify(ScanResultTask.objects.get(pk=r.pk), verdict)["code"]

        def on_sql(execute, sql, params, many, context):
            if sql.lstrip().upper().startswith("UPDATE") and ScanResultTask._meta.db_table in sql:
                sqls.append(sql.split(" WHERE ")[0])
                if mode != "先停" and not details:
                    stamp = other(action)
                    details.append([stamp, other(lambda: info(ScanResultTask.objects.get(pk=r.pk)))])
            return execute(sql, params, many, context)

        with connection.execute_wrapper(on_sql):
            rc = disable(which, r)
        if mode == "先停":
            details.append([other(action)])
        fresh()
        seen = info(r)
        again = None if mode == "换主" else disable(which, r)
        again_state = info(r)
        out.update(观测=details, 响应=rc, 主行=seen, 活跃=r.is_active, 写列=sqls, 再次=again)
        if (
            not details
            or not sqls
            or seen != again_state
            or any("verification_" in s or "verified_" in s for s in sqls)
        ):
            return False
        if mode == "换主":
            return r.scan_task_id == u.pk and r.is_active and rc != 200 and not seen["events"]
        if mode == "先停":
            return rc == 200 and not r.is_active and not seen["events"] and not seen["current"]
        return (
            rc == 200
            and not r.is_active
            and details[0][0] == 200
            and details[0][1] == seen
            and seen["current"] == seen["ledger"] == verdict
            and seen["events"] == [verdict]
        )

    for which in ["界面", "接口"]:
        for mode in ["先停", "先复核", "换主"]:
            for val in ["fp", "tp"] if mode != "换主" else ["无"]:
                observe("X03." + which + mode + val, lambda out: review(out, which, mode, val))


def test_X04_chain():
    def shared(out):
        t = task("并发分组", 1)
        r = add(t)

        def append(text):
            w = ChainWriter(t.pk, lambda *args: "")
            w.append(r.pk, [("note", text + str(i), "a", i + 1) for i in range(3)])
            return text

        out["提交"] = together(lambda: append("蓝"), lambda: append("绿"))
        fresh()
        steps = list(
            TaintChain.objects.filter(scan_task=t.pk, vul_result=r.pk)
            .order_by("chain_index", "step_order")
            .values_list("chain_index", "step_order", "node_name")
        )
        out["内容"] = steps
        return (
            [s[:2] for s in steps] == [(i, j) for i in range(2) for j in range(3)]
            and sorted([k[2] for k in steps]) == sorted([p + str(i) for i in range(3) for p in "蓝绿"])
            and len(set(v[2][0] for v in steps[:3])) == 1
        )

    observe("X04.两个写者各三步", shared)

    def legacy(out):
        a = task("旧记录", 1)
        b = task("旧记录", 1)
        r = add(b)
        for value in ("历史红", "历史蓝"):
            TaintChain.objects.create(
                scan_task=a.pk,
                vul_result=r.pk,
                node_label="note",
                node_name=value,
                step_order=1,
                chain_index=4,
            )
        c = task_rows(a)
        item = SimpleNamespace(scan_task_id=a.pk, id=r.pk)
        nodes = chain_map([item])[a.pk, r.pk]
        result = response(
            lambda: ChainWriter(a.pk, lambda *args: "").append(r.pk, [("note", "不应写入", "页", 2)])
        )
        fresh()
        saved = list(
            TaintChain.objects.filter(scan_task=a.pk, vul_result=r.pk)
            .order_by("id")
            .values_list("node_name", flat=True)
        )
        count = task_result_counts([a.pk])
        out.update(可见=len(c), 节点=nodes, 返回=result, 写后=saved, 计数=count)
        return (
            len(c) == 1
            and c[0]["id"] == r.pk
            and len(nodes) == 2
            and all(i["conflict"] for i in nodes)
            and saved == ["历史红", "历史蓝"]
            and count.get(a.pk) == (1, 0)
        )

    observe("X04.已有冲突可见但不赋予写权", legacy)


def test_X02_batch():
    from core import vendors

    def ledger(t):
        t.refresh_from_db()
        return [
            t.is_finished,
            TaskResultStage.objects.filter(task_id=t.pk).count(),
            TaskResultStage.objects.filter(task_id=t.pk, published=True).count(),
            ScanResultTask.objects.filter(scan_task_id=t.pk).count(),
            TaintChain.objects.filter(scan_task=t.pk).count(),
            ResultAnalysis.objects.filter(task_id=t.pk).count(),
        ]

    def run(t, source, values, context=None, key="图书一"):
        if source == "vendor":

            class Issue:
                def __init__(self, n):
                    self.id = n
                    self.affected_versions = "1"
                    self.reference = "书编号" + str(n)
                    self.title = "书名" + str(n)

                @property
                def description(self):
                    return context("页", self.id) if context else "合成"

            with patch.object(vendors, "get_vendor_vul_by_name", return_value=[Issue(i) for i in values]):
                return vendors.check_and_save_result(t.pk, "txt", "目录", "1", batch_key=key)
        rows = [book("标题" + str(n), n, True) for n in values]
        return persist_results(
            t.pk, "demo", rows, ChainWriter(t.pk, context), producer=source, batch_key=key
        )

    def fault(out, source, n):
        t = task("断点" + source + str(n))
        calls = []

        def cut(*args):
            calls.append(args)
            if len(calls) == n:
                raise RuntimeError("模拟输入失败")
            return "合成"

        try:
            run(t, source, [1, 2, 3], cut)
        except RuntimeError as e:
            assert str(e) == "模拟输入失败"
        out.update(触发=calls, 中断后=ledger(t))
        out["提前结算"] = other(lambda: life.settle_success(t.pk).outcome)
        out["提前结算后"] = ledger(t)
        if out["提前结算后"] != [2, 0, 0, 0, 0, 0]:
            return False
        run(t, source, [1, 2, 3])
        assert life.settle_success(t.pk).ok
        out["结算"] = ledger(t)
        run(t, source, [1, 2, 3])
        out["重放"] = ledger(t)
        return (
            len(calls) == n
            and out["中断后"] == [2, 0, 0, 0, 0, 0]
            and out["提前结算"] == "batch_pending"
            and out["结算"] == out["重放"] == [1, 3, 3, 3, 3, 0]
        )

    def publish(out, source):
        t = task("发布" + source)
        run(t, source, [1, 2, 3])

        def stop(execute, sql, params, many, context):
            if sql.startswith("INSERT") and TaintChain._meta.db_table in sql:
                raise RuntimeError("写关联中断")
            return execute(sql, params, many, context)

        with connection.execute_wrapper(stop):
            try:
                life.settle_success(t.pk)
            except RuntimeError as e:
                out["故障"] = str(e)
        fresh()
        out["回滚"] = ledger(t)
        out["重试"] = life.settle_success(t.pk).outcome
        out["最后"] = ledger(t)
        return (
            out.get("故障") == "写关联中断"
            and out["回滚"] == [2, 3, 0, 0, 0, 0]
            and out["最后"] == [1, 3, 3, 3, 3, 0]
        )

    def identity(out, source):
        t = task("身份" + source)
        run(t, source, [1])
        run(t, source, [1])
        out["同键"] = ledger(t)
        out["同键异值"] = response(lambda: run(t, source, [2]))
        out["冲突后"] = ledger(t)
        run(t, source, [1], key="图书二")
        out["异键"] = ledger(t)
        settle(t)
        out["全部"] = ledger(t)
        return (
            out["同键异值"].startswith("RuntimeError/")
            and out["同键"] == out["冲突后"] == [2, 1, 0, 0, 0, 0]
            and out["异键"] == [2, 2, 0, 0, 0, 0]
            and out["全部"][:5] == [1, 2, 2, 1, 2]
        )

    def cancel(out, source):
        t = task("取消" + source, 3)
        assert life.claim_task(t.pk, max_concurrency=1).ok
        run(t, source, [1])
        assert life.cancel_task(t.pk, signal_pid=False).ok
        old = ledger(t)
        out["迟到"] = response(lambda: run(t, source, [2], key="迟到"))
        out["结算"] = life.settle_success(t.pk).outcome
        out["后"] = ledger(t)
        return out["后"] == old and old[0] == 0 and old[2:] == [0, 0, 0, 0]

    def pending(out, source):
        t = task("交错" + source)

        def step(*args):
            if "结算" not in out:
                out["结算"] = other(lambda: life.settle_success(t.pk).outcome)
                out["准备中"] = ledger(t)
            return "合成"

        run(t, source, [1, 2], step)
        out["最后"] = life.settle_success(t.pk).outcome
        out["完成"] = ledger(t)
        return (
            out.get("结算") == "batch_pending"
            and out["准备中"] == [2, 0, 0, 0, 0, 0]
            and out["完成"] == [1, 2, 2, 2, 2, 0]
        )

    for entry in ("ordinary", "replay", "vendor"):
        for stop in (1, 2, 3):
            observe("X02." + entry + "第" + str(stop) + "项中断", lambda out: fault(out, entry, stop))
        for call, name in (
            (publish, "发布回滚"),
            (identity, "重试身份"),
            (cancel, "取消迟到"),
            (pending, "准备时外部结算"),
        ):
            observe("X02." + entry + name, lambda out: call(out, entry))

    def zero(out):
        t = task("正常空任务")
        run(t, "ordinary", [])
        out["结果"] = life.settle_success(t.pk).outcome
        out["库"] = ledger(t)
        return out["库"] == [1, 0, 0, 0, 0, 0]

    observe("X02.明确空批", zero)

    def before_prepare(out):
        t = task("读取前")
        with patch("web.result_occurrences._source_lines", side_effect=OSError("来源读取中断")):
            try:
                run(t, "ordinary", [1, 2])
            except OSError as e:
                out["出错"] = str(e)
        out["随后结算"] = life.settle_success(t.pk).outcome
        out["库"] = ledger(t)
        return (
            out.get("出错") == "来源读取中断"
            and out["随后结算"] == "batch_pending"
            and out["库"] == [2, 0, 0, 0, 0, 0]
        )

    observe("X02.读取来源时中断", before_prepare)


def test_X05_scope():
    def dirty(out):
        a = task("甲独立", 1)
        b = task("乙独立", 1)
        r = add(a)
        verify(r, "tp")
        ResultAnalysis.objects.create(result=r, task_id=b.pk, analysis="越界说明", is_unconfirm=False)
        ResultAiTriage.objects.create(
            result_id=r.pk, task_id=a.pk, source_task_id=b.pk, ai_verdict="tp", inherited=True
        )
        ScanResultTask.objects.filter(pk=r.pk).update(
            ai_verdict="tp", ai_source_task_id=b.pk, ai_inherited=True
        )
        m.NewEvilFunc.objects.create(
            scan_task_id=a.pk, project_id=b.project_id, func_name="归属矛盾", svid=9000
        )
        m.TaskVendorSnapshot.objects.create(
            project_id=b.project_id, task_id=a.pk, name="排版", language="txt"
        )
        with CaptureQueriesContext(connection) as cap:
            x = pack(a, "甲独立")
            y = pack(b, "乙独立")
        left, right = inspect_pack(x), inspect_pack(y)
        payload = archive_data(x)
        out.update(
            甲=left,
            乙=right,
            写入=writes(cap),
            人工事件=len(payload["db/verdict_events.json"]),
            主行自动来源=payload["db/results.json"][0].get("ai_source_task_id"),
        )
        return (
            not writes(cap)
            and all(not i["异常"] and not i["完整"] and i["问题"] for i in (left, right))
            and not payload["db/ai_triages.json"]
            and not payload["db/analyses.json"]
            and not payload["db/results.json"][0].get("ai_verdict")
            and len(payload["db/verdict_events.json"]) == 1
        )

    observe("X05.双向旧冲突及主行回填", dirty)

    def corrupt(out):
        a = task("来源矛盾", 1)
        r = add(a)
        ResultAiTriage.objects.create(result_id=r.pk, task_id=a.pk, source_task_id=a.pk, ai_verdict="tp")
        packet = pack(a, "正本")
        other_archive = d / "合成来源冲突.tar.gz"
        with tarfile.open(packet, "r:gz") as prev, tarfile.open(other_archive, "x:gz") as nxt:
            for member in prev:
                if not member.isfile():
                    continue
                content = prev.extractfile(member).read()
                if member.name == "db/ai_triages.json":
                    values = json.loads(content)
                    values[0]["source_task_id"] = 99988877
                    content = json.dumps(values).encode()
                    member.size = len(content)
                nxt.addfile(member, io.BytesIO(content))
        begin = sizes()
        with CaptureQueriesContext(connection) as cap:
            pre = response(lambda: ie.preview_import_project(str(other_archive), force=True))
            apply = response(lambda: take(str(other_archive), force=True))
        out.update(预览=pre[:220], 执行=apply[:220], 写入=writes(cap)[:20], 开始=begin, 结束=sizes())
        return (
            all(v.startswith(("ValueError", "RuntimeError", "ValidationError")) for v in (pre, apply))
            and not writes(cap)
            and begin == sizes()
        )

    observe("X05.清单自报完整但来源越界", corrupt)

    def good(out):
        t = task("旧版与新版")
        submit(t, book("红", 1, True), book("蓝", 2, True))
        settle(t)
        r = ScanResultTask.objects.filter(scan_task_id=t.pk).first()
        verify(r, "fp")
        package = pack(t, "正确归档")
        check = inspect_pack(package)
        with CaptureQueriesContext(connection) as cap:
            preview = ie.preview_import_project(package, force=True)
        r1 = take(package)
        counts = sizes()
        r2 = take(package)
        fresh()
        vals = [v["id"] for v in task_rows(t)]
        out.update(
            包=check,
            写入=writes(cap),
            预览=preview.get("tasks"),
            首次=r1.get("tasks", r1.get("task_decisions")),
            首次项目=r1.get("new_project_id"),
            一=counts,
            二=sizes(),
            恢复=[summary(z) for z in (r1, r2)],
            可见=vals,
        )
        return (
            check["完整"]
            and not check["异常"]
            and not writes(cap)
            and counts == sizes()
            and all(rep["complete"] for rep in (r1, r2))
            and len(vals) == 2
            and status(r)["current"] == "fp"
            and preview["project_id"] == t.project_id
            and r1.get("new_project_id") == t.project_id
        )

    observe("X05.正常包预览和两次重放", good)


def test_X06_archive():
    class Same(datetime):
        @classmethod
        def utcnow(cls):
            return cls(2026, 12, 21, 15, 23, 12)

    def public(dest):
        return {s.name: sha(s) for s in dest.glob("kunlun-export-*.tar.gz")}

    def pair(out):
        t = task("双成品", 1)
        add(t)
        with (
            patch.object(ie, "datetime", Same),
            patch.object(ie, "WORKSPACE_ROOT", str(d / "工作区")),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            a = Path(pack(t, "同目录"))
            data = sha(a)
            m.check_update_or_new_scanresult(t.pk, "9000", "php", "新页:10", "新图书", "摘要")
            original = tarfile.open

            def guard(name=None, mode="r", *args, **kw):
                if name and str(name) == str(a) and mode.startswith("w"):
                    raise FileExistsError("试图覆盖第一份成品，已拦截")
                return original(name, mode, *args, **kw)

            with patch.object(tarfile, "open", side_effect=guard):
                try:
                    b = Path(ie.export_project(t.project_id, output_dir=str(a.parent)))
                except FileExistsError as exc:
                    out.update(同名=str(exc), 首份仍在=sha(a) == data)
                    return False
        out.update(
            成品=public(a.parent),
            原件不变=sha(a) == data,
            行数=[len(inspect_pack(p)["结果"]) for p in (a, b)],
        )
        return a != b and len(out["成品"]) == 2 and out["原件不变"] and out["行数"] == [1, 2]

    observe("X06.锁定同秒同目录", pair)

    def late_failure(out, kind):
        t = task("归档写入" + kind, 1)
        add(t)
        prior = Path(pack(t, "现场" + kind))
        dest = prior.parent
        stamps = public(dest)
        marks = []

        def raised(tag):
            marks.append(tag)
            raise OSError("合成故障" + tag)

        old_close = tarfile.TarFile.close

        def finishing(self, *args, **kwargs):
            valid = not self.closed and self.mode in ("w", "x")
            old_close(self, *args, **kwargs)
            if valid and not marks:
                raised("关闭")

        old_read = tarfile.TarFile.extractfile

        def verifying(self, *args, **kwargs):
            if not marks:
                raised("复读")
            return old_read(self, *args, **kwargs)

        def exporting():
            return ie.export_project(t.project_id, output_dir=str(dest))

        with (
            patch.object(ie, "WORKSPACE_ROOT", str(d / "工作区")),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            with ExitStack() as stack:
                if kind == "关闭":
                    stack.enter_context(patch.object(tarfile.TarFile, "close", finishing))
                if kind == "复读":
                    stack.enter_context(patch.object(tarfile.TarFile, "extractfile", verifying))
                if kind == "发布":
                    for attr in ("link", "rename", "replace"):
                        actual = getattr(os, attr)

                        def stop(src, dst, *args, _call=actual, **kwargs):
                            if str(dst).endswith(".tar.gz"):
                                raised("发布")
                            return _call(src, dst, *args, **kwargs)

                        stack.enter_context(patch.object(os, attr, stop))
                # 首份采用真实时间，后续测试给独立秒以保护首份
                stack.enter_context(patch.object(ie, "datetime", Same))
                err = None
                try:
                    exporting()
                except (OSError, ValueError, RuntimeError, tarfile.TarError) as exc:
                    err = str(exc)
            after = public(dest)
            out.update(注入=marks, 故障=err, 前=stamps, 后=after)
            if not err or marks != [kind] or stamps != after:
                return False
            with patch.object(ie, "datetime", Same):
                final = Path(exporting())
        out.update(重试=public(dest), 再读=inspect_pack(final))
        return (
            len(out["重试"]) == 2
            and out["重试"][prior.name] == stamps[prior.name]
            and out["再读"]["完整"]
            and not out["再读"]["异常"]
        )

    for kind in ("关闭", "复读", "发布"):
        observe("X06.故障恢复" + kind, lambda out: late_failure(out, kind))


def test_X07_snapshot():
    def register(label, when, version, extra):
        t = task(label, 3)
        ScanTask.objects.filter(pk=t.pk).update(
            created_at=when or timezone.now(), ordering_time_valid=when is not None
        )
        attempt = "执行" + str(t.pk)
        assert life.start_task(t.pk, execution_attempt=attempt).ok
        t.refresh_from_db()
        ctx = m.set_active_execution_task(t.pk)
        m.set_execution_attempt(t.pk, attempt)
        try:
            assert m.update_and_new_project_vendor(t.project_id, "目录", version, "txt", " 清单 ", extra)
            assert life.settle_success(t.pk, attempt).ok
        finally:
            m.clear_execution_attempt(t.pk)
            m.reset_active_execution_task(ctx)
        t.refresh_from_db()
        return t

    def current(t):
        item = m.ProjectVendors.objects.get(project_id=t.project_id)
        return [item.published_task_id, item.version, item.ext, item.published_run_at]

    def snapshots(t):
        return list(
            m.TaskVendorSnapshot.objects.filter(project_id=t.project_id)
            .order_by("task_id")
            .values_list("task_id", "version", "ext")
        )

    def task_vendor(t):
        with patch("web.index.controller.API_TOKEN", "local-test"):
            obj = json.loads(TaskVendorsApiView.get(helper.request(), t.pk).content)
        return [[row["published_task_id"], row["version"], row["ext"]] for row in obj["message"]]

    def diagnostic(out, variant):
        tm = timezone.now() - timedelta(days=3)
        first = register(variant, tm, "1", "甲")
        target = {
            "逆序": tm - timedelta(days=1),
            "同刻": tm,
            "不可比": None,
            "未知": tm + timedelta(days=1),
            "新扩展": tm + timedelta(days=2),
        }
        old = current(first)
        second = register(
            variant,
            target[variant],
            "unknown" if variant == "未知" else "2",
            None if variant == "未知" else "乙",
        )
        fresh()
        observed = current(first)
        snaps = snapshots(first)
        api_values = task_vendor(first) + task_vendor(second)
        want = (
            [
                second.pk,
                "unknown" if variant == "未知" else "2",
                None if variant == "未知" else "乙",
                target[variant],
            ]
            if variant in ["新扩展", "未知"]
            else [first.pk, "1", "甲", tm]
        )
        out.update(前=old, 现=observed, 应=want, 快照=snaps, 接口=api_values)
        return (
            observed == want
            and len(snaps) == 2
            and api_values == list(map(list, snaps))
            and old == [first.pk, "1", "甲", tm]
        )

    for var in ("逆序", "同刻", "不可比", "未知", "新扩展"):
        observe("X07.发布" + var, lambda out: diagnostic(out, var))

    def history_merge(out):
        tm = timezone.now() - timedelta(days=4)
        old = register("归档与现值", tm, "1", "旧")
        packet = pack(old, "组件旧版")
        updated = register("归档与现值", tm + timedelta(days=1), "unknown", None)
        latest = current(updated)
        packets = [take(packet), take(packet)]
        fresh()
        check = current(old)
        values = task_vendor(old) + task_vendor(updated)
        out.update(
            现值=latest,
            重放后=check,
            恢复=[summary(z) for z in packets],
            任务接口=values,
            快照=snapshots(old),
        )
        return (
            latest == check == [updated.pk, "unknown", None, tm + timedelta(days=1)]
            and values == [[old.pk, "1", "旧"], [updated.pk, "unknown", None]]
            and len(snapshots(old)) == 2
        )

    observe("X07.恢复旧包两次不回退", history_merge)


def test_X08_identity():
    def identity(out, kind):
        t = task("同源" + kind, 1)

        def write(source):
            return response(
                lambda: m.update_and_new_project_vendor(t.project_id, "目录", "5", "txt", source, "甲")
            )

        def rows():
            return list(
                m.ProjectVendors.objects.filter(project_id=t.project_id)
                .order_by("id")
                .values_list("id", "version", "source", "ext")
            )

        if kind == "并发":
            resp = together(lambda: write(None), lambda: write(""))
        elif kind == "空值":
            resp = [write(k) for k in (None, "", "  ", "")]
        elif kind == "多行":
            for value in ("1", "2"):
                m.ProjectVendors.objects.create(
                    project_id=t.project_id, name="目录", version=value, language="txt", source=None
                )
            old = rows()
            resp = [write("")]
        else:
            resp = [write(" 前言,索引 "), write("前言,索引")]
        fresh()
        after = rows()
        out.update(返回=resp, 内容=after)
        if kind == "多行":
            out["原行"] = old
            return after == old and resp[0] != "True"
        return (
            len(after) == 1
            and after[0][1] == "5"
            and after[0][3] == "甲"
            and all(k == "True" for k in resp)
        )

    for kind in ("并发", "空值", "多行", "外部空白"):
        observe("X08.身份" + kind, lambda out: identity(out, kind))


def test_X09_capacity():
    def release(t):
        assert life.cancel_task(t.pk, signal_pid=False).ok

    def slots():
        return list(
            ScanSlot.objects.exclude(task_id=None)
            .order_by("slot")
            .values_list("slot", "task_id", "claim")
        )

    @contextlib.contextmanager
    def dispatcher():
        with (
            patch.object(sd, "cleanup_packages"),
            patch.object(sd, "_reap_dead_processes"),
            patch.object(sd, "_check_target_too_large", return_value=None),
            patch.object(sd, "_build_scan_cmd", return_value=["合成任务仅记录"]),
            patch.object(sd.settings, "WEB_SCAN_MAX_CONCURRENCY", 1, create=True),
            patch.object(sd.subprocess, "Popen", return_value=Mock(pid=456789012)) as start,
        ):
            yield start

    def shrink(out):
        first, second, third, q1, q2 = [task("缩容" + str(i), 3) for i in range(5)]
        for item in [first, second, third]:
            assert life.claim_task(item.pk, max_concurrency=3).ok
        release(first)
        states = []
        with dispatcher() as start:
            for row in [None, second, third]:
                if row:
                    release(row)
                res = sd.try_dispatch()
                states.append((res, start.call_count, slots()))
            out["三次调度"] = states
            after = slots()
            if len(after) != 1:
                return False
            sid, who, claim = after[0]
            sd.release_slot(who, "过期的认领")
            untouched = slots()
            out["旧回调后"] = untouched
            q1.refresh_from_db()
            q2.refresh_from_db()
            ok = (
                [i[:2] for i in states] == [(0, 0), (0, 0), (1, 1)]
                and untouched == after
                and who == q1.pk
                and q2.is_finished == 3
            )
        return ok

    observe("X09.三降一依次释放", shrink)

    def clear_synthetic():
        for t in ScanTask.objects.filter(is_finished=2):
            if t.task_name.startswith(("缩容", "抢位", "无槽")):
                release(t)
        ScanTask.objects.filter(is_finished=3).update(is_finished=0)

    def simultaneous(out):
        clear_synthetic()
        qs = [task("抢位" + str(i), 3) for i in range(2)]
        with dispatcher() as start:
            results = together(sd.try_dispatch, sd.try_dispatch)
            fresh()
            state = list(
                ScanTask.objects.filter(pk__in=[q.pk for q in qs])
                .order_by("id")
                .values_list("is_finished", flat=True)
            )
            out.update(调度=results, 启动=start.call_count, 状态=state, 槽位=slots())
            return (
                sorted(results) == [0, 1]
                and start.call_count == 1
                and sorted(state) == [2, 3]
                and len(slots()) == 1
            )

    observe("X09.两个调度竞争一席", simultaneous)

    def nodirect(out):
        clear_synthetic()
        a, b, c = [task("无槽" + str(i), 3) for i in range(3)]
        assert life.claim_task(a.pk, max_concurrency=2).ok
        assert life.claim_task(b.pk, max_concurrency=2).ok
        assert ScanSlot.objects.filter(task_id=b.pk).update(task_id=None, claim="") == 1
        attempt = life.claim_task(c.pk, max_concurrency=2)
        c.refresh_from_db()
        out.update(申请=attempt.outcome, 候选=c.is_finished, 占用=slots())
        return not attempt.ok and c.is_finished == 3

    observe("X09.无槽仍有合法认领", nodirect)


def inspect_pack(path):
    with tarfile.open(path, "r:gz") as t:
        names = [m.name for m in t if m.isfile()]
        assert len(set(names)) == len(names)
        data = {k: t.extractfile(k).read() for k in names}
    items = {k: json.loads(v) for k, v in data.items() if k == "manifest.json" or k.startswith("db/")}
    meta = items["manifest.json"]
    for field, fname in [
        ("scan_count", "scantasks"),
        ("result_count", "results"),
        ("analyses_count", "analyses"),
        ("ai_triages_count", "ai_triages"),
        ("newevilfunc_count", "newevilfuncs"),
        ("vendor_count", "vendors"),
        ("vendor_snapshot_count", "task_vendor_snapshots"),
        ("verdict_events_count", "verdict_events"),
        ("taint_chain_rows", "taint_chains"),
    ]:
        key = "db/" + fname + ".json"
        if fname == "taint_chains" and not meta[field] and key not in items:
            continue
        assert len(items[key]) == meta[field], fname
    ids = set(meta["scan_ids"])
    pid = meta["project_id"]
    assert ids == {r["id"] for r in items["db/scantasks.json"]}
    rids = {r["id"] for r in items["db/results.json"]}
    faults = []
    for f, rows in items.items():
        if f == "manifest.json":
            continue
        for r in rows:
            for k in [
                "scan_task_id",
                "scan_task",
                "task_id",
                "published_task_id",
                "source_task_id",
                "ai_source_task_id",
            ]:
                if r.get(k) and r[k] not in ids:
                    faults.append([f, k, r[k]])
            for k in ["scan_project_id", "project_id"]:
                if r.get(k) and r[k] != pid:
                    faults.append([f, k, r[k]])
            for k in ["vul_result", "result_id", "vul_id"]:
                if r.get(k) and r[k] not in rids:
                    faults.append([f, k, r[k]])
    for file in meta["workspace_files"]:
        k = "workspace/" + str(file["scan_id"]) + "/" + file["path"]
        assert len(data[k]) == file["size"] and hashlib.sha256(data[k]).hexdigest() == file["sha256"]
    return dict(
        完整=meta["complete"],
        问题=meta["scope_issues"],
        成员=names,
        异常=faults,
        任务=sorted(ids),
        结果=sorted(rids),
    )


def test_configure_task():
    from web.dashboard.controller.tasks import TaskConfigView

    for state, protected in ((3, True), (4, True), (4, False)):
        with isolated():
            row = task("草稿配置", state)
            old = row.project_id
            target = task("目标项目", 1)
            ScanTask.objects.filter(pk=row.pk).update(options_json="{}")
            if protected:
                m.ImportTaskMap.objects.create(task_id=row.pk, project_id=old, source_run_key="旧")
            request = RequestFactory().post(
                "/", dict(task_name="新名称", description="变更", project_id=target.project_id)
            )
            with (
                patch.object(sd, "try_dispatch") as dispatch,
                patch("web.dashboard.controller.tasks.redirect"),
            ):
                TaskConfigView().post(request, row.pk)
            row.refresh_from_db()
            des = Project.objects.get(pk=target.project_id).project_des
            got = [row.project_id, row.task_name, row.is_finished, dispatch.call_count, des or ""]
            want = (
                [old, "草稿配置", state, 0, ""]
                if protected
                else [target.project_id, "新名称", 3, 1, "变更"]
            )
            check(f"X01.配置{state}-{protected}", got == want, 读回=got, 预期=want)


def test_console():
    from core.console import KunlunInterpreter

    for move in (True, False):
        row = task("控制台" + str(move), 1)
        new = task(row.task_name, 1)
        result = add(row)
        shell = object.__new__(KunlunInterpreter)
        shell.current_mode = "result"
        shell.result_task_id = row.pk
        columns = []

        def inject(execute, sql, params, many, context):
            if not columns and sql.startswith("UPDATE") and ScanResultTask._meta.db_table in sql:
                columns.append(sql.split(" WHERE")[0])
                if move:
                    assert (
                        other(
                            lambda: ScanResultTask.objects.filter(pk=result.pk).update(
                                scan_task_id=new.pk
                            )
                        )
                        == 1
                    )
                else:
                    assert other(lambda: verify(result, "tp")["code"]) == 200
            return execute(sql, params, many, context)

        with connection.execute_wrapper(inject):
            shell.command_del("vuls " + str(result.pk))
        state = status(result)
        valid = (
            result.is_active and result.scan_task_id == new.pk
            if move
            else not result.is_active and state["current"] == state["ledger"] == "tp"
        )
        check(
            "X03.控制台" + str(move),
            bool(columns) and "," not in columns[0] and valid,
            列=columns,
            状态=state,
            活跃=result.is_active,
        )


def test_supplement():
    keyed = task("有键补录", 1)

    def record(key, text):
        return put(keyed.pk, "9000", "php", "页:1", "书签", text, batch_key=key)

    first = record("一", "首次")
    assert record("一", "首次").pk == first.pk
    refusal = response(lambda: record("一", "冲突"))
    assert refusal.startswith("RuntimeError/") and record("二", "合法并列").pk == first.pk
    notes = list(
        ResultAnalysis.objects.filter(task_id=keyed.pk).order_by("pk").values_list("analysis", flat=True)
    )
    assert notes == ["首次", "合法并列"]
    assert (
        TaskResultStage.objects.filter(
            task_id=keyed.pk, published=True, published_result_id=first.pk
        ).count()
        == 2
    )
    row = task("成功补录", 1)
    result = add(row)
    saved = list(
        TaskResultStage.objects.filter(task_id=row.pk, published=True).values_list(
            "published_result_id", flat=True
        )
    )
    check("X02.直接补录", saved == [result.pk], 映射=saved, 同键冲突=refusal, 异键说明=notes)
    active = task("生产者退出", 3)
    token = "已结束"
    assert life.start_task(active.pk, execution_attempt=token).ok
    m.set_execution_attempt(active.pk, token)
    try:
        initial = persist_results(active.pk, "", [book()], ChainWriter(active.pk, None), batch_key="一")
        assert life.settle_success(active.pk, token).ok
        assert add(active) is None
    finally:
        m.clear_execution_attempt(active.pk)
    replay = persist_results(active.pk, "", [book()], ChainWriter(active.pk, None), batch_key="一")
    late = response(
        lambda: persist_results(active.pk, "", [book()], ChainWriter(active.pk, None), batch_key="二")
    )
    assert late.startswith("RuntimeError/") and initial[0].pk == replay[0].pk
    for _ in range(2):
        persist_results(
            active.pk,
            "",
            [book("补录", 2, True)],
            ChainWriter(active.pk, None),
            producer="supplement",
            batch_key="二",
        )
    ids = list(
        TaskResultStage.objects.filter(task_id=active.pk, published=True).values_list(
            "published_result_id", flat=True
        )
    )
    check("X02.结算后生产者与显式补录", len(set(ids)) == len(ids) == 2, 迟到=late, 映射=ids)


def test_Y05_manifest_task_ids():
    row = task("清单与任务表", 1)
    add(row)
    original = pack(row, "清单原包")
    cases = {
        "替换": {"scan_ids": [row.pk + 999]},
        "重复": {"scan_ids": [row.pk, row.pk]},
        "缺项": {"scan_ids": []},
        "数量不符": {"scan_count": 2},
        "旧格式": {},
    }
    for label, changes in cases.items():
        path = d / ("清单" + label + ".tar.gz")
        with tarfile.open(original, "r:gz") as source, tarfile.open(path, "x:gz") as dest:
            for member in source:
                data = source.extractfile(member).read()
                if member.name == "manifest.json":
                    meta = json.loads(data)
                    if label == "旧格式":
                        del meta["scan_ids"]
                    meta.update(changes)
                    data = json.dumps(meta).encode()
                    member.size = len(data)
                dest.addfile(member, io.BytesIO(data))
        if label == "旧格式":
            preview = ie.preview_import_project(str(path), force=True)
            report = take(str(path))
            check(
                "Y05." + label,
                preview["project_id"] == report["new_project_id"] == row.project_id
                and report["complete"],
                恢复=summary(report),
            )
            continue
        with CaptureQueriesContext(connection) as queries:
            answers = [
                response(lambda: action(str(path), force=True))[:100]
                for action in (ie.preview_import_project, take)
            ]
        check(
            "Y05." + label,
            all(x.startswith("ValueError/归档引用越界") for x in answers) and not writes(queries),
            结果=answers,
            业务写=writes(queries),
        )


if __name__ == "__main__":
    for name, test in list(globals().items()):
        if name.startswith("test_") and name != "test_upgrade_0040":
            active_test = "tests.architecture_nine." + name
            test()
    failed = [k for k, v in evidence.items() if not v["通过"]]
    print("检查", len(evidence), "未通过", failed)
    assert set(cases.values()) <= evidence.keys()
    assert {f"H{n:02d}" for n in range(1, 10)} <= evidence.keys()
    assert len(evidence) == 125 and not failed
