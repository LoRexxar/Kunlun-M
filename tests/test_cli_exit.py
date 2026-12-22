"""用独立进程执行真实 CLI，任务执行由替身提供，不读取项目或运行扫描。"""
import csv
import json
from contextlib import closing
import runpy
import sqlite3
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest

ROOT = Path(__file__).resolve().parents[1]


def child(folder, case):
    import types
    sys.path.insert(0, str(ROOT))
    # CI 设置生成的日志、回执和数据库都限于本用例目录。
    cfg = types.ModuleType("Kunlun_M.settings")
    cfg.__file__ = str(folder / "Kunlun_M" / "settings_ci.py")
    exec(compile((ROOT / "Kunlun_M/settings_ci.py").read_bytes(), cfg.__file__, "exec"), vars(cfg))
    cfg.DATABASES["default"]["NAME"] = str(folder / "task.sqlite")
    Path(cfg.PLUGIN_PATH).mkdir(parents=True, exist_ok=True)
    sys.modules["Kunlun_M.settings"] = cfg
    from django.conf import settings
    settings.configure(**{k: v for k, v in vars(cfg).items() if k.isupper()})
    import django
    django.setup()
    import core
    from core import cli
    from django.db import connection
    from django.utils import timezone
    from web.index.models import Project, ScanTask
    from Kunlun_M.const import VulnerabilityResult

    with connection.schema_editor() as editor:
        editor.create_model(Project)
        editor.create_model(ScanTask)
    ScanTask.objects.create(task_name="示例", is_finished=3)
    ScanTask.objects.create(task_name="无关任务", is_finished=2)
    core.RuleCheck = core.TamperCheck = core.log_add = Mock()
    sys.modules["web.ai_pipeline"] = Mock()
    cli.load_kunlunmignore = cli.Vendors = cli.display_result = Mock()
    cli.Directory = Mock()
    cli.Directory.return_value.collect_files.return_value = ([], 0, 0)
    cli.Detection = Mock()
    cli.Detection.return_value.language = ["php"]
    cli.ast_object = Mock(decompiled_files=[])

    if case.startswith("multi"):
        cli.Detection.return_value.language = (["python", "php"] if case == "multi_reverse"
                                               else ["php", "python"])
        cli.Directory.return_value.collect_files.return_value = ([], 3, 0)
        cli.get_sid = Mock(return_value="summary")

    def simulate(**kwargs):
        assert kwargs["php_entry_file"] == (str(folder / "entry.php") if case == "one" else None)
        task = ScanTask.objects.filter(pk=1)
        assert task.get().is_finished == 2
        if case == "cancel":
            task.update(is_finished=0, exit_code=-1, error_message="已取消", finished_at=timezone.now())
        if case == "done":
            task.update(is_finished=1, exit_code=0, finished_at=timezone.now())
        if case in ("error", "done"):
            raise RuntimeError("示例异常")
        if case == "interrupt":
            raise KeyboardInterrupt
        if case.startswith("multi"):
            lang, = kwargs["language"]
            if lang == "python" and case in ("multi_false", "multi_missing"):
                return False if case == "multi_false" else True
            row = vars(VulnerabilityResult())
            row.update(id={"php": 12, "python": 34}[lang], language=lang)
            rows = [row] * (2 if case == "multi_repeat" else 1)
            if case == "multi_empty" or (case == "multi_last" and lang == "python"):
                rows = []
            cli.Running(kwargs["s_sid"]).data(dict(code=1001, result=dict(
                vulnerabilities=rows, coverage=dict(graph="empty"), push_rules=1)))
            return True
        rows = [vars(VulnerabilityResult())] if case == "one" else []
        cli.Running(kwargs["s_sid"]).data({"code": 1001, "result": {"vulnerabilities": rows}})

    cli.scan = simulate
    if case == "log":
        core.log_add = Mock(side_effect=OSError("日志错误"))
    if case == "csv":
        cli.write_to_file = Mock(return_value=False)
    target = folder / "absent" if case == "absent" else folder
    args = ["scan", "-t", str(target), "--task-id", "1", "-o", str(folder / "result.csv")]
    if case.startswith("multi"):
        args.extend(["--language", "all"])
    if case == "one":
        args.extend(["--php-entry-file", str(folder / "entry.php")])
    sys.argv = ["kunlun.py"] + {"help": ["--help"], "export": ["export"]}.get(case, args)
    runpy.run_path(str(ROOT / "kunlun.py"), run_name="__main__")


def invoke(folder, case):
    proc = subprocess.run([sys.executable, "-B", "-X", "utf8", __file__, str(folder), case],
                          cwd=ROOT, capture_output=True, timeout=60)
    with closing(sqlite3.connect(folder / "task.sqlite")) as db:
        rows = db.execute("SELECT is_finished, exit_code, error_message, finished_at IS NOT NULL "
                          "FROM index_scantask ORDER BY id").fetchall()
    assert rows[1] == (2, None, None, 0), proc.stderr
    return proc.returncode, rows[0]


@pytest.mark.parametrize("case,code,state,stored", [
    ("one", 0, 1, 0), ("empty", 0, 1, 0),
    ("error", 1, 0, 1), ("csv", 1, 0, 1), ("interrupt", 130, 0, 130),
    ("log", 1, 0, 1), ("absent", 1, 0, 1), ("cancel", 1, 0, -1), ("done", 1, 1, 0),
    ("help", 0, 3, None), ("export", 0, 3, None),
])
def test_cli_exit(tmp_path, case, code, state, stored):
    folder = tmp_path
    actual, (status, exit_code, message, finished) = invoke(folder, case)
    assert (actual, status, exit_code, finished) == (code, state, stored, state != 3), case
    if state == 0:
        assert {"error": "示例异常", "csv": "CSV 导出失败", "interrupt": "KeyboardInterrupt",
                "log": "日志错误", "absent": "SystemExit", "cancel": "已取消"}[case] in message
    else:
        assert message is None
    if case in ("one", "empty"):
        with (folder / "result.csv").open(encoding="utf-8", newline="") as f:
            rows = csv.DictReader(f)
            assert "target" in rows.fieldnames and len(list(rows)) == int(case == "one")


@pytest.mark.parametrize("case,count,triggers,failed", [
    ("multi", 2, 2, False), ("multi_reverse", 2, 2, False), ("multi_last", 1, 1, False),
    ("multi_empty", 0, 0, False), ("multi_repeat", 4, 2, False),
    ("multi_false", 1, 1, True), ("multi_missing", 1, 1, True),
])
def test_shards(tmp_path, case, count, triggers, failed):
    path = tmp_path / "result.csv"
    path.write_text("原报告", encoding="utf8")
    code, task = invoke(tmp_path, case)
    assert (code, task[0]) == (int(failed), int(not failed)), task
    receipt = json.loads(next(tmp_path.rglob("summary_data")).read_text())
    result = receipt["result"]
    assert receipt["code"] == (1002 if failed else 1001)
    assert (result["file"], result["trigger_rules"]) == (3, triggers)
    assert len(result["vulnerabilities"]) == count
    assert [p["complete"] for p in result["coverage"]["shards"]] == [True, not failed]
    if failed:
        assert path.read_text(encoding="utf8") == "原报告"
    else:
        with path.open(encoding="utf8", newline="") as stream:
            rows = csv.DictReader(stream)
            assert "target" in rows.fieldnames and len(rows.fieldnames) == 15
            assert [row["language"] for row in rows] == sorted((["php", "python"] * 2)[:count])


if __name__ == "__main__":
    child(Path(sys.argv[1]), sys.argv[2])
