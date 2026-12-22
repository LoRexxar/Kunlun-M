"""手写普通文案的显示、回执、存储和下载对照。严格复验用 pytest --runxfail。"""
import json
from collections import Counter
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest


def samples():
    """只构造已审阅的普通显示代码，不执行外部文件。"""
    for call in ("caption", "Caption"):
        for variant, value, first in [
            ("固定", "'Book'", ("[Book]", "[Book]")),
            ("拼入", "'Book' . $x", ("[BookPear]", "[BookPeach]")),
            ("变化", "$x ? $x : 'Sale'", ("[Pear]", "[Peach]")),
            ("简写", "$x ?: 'Sale'", ("[Pear]", "[Peach]")),
        ]:
            code = ("<?php\nfunction caption($x) { return " + value + "; }\n"
                    "echo '[' . " + call + "($_GET['label']) . ']';\necho $_GET['label'];\n")
            gap = "调用名大小写变化后拼接可变文案" if call != "caption" and first[0] != first[1] else None
            yield call + variant, code, first, False, gap
    for dynamic in (False, True):
        names = ("Apple", "Lime")
        units = ("Unit", "Unit")
        title = "$_GET['name']" if dynamic else "'Bookmark'"
        mode = "可变" if dynamic else "固定"
        for name, header, assignment, after in [
            ("空刷新", " function refresh() {}\nclass Book { public $label; }", "$a->label = " + title, "refresh();"),
            ("对象传入", " function display($obj) {" + ("$obj->label = $_GET['name'];" if dynamic else "")
             + "}\nclass Book { public $label; }", "$a->label = 'Bookmark'", "display($a);"),
            ("补全类型", " class Book { public $label; }", "$a->label = " + title, ""),
            ("指定字段", "\nclass Book { public $label; }", "$field = 'label'; $a->$field = " + title, ""),
        ]:
            lines = ["<?php" + header, "class Product { public $label; }", "function catalog() {",
                     "$a = new Book();", "$b = new Product();", assignment + ";", "$b->label = $_GET['label'];",
                     after, "echo $a->label;", "echo $b->label;", "}", "catalog();"]
            first = names if dynamic else ("Bookmark", "Bookmark")
            yield name + mode, "\n".join(filter(None, lines)) + "\n", first, False, None
        for name, value, statement, branch in [
            ("实参", "$x", "echo sprintf('%s', caption($_GET['gift']));", False),
            ("分支", "$_GET['name']", "echo sprintf('%s', $_GET['gift'] ? 'kg' : caption('lb'));", True),
        ]:
            body = value if dynamic else "'Unit'"
            code = "<?php function caption($x) { return " + body + "; }\n"
            gap = "选择分支的可变返回值" if branch and dynamic else None
            yield name + mode, code + statement + "\necho $_GET['label'];\n", names if dynamic else units, branch, gap
        body = "$qty" if dynamic else "'Unit'"
        code = ("<?php class Catalog { public function sprintf($fmt, $qty, $gift) { return " + body
                + "; } } $catalog = new Catalog();\n"
                "echo $catalog->sprintf('%d %s', $_GET['qty'], !$_GET['gift']);\necho $_GET['label'];\n")
        yield "数量" + mode, code, ("12", "35") if dynamic else units, False, None


def display(code, branch):
    # 一次输出写入一个缓冲块，保留独立显示值，不拆分拼接后的字符串。
    values = []
    for name, label, qty in [("Apple", "Pear", "12"), ("Lime", "Peach", "35")]:
        gift = "" if branch else name
        prefix = (f"$_GET=['gift'=>'{gift}','name'=>'{name}','label'=>'{label}','qty'=>'{qty}'];"
                  "$chunks=[]; ob_start(function($s) use (&$chunks) {"
                  "if ($s !== '') $chunks[]=$s; return ''; },1);")
        script = prefix + code.removeprefix("<?php") + "ob_end_flush(); echo json_encode($chunks);"
        run = subprocess.run(["php", "-n", "-r", script], capture_output=True, text=True, check=True)
        assert not run.stderr
        values.append(json.loads(run.stdout))
    return values


def collect(work):
    """子进程中隔离 Django 设置和图工作目录，使用真实任务存储及下载视图。"""
    import types
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root))
    cfg = types.ModuleType("Kunlun_M.settings")
    cfg.__file__ = str(work / "Kunlun_M/settings_ci.py")
    exec(compile((root / "Kunlun_M/settings_ci.py").read_bytes(), cfg.__file__, "exec"), vars(cfg))
    cfg.DATABASES["default"]["NAME"] = ":memory:"
    cfg.RULES_PATH = str(root / "rules")
    Path(cfg.PLUGIN_PATH).mkdir(parents=True, exist_ok=True)
    sys.modules["Kunlun_M.settings"] = cfg
    import django
    from django.conf import settings
    settings.configure(**{k: v for k, v in vars(cfg).items() if k.isupper()})
    django.setup()
    from django.core.management import call_command
    from django.test import RequestFactory
    from core import scanner
    from core.graph import graph_pipeline
    from web.backend.views import exportresult
    from web.index.models import ScanTask, ScanResultTask
    call_command("migrate", interactive=False, verbosity=0)
    request = RequestFactory().get("/", {"format": "json"})
    request.user = SimpleNamespace(is_authenticated=True)
    report = {}
    for i, (name, code, _, branch, _) in enumerate(samples()):
        folder = work / str(i)
        folder.mkdir()
        path = folder / "catalog.php"
        path.write_text(code, encoding="utf8")
        files = [(".php", {"list": [str(path)], "count": 1})]
        task = ScanTask.objects.create(task_name=name, target_path=str(folder), is_finished=2)
        graph = graph_pipeline.build_ast_graph(files=files, language=["php"])
        with patch.object(graph_pipeline, "build_ast_graph", return_value=graph), patch.object(scanner.Running, "data") as sink:
            assert scanner.scan(str(folder), a_sid=task.pk, s_sid="catalog", language=["php"], files=files,
                                special_rules=["CVI_1000.py", "CVI_10002.py"], no_cache=True, auto_yes=True)
        sink.assert_called_once()
        receipt = sink.call_args.args[0]
        assert receipt["code"] == 1001 and receipt["result"]["coverage"]["complete"] is True
        task.is_finished = 1
        task.save(update_fields=["is_finished"])
        stored = list(ScanResultTask.objects.filter(scan_task_id=task.pk, is_active=True).values())
        exported = json.loads(exportresult(request, task.pk).content)
        assert exported["status"] is True
        report[name] = dict(task=task.pk, raw=receipt["result"]["vulnerabilities"], stored=stored,
                            exported=exported["message"], php=display(code, branch) if shutil.which("php") else None)
    (work / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf8")


@pytest.fixture(scope="module")
def report(tmp_path_factory):
    work = tmp_path_factory.mktemp("display")
    subprocess.run([sys.executable, "-B", "-X", "utf8", __file__, str(work)], check=True, cwd=work)
    return json.loads((work / "report.json").read_text(encoding="utf8"))


class MissingReceipt(AssertionError):
    """实际变化的显示没有对应原始回执。"""


def positions(code):
    first, last = [n for n, line in enumerate(code.splitlines(), 1) if line.startswith("echo ")]
    return first, last


def verify_delivery(record):
    raw, stored, exported = record["raw"], record["stored"], record["exported"]
    lines = Counter(int(r["line_number"]) for r in raw)
    assert all(n == 1 for n in lines.values()), f"同一显示位置产生重复回执 {lines}"
    expected = Counter((Path(r["file_path"]).name, int(r["line_number"]), str(r["id"]), r["language"],
                        r["code_content"], r["analysis"], r["is_unconfirm"]) for r in raw)
    for stage, rows in (("存储", stored), ("下载", exported)):
        assert all(r["scan_task_id"] == record["task"] for r in rows), f"{stage}任务归属错误"
        assert len({r["id"] for r in rows}) == len(rows), f"{stage}重复或误并"
        actual = Counter()
        for row in rows:
            path, line = row["vulfile_path"].rsplit(":", 1)
            actual[path.strip("/\\"), int(line), row["cvi_id"], row["language"],
                   row["source_code"], row["result_type"], row["is_unconfirm"]] += 1
        assert actual == expected, f"{stage}丢失或误并 {expected - actual}，多出 {actual - expected}"
    assert {(r["id"], r["vulfile_path"]) for r in stored} == {(r["id"], r["vulfile_path"]) for r in exported}


cases = list(samples())


@pytest.mark.parametrize("name,code", [pytest.param(n, code, id=n) for n, code, *_ in cases])
def test_delivery_and_independent_tail(report, name, code):
    first, last = positions(code)
    entry = report[name]
    verify_delivery(entry)
    lines = [int(r["line_number"]) for r in entry["raw"]]
    assert set(lines) <= {first, last}, f"回执位置错位 {lines}"
    assert lines.count(last) == 1, f"独立末行 {last} 回执缺失或重复"


def test_display_values(report):
    if not shutil.which("php"):
        pytest.skip("没有 PHP，其他用例继续按已审阅的显示预期核对")
    for name, _, values, _, _ in cases:
        assert report[name]["php"] == [[values[0], "Pear"], [values[1], "Peach"]], name


def first_outputs():
    for name, code, values, _, gap in cases:
        marks = []
        if gap:
            marks.append(pytest.mark.xfail(strict=True, raises=MissingReceipt,
                                          reason=gap + "未产生原始回执"))
        yield pytest.param(name, code, values, marks=marks, id=name)


@pytest.mark.parametrize("name,code,values", list(first_outputs()))
def test_first_output(report, name, code, values):
    first, _ = positions(code)
    count = sum(int(r["line_number"]) == first for r in report[name]["raw"])
    if values[0] != values[1] and not count:
        raise MissingReceipt(f"{name} 首段第 {first} 行显示 {values}，原始回执未产生")
    assert count == int(values[0] != values[1]), f"{name} 固定输出被计入或动态输出重复"


def test_delivery_rejects_missing_and_duplicate_rows(report):
    # 复制合成记录注入交付故障，不改变原始回执或数据库。
    pair = next(item for item in report.values() if len(item["raw"]) == 2)
    for stage in ("stored", "exported"):
        with pytest.raises(AssertionError, match="丢失"):
            verify_delivery({**pair, stage: pair[stage][:1]})
        with pytest.raises(AssertionError, match="重复"):
            verify_delivery({**pair, stage: pair[stage][:1] * 2})
    with pytest.raises(AssertionError, match="重复回执"):
        verify_delivery({**pair, "raw": pair["raw"][:1] * 2})


if __name__ == "__main__":
    collect(Path(sys.argv[1]).resolve())
