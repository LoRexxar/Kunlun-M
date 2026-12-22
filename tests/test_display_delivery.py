"""手写普通文案的显示、回执、存储和下载对照。严格复验用 pytest --runxfail。

验收层只核对普通文案取值与已有交付记录的一致性，不修改检测引擎、规则、传播或发现逻辑。
每个已有样例的显示预期、报告预期及依据、独立末行预期均显式记录；不从两次显示值是否不同推导报告预期。
"""
import json
from collections import Counter
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import NamedTuple, Optional
from unittest.mock import patch

import pytest


LAST_VALUES = ("Pear", "Peach")
LAST_BASIS = ("每个样例的第二个显示语句独占一行，甲、乙两次执行分别显示 Pear、Peach，"
              "预先审阅为可变显示，预期有且仅有一条独立末行回执。")


class Sample(NamedTuple):
    name: str
    code: str
    first_values: tuple
    first_report_expected: bool
    first_basis: str
    last_values: tuple = LAST_VALUES
    last_report_expected: bool = True
    last_basis: str = LAST_BASIS
    branch: bool = False
    gap: Optional[str] = None


def samples():
    """只构造已审阅的普通显示代码，不执行外部文件。"""
    for call in ("caption", "Caption"):
        call_note = "" if call == "caption" else "调用名首字母大写；"
        for variant, value, first, expected, rationale, gap_reason in [
            ("固定", "'Book'", ("[Book]", "[Book]"), False,
             "固定返回 'Book'，两次首段均显示固定文案 [Book]，不预期产生首段回执（固定对照）。",
             None),
            ("拼入", "'Book' . $x", ("[BookPear]", "[BookPeach]"), True,
             "拼接 'Book' . 文字值，两次首段分别显示 [BookPear]、[BookPeach]，"
             "按预先审阅的显示语义预期产生一条首段回执。",
             "调用名大小写变化后拼接可变文案"),
            ("变化", "$x ? $x : 'Sale'", ("[Pear]", "[Peach]"), True,
             "有商品名时完整条件表达式取商品名，两次首段分别显示 [Pear]、[Peach]，"
             "预期产生一条首段回执；当前输入未覆盖备用文案分支。",
             "调用名大小写变化后拼接可变文案"),
            ("简写", "$x ?: 'Sale'", ("[Pear]", "[Peach]"), True,
             "简写回退表达式与完整写法分别验收，两次首段分别显示 [Pear]、[Peach]，"
             "预期产生一条首段回执。",
             "调用名大小写变化后拼接可变文案"),
        ]:
            code = ("<?php\nfunction caption($x) { return " + value + "; }\n"
                    "echo '[' . " + call + "($_GET['label']) . ']';\necho $_GET['label'];\n")
            gap = gap_reason if call != "caption" else None
            basis = "预先审阅：" + call_note + rationale
            if gap:
                basis += "已知原始回执缺失，保留为严格已知失败。"
            yield Sample(call + variant, code, first, expected, basis, gap=gap)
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
            if dynamic:
                basis = (f"预先审阅：{name}可变模式下属性赋值来自输入，两次首段显示 Apple、Lime，"
                         "按样例语义预期产生一条首段回执。")
            else:
                basis = (f"预先审阅：{name}固定模式下属性赋值为 Bookmark，两次首段均显示固定文案 Bookmark，"
                         "不预期产生首段回执（固定对照）。")
            yield Sample(name + mode, "\n".join(filter(None, lines)) + "\n", first, dynamic, basis)
        for name, value, statement, branch in [
            ("实参", "$x", "echo sprintf('%s', caption($_GET['gift']));", False),
            ("分支", "$_GET['name']", "echo sprintf('%s', $_GET['gift'] ? 'kg' : caption('lb'));", True),
        ]:
            body = value if dynamic else "'Unit'"
            code = "<?php function caption($x) { return " + body + "; }\n"
            gap = "选择分支的可变返回值" if branch and dynamic else None
            if dynamic:
                detail = ("显示分支选择 caption 的可变返回值" if branch else "通过实参读取 $_GET['gift']")
                basis = (f"预先审阅：{detail}，两次首段显示 Apple、Lime，按样例语义预期产生一条首段回执。")
                if gap:
                    basis += "已知原始回执缺失，保留为严格已知失败。"
            else:
                basis = "预先审阅：固定返回 Unit，两次首段均显示固定文案 Unit，不预期产生首段回执（固定对照）。"
            yield Sample(name + mode, code + statement + "\necho $_GET['label'];\n",
                         names if dynamic else units, dynamic, basis, branch=branch, gap=gap)
        body = "$qty" if dynamic else "'Unit'"
        code = ("<?php class Catalog { public function sprintf($fmt, $qty, $gift) { return " + body
                + "; } } $catalog = new Catalog();\n"
                "echo $catalog->sprintf('%d %s', $_GET['qty'], !$_GET['gift']);\necho $_GET['label'];\n")
        if dynamic:
            basis = ("预先审阅：数量来自 $_GET['qty']（甲、乙分别为 12、35），首段经 Catalog::sprintf 返回该值，"
                     "预期产生一条首段回执。")
        else:
            basis = "预先审阅：固定返回 Unit，两次首段均显示固定文案 Unit，不预期产生首段回执（固定对照）。"
        yield Sample("数量" + mode, code, ("12", "35") if dynamic else units, dynamic, basis)


def display(code, branch):
    # 一次输出写入一个缓冲块，保留独立显示值，不拆分拼接后的字符串。
    values = []
    for name, label, qty in [("Apple", LAST_VALUES[0], "12"), ("Lime", LAST_VALUES[1], "35")]:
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
    for i, sample in enumerate(samples()):
        name, code = sample.name, sample.code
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
                            exported=exported["message"], php=display(code, sample.branch) if shutil.which("php") else None)
    (work / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf8")


@pytest.fixture(scope="module")
def report(tmp_path_factory):
    work = tmp_path_factory.mktemp("display")
    subprocess.run([sys.executable, "-B", "-X", "utf8", __file__, str(work)], check=True, cwd=work)
    return json.loads((work / "report.json").read_text(encoding="utf8"))


class MissingReceipt(AssertionError):
    """实际变化的显示没有对应原始回执；按首次差异归类为原始阶段待查。"""


class SampleNeedsReview(AssertionError):
    """实际显示与预先审阅的预期不一致，先复核样例，不据此推断安全影响。"""


def positions(code):
    first, last = [n for n, line in enumerate(code.splitlines(), 1) if line.startswith("echo ")]
    return first, last


def verify_delivery(record):
    """原始记录已存在时，逐条核对入库与下载；此处失败归为对应交付环节，不补造或改写记录。"""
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
KNOWN_GAPS = ("Caption拼入", "Caption变化", "Caption简写", "分支可变")
FIXED_CONTROLS = frozenset({
    "caption固定", "Caption固定", "空刷新固定", "对象传入固定", "补全类型固定",
    "指定字段固定", "实参固定", "分支固定", "数量固定",
})


def expected_display(sample):
    return [[sample.first_values[i], sample.last_values[i]] for i in range(2)]


def without_period(text):
    return text.rstrip("。")


def verify_display(record, sample):
    expected = expected_display(sample)
    actual = record["php"]
    if actual != expected:
        raise SampleNeedsReview(
            f"{sample.name} 实际显示 {actual} 与预先审阅预期 {expected} 不一致；"
            f"首段依据：{without_period(sample.first_basis)}；"
            f"末行依据：{without_period(sample.last_basis)}。首次差异归类：先复核样例。")


def test_explicit_expectations_and_limited_gaps():
    assert len(cases) == 22 and len({sample.name for sample in cases}) == 22
    assert [sample.name for sample in cases if sample.gap] == list(KNOWN_GAPS)
    assert {sample.name for sample in cases if not sample.first_report_expected} == FIXED_CONTROLS
    assert all(sample.first_basis.strip() and sample.last_basis.strip() for sample in cases)
    assert all(sample.last_report_expected for sample in cases)
    assert all(len(sample.first_values) == 2 and len(sample.last_values) == 2 for sample in cases)


def test_display_values(report):
    if not shutil.which("php"):
        pytest.skip("没有 PHP，其他用例继续按已审阅的显示预期核对")
    for sample in cases:
        verify_display(report[sample.name], sample)


def first_outputs():
    for sample in cases:
        marks = []
        if sample.gap:
            marks.append(pytest.mark.xfail(strict=True, raises=MissingReceipt,
                                           reason=sample.gap + "未产生原始回执"))
        yield pytest.param(sample, marks=marks, id=sample.name)


@pytest.mark.parametrize("sample", list(first_outputs()))
def test_first_output(report, sample):
    entry = report[sample.name]
    if entry.get("php") is not None:
        verify_display(entry, sample)
    first, _ = positions(sample.code)
    count = sum(int(r["line_number"]) == first for r in entry["raw"])
    expected = int(sample.first_report_expected)
    if expected and count == 0:
        raise MissingReceipt(
            f"{sample.name} 首段第 {first} 行显示 {sample.first_values}，原始回执未产生；"
            f"预先审阅预期有报告，依据：{without_period(sample.first_basis)}。首次差异归类：原始阶段待查。")
    assert count == expected, (
        f"{sample.name} 首段第 {first} 行预期 {expected} 条原始回执，实际 {count} 条；"
        f"固定输出被计入或动态输出重复；依据：{sample.first_basis}")


def test_first_output_checks_display_before_missing_receipt():
    """已知缺口样例有 PHP 实测时，先核对显示文案；文案错误应报 SampleNeedsReview 而非 MissingReceipt。"""
    sample = next(item for item in cases if item.name == "Caption拼入")
    _, last = positions(sample.code)
    raw_missing = [{"line_number": last}]
    wrong_php = expected_display(sample)
    wrong_php[0][0] = "[BookWrong]"
    with pytest.raises(SampleNeedsReview) as caught:
        test_first_output({sample.name: {"raw": raw_missing, "php": wrong_php}}, sample)
    assert "先复核样例" in str(caught.value)
    assert "。。" not in str(caught.value)
    correct_php = expected_display(sample)
    with pytest.raises(MissingReceipt) as missing:
        test_first_output({sample.name: {"raw": raw_missing, "php": correct_php}}, sample)
    assert "原始阶段待查" in str(missing.value)
    assert "。。" not in str(missing.value)
    # 无 PHP 的环境保留现有逐位置检查，不跳过整项。
    with pytest.raises(MissingReceipt):
        test_first_output({sample.name: {"raw": raw_missing, "php": None}}, sample)


@pytest.mark.parametrize("sample", [pytest.param(sample, id=sample.name) for sample in cases])
def test_delivery_and_independent_tail(report, sample):
    first, last = positions(sample.code)
    entry = report[sample.name]
    verify_delivery(entry)
    lines = [int(r["line_number"]) for r in entry["raw"]]
    assert set(lines) <= {first, last}, f"回执位置错位 {lines}"
    expected = int(sample.last_report_expected)
    actual = lines.count(last)
    assert actual == expected, (
        f"独立末行第 {last} 行预期 {expected} 条回执，实际 {actual} 条；依据：{sample.last_basis}")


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


# 文档第三节的八组普通文案取值对照。内置纯文本值，只用本地 PHP 求值，不接入扫描器或项目样例。
# 字段：标识, 文字, 末行, 商品名, 显示单位, 拼入结果, 完整与简写回退结果, 分支结果。
NORMAL_CAPTION_CASES = [
    ("Pear-Pear-Apple-否", "Pear", "Pear", "Apple", False, "[BookPear]", "[Pear]", "Apple"),
    ("Peach-Peach-Lime-否", "Peach", "Peach", "Lime", False, "[BookPeach]", "[Peach]", "Lime"),
    ("仅末行变Peach", "Pear", "Peach", "Apple", False, "[BookPear]", "[Pear]", "Apple"),
    ("文字Peach-末行Pear", "Peach", "Pear", "Apple", False, "[BookPeach]", "[Peach]", "Apple"),
    ("空字符串", "", "Pear", "Apple", False, "[Book]", "[Sale]", "Apple"),
    ("字符串0", "0", "Pear", "Apple", False, "[Book0]", "[Sale]", "Apple"),
    ("仅商品名变Lime", "Pear", "Pear", "Lime", False, "[BookPear]", "[Pear]", "Lime"),
    ("仅显示单位变是", "Pear", "Pear", "Apple", True, "[BookPear]", "[Pear]", "kg"),
]

NORMAL_CAPTION_PHP = r"""
$data = json_decode(file_get_contents('php://stdin'), true, 512, JSON_THROW_ON_ERROR);
$_GET = $data;
function caption_concat($x) { return 'Book' . $x; }
function caption_full($x) { return $x ? $x : 'Sale'; }
function caption_short($x) { return $x ?: 'Sale'; }
function caption_branch($x) { return $_GET['name']; }
$chunks = [];
ob_start(function ($s) use (&$chunks) {
    if ($s !== '') $chunks[] = $s;
    return '';
}, 1);
echo '[' . caption_concat($_GET['text']) . ']';
echo '[' . caption_full($_GET['text']) . ']';
echo '[' . caption_short($_GET['text']) . ']';
echo ($_GET['unit'] ? 'kg' : caption_branch('lb'));
echo $_GET['label'];
ob_end_flush();
echo json_encode($chunks, JSON_THROW_ON_ERROR);
"""


def normal_caption_php_values(text, last, name, unit):
    payload = json.dumps({"text": text, "label": last, "name": name, "unit": unit}, ensure_ascii=True)
    run = subprocess.run(["php", "-n", "-r", NORMAL_CAPTION_PHP], input=payload,
                         capture_output=True, text=True, encoding="utf-8", check=True)
    assert not run.stderr
    chunks = json.loads(run.stdout)
    assert len(chunks) == 5, f"普通文案语句应各自产生独立显示值，实际 {chunks}"
    return {"concat": chunks[0], "full": chunks[1], "short": chunks[2],
            "branch": chunks[3], "last": chunks[4]}


def test_normal_caption_rows_cover_required_values():
    assert len(NORMAL_CAPTION_CASES) == 8
    rows = {row[0]: row for row in NORMAL_CAPTION_CASES}
    base = rows["Pear-Pear-Apple-否"]
    last_only = rows["仅末行变Peach"]
    assert base[1:5] == ("Pear", "Pear", "Apple", False)
    assert last_only[1:5] == ("Pear", "Peach", "Apple", False)
    assert rows["空字符串"][1] == ""
    assert rows["字符串0"][1] == "0"
    assert rows["仅商品名变Lime"][1:5] == ("Pear", "Pear", "Lime", False)
    assert rows["仅显示单位变是"][1:5] == ("Pear", "Pear", "Apple", True)


@pytest.mark.parametrize("case", [pytest.param(row, id=row[0]) for row in NORMAL_CAPTION_CASES])
def test_normal_php_caption_values_without_scanner(case):
    if not shutil.which("php"):
        pytest.skip("没有 PHP，跳过独立纯文案取值核对")
    _, text, last, name, unit, concat_result, fallback_result, branch_result = case
    actual = normal_caption_php_values(text, last, name, unit)
    expected = {"concat": concat_result, "full": fallback_result, "short": fallback_result,
                "branch": branch_result, "last": last}
    assert actual == expected, (
        f"普通 PHP 文案取值不符：文字={text!r} 末行={last!r} 商品名={name!r} 显示单位={unit!r}；"
        f"预期 {expected}，实际 {actual}")


if __name__ == "__main__":
    collect(Path(sys.argv[1]).resolve())
