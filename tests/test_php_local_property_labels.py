"""独立普通对象的同名书签只按当前完整输出核对。"""
import os

import django
import pytest

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Kunlun_M.settings_ci")
django.setup()

from core import scanner
from core.graph import graph_pipeline


_CATALOG = """<?php
class Book { public $label; }
class Product { public $label; }
function catalog() {
    $book = new Book();
    $item = new Product();
    $book->label = 'Bookmark';
    $item->label = $_GET['title'];
    echo $book->label;
    echo $item->label;
}
catalog();
"""


@pytest.mark.parametrize("old,new,lines", [
    ("echo", "echo", [10]),
    ("echo $book->label;", "echo '[' . $book->label . ']';", [10]),
    ("echo $book->label;", "print sprintf('Book %s', $book->label);", [10]),
    ("echo $book->label;", "echo $_GET['show'] ? $book->label : 'Sale';", [10]),
    ("echo $book->label;", "echo sprintf('%s %s', $book->label, $item->label);", [9, 10]),
    ("echo", "print", [10]),
    ("'Bookmark'", "$_GET['book']", [9, 10]),
    ("$book->label = 'Bookmark';", "", [10]),
    ("Book {", "Book { function __set($key, $value) { refresh(); }", [9, 10]),
    ("class Book {", "class Base {} class Book extends Base {", [10]),
    ("class Product {", "class Product extends Book {", [10]),
    ("Book {", "Book { function show() {}", [10]),
    ("echo $book", "$copy = $book; echo $book", [10]),
    ("echo $book", "$copy = $book; $copy->label = $_GET['next']; echo $book", [9, 10]),
    ("echo $book", "$copy =& $book->label; echo $book", [10]),
    ("echo $book", "$copy =& $book->label; $copy = $_GET['next']; echo $book", [9, 10]),
    ("echo $book", "if ($_GET['edit']) { $book->label = $_GET['next']; } echo $book", [9, 10]),
    ("Book {", "Book { function __construct() { refresh(); }", [9, 10]),
    ("echo $book", "display($book); echo $book", [9, 10]),
    ("echo $book", "refresh(); echo $book", [9, 10]),
    ("echo $book", "if ($_GET['edit']) { $book->label = 'New'; } echo $book", [10]),
    ("Book {", "Book extends Edition {", [9, 10]),
    ("Book {", "Book { function __get($key) { return 'Note'; }", [10]),
    ("echo $book->label;", "echo $book->label, $item->label;", [9, 10]),
    ("echo $book->label;", "echo $book->label . $item->label;", [9, 10]),
])
def test_local_property_receipt(tmp_path, monkeypatch, old, new, lines):
    sample = tmp_path / "catalog.php"
    sample.write_text(_CATALOG.replace(old, new), encoding="utf8")
    files = [(".php", {"list": [str(sample)], "count": 1})]
    graph = graph_pipeline.build_ast_graph(files=files, language=["php"])
    receipts = []
    monkeypatch.setattr(graph_pipeline, "build_ast_graph", lambda **kwargs: graph)
    monkeypatch.setattr(scanner, "check_update_or_new_scanresult", lambda **kwargs: None)
    monkeypatch.setattr(scanner.Running, "data", lambda self, data: receipts.append(data))
    assert scanner.scan(str(tmp_path), s_sid="catalog", language=["php"], files=files,
                        special_rules=["CVI_1000.py", "CVI_10002.py"], no_cache=True)
    assert receipts[-1]["code"] == 1001
    rows = receipts[-1]["result"]["vulnerabilities"]
    assert sorted(int(row["line_number"]) for row in rows) == lines


@pytest.mark.parametrize("declarations,body,expected", [
    ("class Card { public $title = 'Cover'; }",
     "$card = new Card(); echo $card->title; $card->title = $title; echo $card->title;", [True, False]),
    ("class Base { function __construct() { refresh(); } } class Card extends Base { public $title; }",
     "$card = new Card(); $card->title = 'Cover'; echo $card->title;", [False]),
    ("", "$copy = new Volume(); echo $copy->badge; $copy->badge = $title; echo $copy->badge;", [True, False]),
    ("", "$copy = new Volume(); $copy->badge = 'Blue'; echo $copy->badge;", [True]),
    ("class Shelf { function count() { return 1; } } function unrelated() {}",
     "$copy = new Volume(); $copy->badge = 'Blue'; echo $copy->badge;", [True]),
    ("", "$copy = new Volume(); $copy->badge = $title; echo $copy->badge;", [False]),
    ("", "$copy = new Volume(); $copy->badge = 'Blue'; echo $copy->$title;", [False]),
    ("", "$copy = new Volume(); $copy->$title = 'Blue'; echo $copy->badge;", [False]),
    ("", "$copy = new Unknown(); $copy->badge = 'Blue'; echo $copy->badge;", [False]),
    ("", "$copy = new Volume(); $copy->badge = 'Blue'; $other =& $copy; echo $copy->badge;", [False]),
    ("", "$copy = new Volume(); $copy->badge = 'Blue'; $copy->badge = $title; echo $copy->badge;", [False]),
    ("", "$copy = new Volume(); $copy->badge = 'Blue'; echo $copy->badge; display($copy);", [False]),
    ("", "$copy = new Volume(); $copy->badge = 'Blue'; echo $copy->badge; "
     "$next = new Volume(); $next->badge = $title; echo $next->badge;", [True, False]),
    ("class Card { public $title; }", "$card = new Card(); $card->title = $title; "
     "$copy = new Volume(); $copy->badge = 'Blue'; echo $card->title; print $copy->badge;", [False, True]),
])
def test_local_property_proof(tmp_path, declarations, body, expected):
    """即使没有同名对象及相应回执，也直接核对每次输出的证明。"""
    from core.graph.graph_analyzer import GraphAnalyzer

    sample = tmp_path / "book.php"
    sample.write_text("<?php class Volume { public $badge; public $number; }\n"
                      + declarations + "\nfunction shelves($title) { " + body + " }", encoding="utf8")
    graph = graph_pipeline.build_ast_graph(files=[(".php", {"list": [str(sample)]})], language=["php"])
    analyzer = GraphAnalyzer(graph, language="php")
    calls = graph.vs.select(type_eq="call", name_in=["echo", "print"])
    assert [analyzer._php_proven_output(call.index) for call in calls] == expected


def test_property_receipt_cache(tmp_path, monkeypatch):
    """旧图只读，新图冷建和热载仅允许缓存来源信息不同。"""
    from core.graph import workspace

    monkeypatch.setattr(workspace, "WORKSPACE_ROOT", str(tmp_path / "graphs"))
    target = str(tmp_path)
    sample = tmp_path / "catalog.php"
    code = _CATALOG.replace("    $item = new Product();\n", "").replace(
        "    $item->label =", "    $item = new Product();\n    $item->label =")
    sample.write_text(code + "function unrelated() {}\n", encoding="utf8")
    files = [(".php", {"list": [str(sample)], "count": 1})]
    digest = graph_pipeline.scan_input_digest(target, files)
    cold = graph_pipeline.build_ast_graph(files=files, language=["php"], target_directory=target)
    assert cold["php_output_version"] > 7
    old = cold.copy()
    old["php_output_version"] = 7
    graph_pipeline.save_scan_graph(old, 1, target, ["php"], digest, 1)
    graph, info = graph_pipeline.load_cached_graph(target, ["php"], digest)
    assert graph is None and info["reason"] == "php_output_version_changed"
    graph_pipeline.save_scan_graph(cold, 2, target, ["php"], digest, 1)

    receipts = []
    monkeypatch.setattr(scanner, "check_update_or_new_scanresult", lambda **kwargs: None)
    monkeypatch.setattr(scanner.Running, "data", lambda self, data: receipts.append(data))
    monkeypatch.setattr(graph_pipeline, "build_ast_graph", lambda **kwargs: cold)
    for rebuild in (True, False):
        assert scanner.scan(target, s_sid="shelves", language=["php"], files=files, input_digest=digest,
                            special_rules=["CVI_1000.py", "CVI_10002.py"], no_cache=rebuild, auto_yes=True)
    before, after = receipts
    assert [int(row["line_number"]) for row in before["result"]["vulnerabilities"]] == [10]
    coverage = after["result"]["coverage"]
    assert (coverage["graph_source"], coverage["cache_scan_id"]) == ("cache", 2)
    coverage.update(graph_source="build", cache_scan_id=None)
    assert before == after


@pytest.mark.parametrize("value,expected", [
    ("sprintf('%d %s %s', 2, !$_POST['wrap'], $_GET['caption'])", True),
    ("sprintf('%d %s', 2, !$_POST['wrap']) . $_GET['caption']", True),
    ("sprintf($_GET['fmt'], !$_POST['wrap'], $_GET['caption'])", False),
    ("sprintf('%s %d', !$_POST['wrap'], $_GET['caption'])", False),
    ("sprintf('%d %s', 2, !$_POST['wrap']) . caption($_GET['caption'])", False),
])
def test_formatted_display(tmp_path, value, expected):
    sample = tmp_path / "items.php"
    sample.write_text(f"<?php echo {value}; echo $_GET['other'];", encoding="utf8")
    files = [(".php", {"list": [str(sample)], "count": 1})]
    graph = graph_pipeline.build_ast_graph(files=files, language=["php"])
    notes = [v.attributes().get("formatted_display") or None
             for v in graph.vs.select(type_eq="call", name_eq="echo")]
    note = "直接显示文字来自 $_GET[caption]，$_POST[wrap] 取反后作为布尔值显示"
    assert notes == [note if expected else None, None]


@pytest.mark.parametrize("body,expected", [
    ("$a->badge = 'Blue'; $b->badge = $_GET['text']; echo $a->badge; echo $b->badge;", [False, False]),
    ("$b->badge = $_GET['text']; $a->badge = 'Blue'; echo $a->badge; echo $b->badge;", [True, False]),
    ("$b->badge = $_GET['text']; $a->badge = 'Blue'; print $a->badge; echo $b->badge;", [True, False]),
    ("$a->badge = 'Blue'; echo $b->badge;", [False]),
    ("$a->badge = 'Blue'; echo $a->badge, $b->badge;", [False]),
    ("$a->badge = 'Blue'; refresh(); echo $a->badge;", [False]),
    ("$b =& $a; $a->badge = 'Blue'; echo $a->badge;", [False]),
    ("$b = new Unknown(); $a->badge = 'Blue'; echo $a->badge;", [False]),
    ("$b = new Card(); $a->badge = 'Blue'; echo $a->badge;", [False]),
    ("$a->badge = $_GET['text']; echo $a->badge;", [False]),
    ("$a->badge = 'Blue'; echo $_GET['show'] ? $a->badge : 'Gray';", [True]),
    ("$a->badge = 'Blue'; print sprintf('[%s]', $a->badge);", [True]),
    ("$a->badge = 'Blue'; echo ($a->badge = $text) ? $a->badge : 'Gray';", [False]),
    ("$a->badge = 'Blue'; echo $text ?: $a->badge;", [False]),
    ("$a->badge = 'Blue'; echo $a->badge . $b->badge;", [False]),
])
def test_top_level_may_share_references(tmp_path, body, expected):
    from core.graph.graph_analyzer import GraphAnalyzer

    sample = tmp_path / "volume.php"
    sample.write_text("<?php class Volume { public $badge; } class Card { public $title; } "
                      "$a = new Volume(); $b = new Volume(); " + body, encoding="utf8")
    files = [(".php", {"list": [str(sample)], "count": 1})]
    graph = graph_pipeline.build_ast_graph(files=files, language=["php"])
    analyzer = GraphAnalyzer(graph, language="php")
    calls = graph.vs.select(type_eq="call", name_in=["echo", "print"])
    assert [analyzer._php_proven_output(v.index) for v in calls] == expected


@pytest.mark.parametrize("result,display,duplicate,expected", [
    ("'New'", "echo Badge($word);", False, True),
    ("$x ? 'New' : 'Sale'", r"print \badge($word);", False, True),
    ("sprintf('[%s]', $x ? 'New' : 'Sale')", "$t = Badge($word); echo $t;", False, True),
    ("$x ? $x : 'Sale'", "echo Badge($word);", False, False),
    ("$x ?: 'Sale'", "echo Badge($word);", False, False),
    ("'Book' . $x", "echo Badge($word);", False, False),
    ("'New'", "echo Missing($word);", False, False),
    ("'New'", "echo Badge($word);", True, False),
])
def test_caption_receipt(tmp_path, monkeypatch, result, display, duplicate, expected):
    """同行第二次显示必须保留，重名时不借用本文件的文案证明。"""
    from core.graph.graph_analyzer import GraphAnalyzer

    sample = tmp_path / "tags.php"
    sample.write_text(f"<?php function badge($x) {{ return {result}; }}\n"
                      "$word = $_GET['title'];\n" + display + " echo $word;", encoding="utf8")
    paths = [str(sample)]
    if duplicate:
        other = tmp_path / "other.php"
        other.write_text("<?php function BADGE($x) { return $x; }", encoding="utf8")
        paths.append(str(other))
    files = [(".php", {"list": paths, "count": len(paths)})]
    graph = graph_pipeline.build_ast_graph(files=files, language=["php"])
    analyzer = GraphAnalyzer(graph, language="php")
    calls = graph.vs.select(type_eq="call", name_in=["echo", "print"])
    assert [analyzer._php_proven_output(v.index) for v in calls] == [expected, False]
    receipts = []
    monkeypatch.setattr(graph_pipeline, "build_ast_graph", lambda **kwargs: graph)
    monkeypatch.setattr(scanner, "check_update_or_new_scanresult", lambda **kwargs: None)
    monkeypatch.setattr(scanner.Running, "data", lambda self, data: receipts.append(data))
    assert scanner.scan(str(tmp_path), s_sid="tags", language=["php"], files=files,
                        special_rules=["CVI_1000.py", "CVI_10002.py"], no_cache=True)
    rows = receipts[-1]["result"]["vulnerabilities"]
    assert len(rows) == (1 if expected else 2)
    assert rows[-1]["code_content"] == "echo"
