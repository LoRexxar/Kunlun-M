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


def test_explicit_entry_labels(tmp_path, monkeypatch):
    """同一张图切换独立入口和外部引用上下文，不共享入口判断。"""
    sample = tmp_path / "catalog.php"
    sample.write_text(_CATALOG.replace("function catalog() {\n", "").split("}\ncatalog();")[0], encoding="utf8")
    wrapper = tmp_path / "wrapper.php"
    wrapper.write_text("<?php $book =& $item; include 'catalog.php';", encoding="utf8")
    files = [(".php", {"list": [str(sample), str(wrapper)], "count": 2})]
    graph = graph_pipeline.build_ast_graph(files=files, language=["php"])
    receipts = []
    monkeypatch.setattr(graph_pipeline, "build_ast_graph", lambda **kwargs: graph)
    monkeypatch.setattr(scanner, "check_update_or_new_scanresult", lambda **kwargs: None)
    monkeypatch.setattr(scanner.Running, "data", lambda self, data: receipts.append(data))
    monkeypatch.chdir(tmp_path)
    for entry, expected in [(None, [8, 9]), (sample, [9]), (sample.name, [9]), (wrapper, [8, 9])]:
        assert scanner.scan(str(tmp_path), s_sid="catalog", language=["php"], files=files,
                            special_rules=["CVI_1000.py", "CVI_10002.py"], no_cache=True,
                            php_entry_file=entry)
        rows = receipts[-1]["result"]["vulnerabilities"]
        assert sorted(int(row["line_number"]) for row in rows) == expected
        decisions = receipts[-1]["result"]["decisions"]
        context = "default" if not entry else "other" if entry == wrapper else "explicit"
        assert [d["entry"] for d in decisions] == [context] * len(rows)
        assert [d["pending"] for d in decisions] == [r["is_unconfirm"] for r in rows]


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
    ("echo $book", "$book->label = 'Cover'; echo $book", [10]),
    ("echo $book", "$book->label = $_GET['next']; $book->label = 'Cover'; echo $book", [10]),
    ("echo $book", "$copy = $book; $copy->label = 'Cover'; echo $book", [10]),
    ("echo $book", "$copy = $book; $book = new Book(); $book->label = 'Cover'; "
                   "$copy->label = $_GET['next']; echo $book", [10]),
    ("echo $book", "$book = $item; echo $book", [9, 10]),
    ("echo $book", "echo $book->label; $book->label = $_GET['next']; echo $book", [9, 10]),
    ("echo $book", "$price = $_GET['price']; echo 'Today'; echo $book", [10]),
    ("echo $book", "$copy = $book; $copy->label = $_GET['next']; echo $book", [9, 10]),
    ("echo $book", "$copy =& $book->label; echo $book", [10]),
    ("echo $book", "$copy =& $book->label; $copy = $_GET['next']; echo $book", [9, 10]),
    ("echo $book", "if ($_GET['edit']) { $book->label = $_GET['next']; } echo $book", [9, 10]),
    ("Book {", "Book { function __construct() { refresh(); }", [9, 10]),
    ("echo $book", "display($book); echo $book", [9, 10]),
    ("echo $book", "refresh(); echo $book", [9, 10]),
    ("$book->label = 'Bookmark';", "$book->$field = 'Bookmark';", [10]),
    ("$book->label = 'Bookmark';", "$book->$field = $_GET['title'];", [9, 10]),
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
    ("", "$copy = new Volume(); $copy->$field = 'Blue'; echo $copy->$field;", [False]),
    ("class Card { public $title; function __set($key, $value) { $this->title = $_GET['x']; } }",
     "$card = new Card(); $card->$field = 'Blue'; echo $card->title;", [False]),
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
    ("'New'", "$t = Badge($word); echo '[' . $t . ']';", False, True),
    ("'New'", "$t = Badge($word); echo sprintf('%s %s', $t, $t);", False, True),
    ("'New'", "$t = Badge($word); echo sprintf('%s %s', $t, $word);", False, False),
    ("'New'", "$t = Badge($word); echo '[' . $t . ']';", True, False),
    ("$x", "$t = Badge($word); echo '[' . $t . ']';", False, False),
    ("'New'", "echo sprintf('%s', Badge($word));", False, True),
    ("$x", "echo sprintf('%s', Badge($word));", False, False),
    ("'New'", "echo sprintf('%s', $word ? 'Sale' : Badge('Used'));", False, True),
    ("'New'", "echo sprintf('%s', Badge($word)) . $word;", False, False),
    ("'New'", "echo sprintf('%s', Badge($word));", True, False),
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


@pytest.mark.parametrize("result,arg", [("$x", "$word"), ("$_GET['tag']", "'Used'")])
def test_dynamic_caption_branch_is_not_fixed(tmp_path, result, arg):
    """基线未产生第一行回执，直接断言这两种动态返回均无固定文案证明。"""
    from core.graph.graph_analyzer import GraphAnalyzer

    sample = tmp_path / "branch.php"
    sample.write_text(f"<?php function badge($x) {{ return {result}; }}\n"
                      "$word = $_GET['title'];\n"
                      f"echo sprintf('%s', $word ? 'Sale' : Badge({arg}));\necho $word;", encoding="utf8")
    graph = graph_pipeline.build_ast_graph(files=[(".php", {"list": [str(sample)]})], language=["php"])
    analyzer = GraphAnalyzer(graph, language="php")
    calls = graph.vs.select(type_eq="call", name_eq="echo")
    assert [analyzer._php_proven_output(v.index) for v in calls] == [False, False]


@pytest.mark.parametrize("definition,statement,expected", [
    ("", "$field = 'label'; $book->$field = 'Bookmark';", True),
    ("", "$field = 'label'; $book->$field = $_GET['title'];", False),
    ("", "$book->$field = 'Bookmark';", True),
    ("", "$book->label = $_GET['title']; $book->$field = 'Bookmark';", False),
    ("function refresh() {}", "$book->label = 'Fixed'; refresh();", True),
    ("function refresh() { return $_GET['x']; }", "$book->label = 'Fixed'; refresh();", False),
    ("function display($x) {}", "$book->label = 'Fixed'; display($book);", True),
    ("function display($x) { $x->label = $_GET['x']; }", "$book->label = 'Fixed'; display($book);", False),
])
def test_completed_definitions(tmp_path, definition, statement, expected):
    from core.graph.graph_analyzer import GraphAnalyzer

    sample = tmp_path / "catalog.php"
    sample.write_text(_CATALOG.replace("function catalog", definition + "\nfunction catalog")
                      .replace("$book->label = 'Bookmark';", statement), encoding="utf8")
    graph = graph_pipeline.build_ast_graph(files=[(".php", {"list": [str(sample)]})], language=["php"])
    analyzer = GraphAnalyzer(graph, language="php")
    calls = graph.vs.select(type_eq="call", name_eq="echo")
    assert [analyzer._php_proven_output(v.index) for v in calls] == [expected, False]


@pytest.mark.parametrize("result,call,expected", [
    ("'Fixed'", "sprintf", True), ("$qty", "sprintf", False), ("$_GET['tag']", "sprintf", False),
    ("'Fixed'", "$method", False), ("'Fixed'", "different", False),
])
def test_custom_format_method(tmp_path, result, call, expected):
    from core.graph.graph_analyzer import GraphAnalyzer

    sample = tmp_path / "items.php"
    sample.write_text("<?php class Other { public function sprintf($x, $y, $z) { return 'Other'; } }\n"
                      "class Catalog { public function sprintf($fmt, $qty, $gift) { return "
                      + result + "; } }\n$catalog = new Catalog();\n"
                      f"echo $catalog->{call}('%d %s', $_GET['qty'], !$_GET['gift']);\n"
                      "echo $_GET['qty'];", encoding="utf8")
    graph = graph_pipeline.build_ast_graph(files=[(".php", {"list": [str(sample)]})], language=["php"])
    analyzer = GraphAnalyzer(graph, language="php")
    calls = graph.vs.select(type_eq="call", name_eq="echo")
    assert [analyzer._php_proven_output(v.index) for v in calls] == [expected, False]


@pytest.mark.parametrize('body,expected', [
    ("$v = 'Book'; return $v;", True),
    ("$v = $x ? 'Book' : 'Title'; return $v;", True),
    ("$v = 'Book' . $x; return $v;", False),
    ("$v = $_GET['title']; return $v;", False),
    ("$v =& $x; return $v;", False),
    ("$GLOBALS['title'] = 'Book'; return 'New';", False),
])
def test_local_temporary_caption(tmp_path, body, expected):
    from core.graph.graph_analyzer import GraphAnalyzer

    sample = tmp_path / "book.php"
    sample.write_text("<?php function badge($x) { " + body + " } echo Badge($_GET['title']);", encoding="utf8")
    graph = graph_pipeline.build_ast_graph(files=[(".php", {"list": [str(sample)]})], language=["php"])
    call, = graph.vs.select(type_eq="call", name_eq="echo")
    assert GraphAnalyzer(graph, language="php")._php_proven_output(call.index) is expected


def test_current_display_members(tmp_path):
    """只按当前语句的语法位置说明键、条件和显示内容。"""
    from core.graph.graph_analyzer import GraphAnalyzer

    sample = tmp_path / "book.php"
    sample.write_text("""<?php
echo $_GET['shelf']['title'];
echo $_GET['shelf'][$key];
echo $_GET['title'] ? $book['title'] : 'title'; print $_GET['title'] ? $card->title : 'title';
echo $_GET['shelf']['title'] ? $_GET[$key] : $book['title'];
echo $_GET['title'] ? $_GET['abcdefghijklmnopqrstuvwxyz'] : 'Book';
echo $_GET['shelf']['book']['title'];
echo 'title';
echo $_GET['$key']; echo $_GET[$key];
""", encoding="utf8")
    graph = graph_pipeline.build_ast_graph(files=[(".php", {"list": [str(sample)]})], language=["php"])
    analyzer = GraphAnalyzer(graph, language="php")
    calls = graph.vs.select(type_eq="call", name_in=["echo", "print"])
    notes = [analyzer._php_choice_explanation(call.index, []) for call in calls]
    assert notes[0] == "显示 $_GET 的 shelf / title 项"
    assert "$_GET[shelf]" in notes[1] and "$key" in notes[1] and "来源未知" in notes[1]
    assert notes[2] == "选择条件为 $_GET 的 title 项，真分支显示 $book 的 title 项，假分支显示 固定值"
    assert "属性 $card->title" in notes[3] and "$book" not in notes[3]
    assert "选择条件为 $_GET 的 shelf / title 项" in notes[4] and "实际键和来源未知" in notes[4]
    assert "真分支来源未知" in notes[5]
    assert notes[6:8] == ["显示来源未知", None]
    # 旧图中这两个下标的文本相同，不据此断定运行时键值。
    assert notes[8] == notes[9] == "显示 $_GET 中下标记为 $key 的项（实际键和来源未知）"
