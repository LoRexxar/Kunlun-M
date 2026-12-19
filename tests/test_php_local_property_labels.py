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
    ("echo", "print", [10]),
    ("'Bookmark'", "$_GET['book']", [9, 10]),
    ("echo $book", "$copy = $book; echo $book", [9, 10]),
    ("echo $book", "display($book); echo $book", [9, 10]),
    ("echo $book", "refresh(); echo $book", [9, 10]),
    ("echo $book", "if ($_GET['edit']) { $book->label = 'New'; } echo $book", [9, 10]),
    ("Book {", "Book extends Edition {", [9, 10]),
    ("Book {", "Book { function __get($key) { return 'Note'; }", [9, 10]),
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
