"""按语言缓存、任务图持久化和 PHP 数值剪枝的回归测试。"""
import os

import django
import igraph as ig
import pytest

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Kunlun_M.settings_ci")
django.setup()

from core.graph import workspace
from core.graph.graph_analyzer import GraphAnalyzer
from core.graph.graph_io import AstGraphIO
from core.graph.graph_pipeline import build_ast_graph, load_cached_graph, scan_input_digest
from core.graph.sqlite_index import ScanRecord
from core.graph.session import AstGraphSession


def test_mixed_graph_cache_and_workspace(tmp_path, monkeypatch):
    monkeypatch.setattr(workspace, "WORKSPACE_ROOT", str(tmp_path / "workspace"))
    py = tmp_path / "numbers.py"
    php = tmp_path / "arrays.php"
    py.write_text("def python_marker(): return 3\n")
    php.write_text("<?php function php_marker() { return 4; }")
    files = [(p.suffix, {"list": [p.name]}) for p in (py, php)]
    target = str(tmp_path)
    digest = scan_input_digest(target, files)

    def build(language):
        return build_ast_graph(files=files, language=[language], target_directory=target, scan_id=1)

    def functions(graph):
        return {v["name"] for v in graph.vs if v["label"] == "function"}

    build("python")
    assert load_cached_graph(target, ["php"], digest)[0] is None
    build("php")
    for lang, name in (("py", "python_marker"), ("php", "php_marker")):
        graph, _ = load_cached_graph(target, [lang], digest)
        assert functions(graph) == {name}
    build("php")
    info = ScanRecord(workspace.get_workspace_db()).get_by_id(1)
    graph = AstGraphIO(os.path.dirname(info["graph_path"])).load()
    assert functions(graph) == {"python_marker", "php_marker"}
    assert len(graph.vs.select(label_eq="function")) == 2
    assert graph.vcount() == info["node_count"]
    assert set(info["language"].split(",")) == {"php", "python"}
    session = AstGraphSession(workspace.get_scan_dir(1), language=info["language"])
    session.load()
    for path, expected in ((py, "python"), (php, "php")):
        session.query.trace(path.name, 1)
        assert session.query._analyzer.language == expected
    session.close()
    php.write_text("<?php function updated_php_marker() { return 4; }")
    assert load_cached_graph(target, ["php"], scan_input_digest(target, files))[0] is None


def test_legacy_graph_display_and_cache(tmp_path, monkeypatch):
    monkeypatch.setattr(workspace, "WORKSPACE_ROOT", str(tmp_path))
    graph = ig.Graph(n=1)
    graph.vs["name"] = ["old"]
    io = AstGraphIO(workspace.ensure_scan_dir(1))
    meta = io.save(graph)
    ScanRecord(workspace.get_workspace_db()).upsert(1, "php", "target", meta["file_path"])
    assert io.load().vs["name"] == ["old"]
    assert load_cached_graph("target", ["php"], "digest")[0] is None


@pytest.mark.parametrize("expr,numeric", [
    ("($a ?? 1) + $b", False),
    ("($a ?? -1) + $b", False),
    ("$a + $b", False),
    ("$a + 1", True),
    ("($a + 1) + $b", True),
    ("((int)$a) + $b", True),
])
def test_php_numeric_proof(tmp_path, expr, numeric):
    path = tmp_path / "arrays.php"
    path.write_text("<?php function combine($a,$b) { return " + expr + "; }")
    graph = build_ast_graph(files=[(".php", {"list": [str(path)]})], language=["php"])
    plus = graph.vs.select(name_eq="+", type_eq="binary_op")[0]
    assert GraphAnalyzer(graph, language="php")._php_arith_yields_number(plus.index) is numeric
