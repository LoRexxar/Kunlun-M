"""TypeScript 调用、参数及更新的实际图关系。"""
import pytest

from tests.test_js_semantics import pipeline
from core.graph.javascript import call_bindings


def build(tmp_path, code, ext=".ts"):
    path = tmp_path / ("book" + ext)
    path.write_text(code, encoding="utf8")
    g = pipeline.build_ast_graph(files=[(ext, dict(list=[str(path)], count=1))],
                                 language=["typescript"], target_directory=str(tmp_path))
    assert not pipeline.graph_build_issue(g)
    return g


@pytest.mark.parametrize("callee", ["pick", "obj.pick", "new Book"])
def test_positions(tmp_path, callee):
    g = build(tmp_path, f"function pick(a:number,/*x*/b:number){{return a}} {callee}(9,/*x*/3,)")
    assert [int(e["index"]) for e in g.es.select(label="own")
            if g.vs[e.target]["label"] == "parameter"] == [0, 1]
    assert [(int(e["arg_index"]), g.vs[e.target]["name"]) for e in g.es.select(label="ast", role="arg")
            if g.vs[e.target]["label"] == "const"] == [(0, "9"), (1, "3")]
    if callee == "pick":
        assert sorted((g.vs[e.source]["name"], g.vs[e.target]["name"]) for e in g.es.select(label="dfg")
                if g.vs[e.target]["label"] == "parameter") == [("3", "b"), ("9", "a")]


@pytest.mark.parametrize("params", ["a", "(a:number,/*x*/b:number)"])
def test_arrow(tmp_path, params):
    g = build(tmp_path, f"const pick={params}=>a")
    assert [int(e["index"]) for e in g.es.select(label="own")
            if g.vs[e.target]["label"] == "parameter"] == ([0] if params == "a" else [0, 1])
