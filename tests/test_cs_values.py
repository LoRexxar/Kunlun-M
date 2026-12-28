"""合成 C# 程序的声明、操作数及实际数据来源。"""
import pytest

from tests.test_js_semantics import pipeline


def build(tmp_path, code):
    f = tmp_path / "Book.cs"
    f.write_text(code, encoding="utf8")
    g = pipeline.build_ast_graph(files=[(".cs", dict(list=[str(f)], count=1))],
                                 language=["csharp"], target_directory=str(tmp_path))
    assert not pipeline.graph_build_issue(g)
    return g


def children(g, v, role):
    return [g.vs[e.target] for e in g.es.select(_source=v.index, label="ast", role=role)]


def sources(g, v):
    return [g.vs[e.source] for e in g.es.select(_target=v.index, label="dfg")]


@pytest.mark.parametrize("role,names", [
    ("condition", [">", ">"]), ("iftrue", ["<ternary>", "a"]), ("iffalse", ["4", "b"]),
])
def test_ternary(tmp_path, role, names):
    g = build(tmp_path, "class C{int f(int a,int b){return a>0 ? /*分*/ (b>0?a:b) : 4;}}")
    assert [x["name"] for v in g.vs.select(type="ternary") for x in children(g, v, role)] == names
