"""合成整数函数的图语义。"""
import pytest

from tests.test_js_semantics import pipeline


def build(tmp_path, code):
    f = tmp_path / "Page.kt"
    f.write_text(code + "\n", encoding="utf8")
    g = pipeline.build_ast_graph(files=[(".kt", dict(list=[str(f)], count=1))],
                                 language=["kotlin"], target_directory=str(tmp_path))
    assert not pipeline.graph_build_issue(g)
    return g


def children(g, v, role):
    return [g.vs[e.target] for e in g.es.select(_source=v.index, label="ast", role=role)]


def sources(g, v):
    return [g.vs[e.source] for e in g.es.select(_target=v.index, label="dfg")]


@pytest.mark.parametrize("expr", ["n++", "++n", "n--", "--n", "-n"])
def test_update(tmp_path, expr):
    g = build(tmp_path, f"fun book(a:Int):Int {{\n var n=a\n val v={expr}\n return v*10+n\n}}")
    op, = g.vs.select(type="unary_op")
    old, = children(g, op, "operand")
    decl, = sources(g, old)
    assert decl["name"] == "n" and op["name"] == expr.replace("n", "")
    read, = children(g, g.vs.find(name="+"), "rhs")
    if expr == "-n":
        assert not children(g, op, "writeback") and sources(g, read) == [decl]
        return
    write, = children(g, op, "writeback")
    assert sources(g, write) == [old] and sources(g, read) == [write]
    assert children(g, op, "result") == ([old] if expr.startswith("n") else [write])
