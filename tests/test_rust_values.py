"""Rust 整数模式、结果与词法绑定。"""
import pytest

from tests.test_js_semantics import pipeline


def graph(tmp_path, body):
    path = tmp_path / "book.rs"
    path.write_text("fn read(p:i32,q:i32)->i32{" + body + "}", encoding="utf8")
    g = pipeline.build_ast_graph(files=[(".rs", dict(list=[str(path)], count=1))],
                                 language=["rust"], target_directory=str(tmp_path))
    assert not pipeline.graph_build_issue(g)
    return g


def child(g, node, role):
    edge, = g.es.select(_source=node.index, label="ast", role=role)
    return g.vs[edge.target]


def source(g, node):
    edge, = g.es.select(_target=node.index, label="dfg")
    return g.vs[edge.source]


def test_explicit(tmp_path):
    g = graph(tmp_path, "return p;")
    assert child(g, g.vs.find(label="return"), "value")["name"] == "p"


@pytest.mark.parametrize("result", ["p", "q", "{let r=q;r}"])
def test_tail(tmp_path, result):
    g = graph(tmp_path, "match p {1|3 if q>0=>" + result + ",_=>4}")
    match = child(g, g.vs.find(label="return"), "value")
    from core.graph.rust import match_arms
    first, last = match_arms(g, match.index)
    assert [g.vs[i]["name"] for i in first.patterns] == ["1", "3"]
    assert g.vs[first.guard]["name"] == ">"
    assert g.vs[first.value]["name"] == ("r" if result.startswith("{") else result)
    assert last.default and g.vs[last.value]["name"] == "4"


def test_guard(tmp_path):
    g = graph(tmp_path, "match p {v if v>q=>v,_=>q}")
    decl, = g.vs.select(raw_type="pattern_binding")
    assert source(g, decl)["name"] == "p"
    assert [source(g, v).index for v in g.vs.select(name="v") if v != decl] == [decl.index]*2
