"""按 Go 原生角色和数据来源核验切片、字段及返回位置。"""
import pytest

from tests.test_js_semantics import pipeline


def build(tmp_path, body):
    path = tmp_path / "Book.go"
    path.write_text("package book\n" + body + "\n", encoding="utf8")
    g = pipeline.build_ast_graph(files=[(".go", dict(list=[str(path)], count=1))],
                                 language=["go"], target_directory=str(tmp_path))
    assert not pipeline.graph_build_issue(g)
    return g


def result(g):
    ret = g.vs.select(raw_type="ReturnStatement")[-1]
    edge, = g.es.select(label="ast", role="value", _source=ret.index)
    return edge.target


def sources(g, target):
    return [e.source for e in g.es.select(label="dfg", _target=target)]


@pytest.mark.parametrize("expr,roles", [
    ("s[:]", {}), ("s[0:]", {"low": "0"}), ("s[:2]", {"high": "2"}),
    ("s[2:]", {"low": "2"}), ("s[1:3:3]", {"low": "1", "high": "3", "max": "3"}),
    ("s[i:j:k]", {"low": "i", "high": "j", "max": "k"}),
])
def test_slice(tmp_path, expr, roles):
    g = build(tmp_path, "func part(s []int,i,j,k int) []int{return " + expr + "}")
    root = result(g)
    assert g.vs[root]["raw_type"] == "slice_expression"
    from core.graph.go import slice_parts
    parts = slice_parts(g, root)
    assert {k: g.vs[i]["name"] for k, i in parts.items()} == dict(roles, operand="s")
    assert sorted(sources(g, root)) == sorted(parts.values())
    for vid in parts.values():
        if g.vs[vid]["label"] == "identifier":
            param, = g.vs.select(label="parameter", name=g.vs[vid]["name"])
            assert sources(g, vid) == [param.index]


def test_plain_return(tmp_path):
    g = build(tmp_path, "func part(s []int) []int{return s}")
    assert g.vs[result(g)]["name"] == "s"


@pytest.mark.parametrize("expr,value,zero", [
    ("Page{top:13}.top", "13", False), ("Page{next:13}.top", "0", True),
    ("Page{top:0,next:13}.top", "0", False), ("Page{5,13}.top", "5", False),
    ("Page{next:13,top:5}.top", "5", False), ("Shelf{p:Page{next:13},top:5}.p.top", "0", True),
    ("Page{top:5,next:5}.next", "5", False),
])
def test_projection(tmp_path, expr, value, zero):
    g = build(tmp_path, "type Page struct{top,next int}\ntype Shelf struct{p Page;top int}\n"
              "func read() int{return " + expr + "}")
    read = result(g)
    assert len(g.vs.select(raw_type="FieldDeclaration")) == 4
    from core.graph.go import field_source
    obj, decl, source = field_source(g, read)
    assert g.vs[obj]["go_type"] == "Page"
    assert g.vs[decl]["name"] == expr.split(".")[-1]
    assert g.vs[source]["name"] == value
    assert (g.vs[source]["raw_type"] == "zero_value") == zero
    assert sources(g, read) == [source]
    if ".next" in expr:
        assert source == g.vs.select(name="5")[-1].index


def test_unknown_struct(tmp_path):
    g = build(tmp_path, "func read() int{return Unknown{other:3}.count}")
    assert not sources(g, result(g))
