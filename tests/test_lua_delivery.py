"""Lua 的成员、词法绑定和读值。"""
import os

import django
import igraph as ig
import pytest

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Kunlun_M.settings_ci")
django.setup()

from core.graph import graph_pipeline as pipeline
from core.graph.edge_builders.dfg import DataFlowBuilder


def build(tmp_path, code):
    source = tmp_path / "books.lua"
    source.write_text(code, encoding="utf8")
    g = pipeline.build_ast_graph(files=[(".lua", dict(list=[str(source)], count=1))],
                                 language=["lua"], target_directory=str(tmp_path))
    assert not pipeline.graph_build_issue(g)
    return g


def incoming(g, target):
    return [e.source for e in g.es if e.target == target and e["label"] == "dfg"]


@pytest.mark.parametrize("kind", ["property", "array_offset", None])
@pytest.mark.parametrize("reverse", [True, False])
def test_member_edges(kind, reverse):
    g = ig.Graph(2, directed=True)
    g.vs["type"] = ["variable"] * 2
    g.vs["label"] = ["identifier"] * 2
    g.vs["name"] = ["book", "page"]
    edges = [(0, 1, "member", kind), (0, 1, "ast", "property"), (1, 0, "member", "array_offset")]
    for s, t, label, access in edges[::(-1 if reverse else 1)]:
        g.add_edge(s, t, label=label, index=0, role="", access_type=access)
    reader = DataFlowBuilder()
    reader.build(g, language="php")
    assert incoming(g, 1) == ([0] if kind == "property" else [])
    assert not incoming(g, 0)


def test_no_column():
    g = ig.Graph(2, directed=True)
    g.vs["type"] = ["variable"] * 2
    g.vs["label"] = ["identifier"] * 2
    g.vs["name"] = ["shelf", "index"]
    g.add_edge(0, 1, label="member", index=0)
    DataFlowBuilder().build(g, language="lua")
    assert not incoming(g, 1)


@pytest.mark.parametrize("expr,expected", [
    ("a:f(b)", ["a", "b"]), ("a.f(b)", ["b"]), ("factory():f(b)", ["factory", "b"]),
])
def test_call(tmp_path, expr, expected):
    g = build(tmp_path, f"function pick(a,b) return {expr} end")
    call = g.vs.find(name=expr[:-3], type="call").index
    args = sorted((int(e["arg_index"]), e.target) for e in g.es
                  if e.source == call and e["label"] == "ast" and e["role"] == "arg")
    assert [(i, g.vs[t]["name"]) for i, t in args] == list(enumerate(expected))
    assert sorted(incoming(g, call)) == sorted(t for _, t in args)
    assert len(g.vs.select(name="factory", type="call")) == int("factory" in expected)


def test_index(tmp_path):
    g = build(tmp_path, "function pick(t,k) return t[k] end")
    member, = g.es.select(label="member")
    assert member["access_type"] == "array_offset"
    assert not incoming(g, member.target)


def returned(g):
    return [e.target for e in g.es if e["label"] == "ast" and e["role"] == "value"
            and g.vs[e.source]["label"] == "return"]


@pytest.mark.parametrize("body,expr,expected", [
    ("local t={a=1}", "t.a", ["1"]),
    ("local t={b=1}", "t.a", []),
    ("local t={a=3,b=6}", 't["a"]', ["3"]),
    ("local t={['a']=7}", "t.a", ["7"]),
    ("local book={pages=9} local other={pages=8}", "book.pages", ["9"]),
    ("local book={pages=9}", "book[k]", []),
    ("local book={[k]=9}", "book.k", []),
    ("local pages=5", "external.pages", []),
])
def test_field(tmp_path, body, expr, expected):
    g = build(tmp_path, f"function pick(k) {body} return {expr} end")
    read, = returned(g)
    assert [g.vs[i]["name"] for i in incoming(g, read)] == expected


def origins(g, vid):
    seen = set()
    work = [vid]
    while work:
        node = work.pop()
        if node not in seen:
            seen.add(node)
            work.extend(incoming(g, node))
    return sorted(g.vs[i]["name"] for i in seen if g.vs[i]["label"] == "const")


@pytest.mark.parametrize("outer,inner,expected", [
    ("", "local ", ["1", "0"]), ("", "", ["1", "1"]),
    ("local ", "local ", ["1", "0"]), ("local ", "", ["1", "1"]),
])
def test_writeback(tmp_path, outer, inner, expected):
    code = f"{outer}a=0\nfunction pick()\n {inner}a=1\n return a\nend\npick()\nreturn a"
    g = build(tmp_path, code)
    assert [origins(g, v) for v in returned(g)] == [[n] for n in expected]
    assert all(len(incoming(g, v)) == 1 for v in returned(g))


@pytest.mark.parametrize("body,expected", [
    ("local book=17 do local book=book saved=book end return saved,book", ["17", "17"]),
    ("local x=3 do local x=5 do x=9 end saved=x end return saved,x", ["9", "3"]),
    ("local shelf=7 do shelf=21 end return shelf", ["21"]),
    ("local a,b=3,9 local a,b=b,a return a,b", ["9", "3"]),
    ("local size=12 function set() size=44 end return size", ["12"]),
    ("local n=8 function set() n=17 end do local n=4 set() saved=n end return saved,n", ["4", "17"]),
])
def test_bindings(tmp_path, body, expected):
    g = build(tmp_path, body)
    assert [origins(g, v) for v in returned(g)] == [[n] for n in expected]


def test_table_is_not_call(tmp_path):
    g = build(tmp_path, "local shelf={size=5} return shelf.size")
    assert not g.es.select(label="use")
    assert not g.es.select(label="cg")


@pytest.mark.parametrize("expr", ["false", "true", "nil"])
def test_local_literal(tmp_path, expr):
    g = build(tmp_path, f"local page={expr} return page")
    read, = returned(g)
    assert origins(g, read) == [expr]


def test_local_initializer_reads_outer(tmp_path):
    g = build(tmp_path, "local line=9 do local line=line saved=line end return line")
    outer, inner, use, _, result = g.vs.select(name="line")
    assert incoming(g, use.index) == [outer.index]
    assert incoming(g, inner.index) == [use.index]
    assert incoming(g, result.index) == [outer.index]
