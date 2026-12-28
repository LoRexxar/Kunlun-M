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
