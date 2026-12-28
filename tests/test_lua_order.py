"""Lua 写点、调用上下文和列表顺序。"""
import pytest

from tests.test_lua_delivery import build, incoming, origins, returned


@pytest.mark.parametrize("code,want", [
    ("local t={a=1} local old=t.a t.a=9 return old,t.a", [1, 9]),
    ('local t={} t["pages"]=18 return t.pages', [18]),
    ('local t={a=2,b=8} t.a,t.b=t.b,t.a return t["a"],t.b', [8, 2]),
    ("local t={a=3} local u=t t.a=6 t={a=7} return u.a,t.a", [6, 7]),
    ("local t={a=3} do local t={a=5} t.a=7 saved=t.a end return saved,t.a", [7, 3]),
    ("local t={a=4} local u={a=7} u.a=9 return t.a,u.a", [4, 9]),
    ("local t={a=4} t.a=6 t.a=8 return t.a", [8]),
    ("local t={b=4} return t.a", [None]),
])
def test_field_order(tmp_path, code, want):
    g = build(tmp_path, code)
    assert [origins(g, i) for i in returned(g)] == [[] if x is None else [str(x)] for x in want]
    for e in g.es.select(label="ast", role="lhs"):
        if g.vs[e.target]["raw_type"] in ("dot_index_expression", "bracket_index_expression"):
            assert len(incoming(g, e.target)) == 1


@pytest.mark.parametrize("suffix,want", [
    ("size=17 save() return saved", [17]),
    ("save() size=17 return saved", [6]),
    ("local size=17 save() return saved", [6]),
    ("size=17 do local size=29 save() end return saved", [17]),
    ("size=17 return saved", [2]),
    ("save() local a=saved size=17 save() local b=saved size=31 save() return a,b,saved",
     [6, 17, 31]),
    ("function change() size=42 end change() save() return saved", [42]),
    ("function change() size=44 end save(change()) return saved", [44]),
])
def test_capture(tmp_path, suffix, want):
    g = build(tmp_path, "local size=6 local saved=2 local function save() saved=size end " + suffix)
    assert [origins(g, i) for i in returned(g)] == [[str(x)] for x in want]


@pytest.mark.parametrize("code", [
    "local a,b=8,26 return a,b",
    "local a, --[[列名]] b=8,26 return a,b",
    "local a,b=8, --[[数值]] 26 return a,b",
    "local a,b=26,8 a,b=b, -- 互换\na return a,b",
    "local a,b=8,26 return a, --[[第二列]] b",
])
def test_list_order(tmp_path, code):
    g = build(tmp_path, code)
    assert [origins(g, i) for i in returned(g)] == [["8"], ["26"]]
    assert [int(e["index"]) for e in g.es.select(label="ast", role="value")] == [0, 1]


@pytest.mark.parametrize("callee,want", [
    ("x:f", ["x", "7", "9"]), ("x.f", ["7", "9"]),
    ("books():f", ["books", "7", "9"]), ("books().f", ["7", "9"]),
])
def test_argument_order(tmp_path, callee, want):
    from core.graph.edge_builders.dfg import DataFlowBuilder

    g = build(tmp_path, f"return {callee}(--[[页]]7, -- 卷\n9)")
    call, = returned(g)
    reader = DataFlowBuilder()
    reader.build(g.copy(), language="lua", phase=2)
    args = reader._get_ast_children_by_arg_index(call)
    assert {i: g.vs[t]["name"] for i, t in args.items()} == dict(enumerate(want))
    assert len(g.vs.select(name="books", type="call")) == int("books" in callee)
