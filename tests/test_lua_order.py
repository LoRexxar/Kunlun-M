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
