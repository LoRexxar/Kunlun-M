"""Lua 的表实体、捕获槽和独立调用结果。"""
import pytest

from tests.test_lua_delivery import build, incoming, origins, returned


@pytest.mark.parametrize("code,want", [
    ("local t={} function add() t.count=13 end add() return t.count", [13]),
    ("local t={} function add() t.count=13 end return t.count", [None]),
    ("local t={} local u=t function add() u.count=16 end "
     "function wrap() add() end wrap() return t.count", [16]),
    ("local t={a=4} local u=t function set() t={a=7} u.b=6 end "
     "local old=t.a set() return old,t.a,u.a,u.b", [4, 7, 4, 6]),
    ("local t={a=4} function set() local t={} t.a=7 end set() return t.a", [4]),
    ("local t={} function set() t.a=14 end do local t={} set() first=t.a end "
     "local middle=t.a t.a=21 return first,middle,t.a", [None, 14, 21]),
])
def test_visible_table(tmp_path, code, want):
    g = build(tmp_path, code)
    assert [origins(g, i) for i in returned(g)] == [[] if n is None else [str(n)] for n in want]


@pytest.mark.parametrize("code,want", [
    ("local t={a=13} return ((t)).a", [13]),
    ("local t=(({a=15})) return (t.a)", [15]),
    ("local t={a=14}; (t).a=17 return t.a", [17]),
    ('local t={a=14} local u=((t)) u.a=18 return t.a,((u))["a"]', [18, 18]),
    ("local n=4 function save() old=((n)) end save() local first=old "
     "n=7 save() return first,old", [4, 7]),
    ("local t={a=9} local u=t return (u.a)", [9]),
])
def test_grouped_value(tmp_path, code, want):
    g = build(tmp_path, code)
    assert [origins(g, i) for i in returned(g)] == [[str(n)] for n in want]
