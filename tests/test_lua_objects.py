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


@pytest.mark.parametrize("body", [
    "last=t.a", 'last=t["a"]', "local b=(t) local c=((b).a) last=c",
])
def test_call_read_identity(tmp_path, body):
    g = build(tmp_path, f"local t={{a=19}} local function save() {body} end "
              "save() local first=last t.a=19 save() local second=last "
              "t={a=33} save() return first,second,last")
    constants = [v.index for v in g.vs if v["label"] == "const" and v["type"] == "number"]
    assert len(constants) == 3
    reads = returned(g)
    assert len(reads) == 3
    for read, expected in zip(reads, constants):
        seen, todo = set(), [read]
        while todo:
            i = todo.pop()
            if i not in seen:
                seen.add(i)
                todo.extend(incoming(g, i))
        assert seen.intersection(constants) == {expected}


def test_alias_and_new_field(tmp_path):
    g = build(tmp_path, "local book={} local count=12 local function publish() "
              "local copy=((book)) copy.pages=count saved=((copy).pages) end "
              "publish() local first=saved count=45 publish() return first,saved,book.pages")
    assert [origins(g, i) for i in returned(g)] == [["12"], ["45"], ["45"]]


def test_single_result_call(tmp_path):
    g = build(tmp_path, "function pair() return 4,8 end return (pair())")
    call, = g.vs.select(type="call")
    assert call["single_result"]
    assert origins(g, call.index) == ["4"]


@pytest.mark.parametrize("expr,child", [
    ("(a+b)*2", "+"), ("a-(a-b)", "-"), ("(function() return a end)()", "<lambda>"),
])
def test_grouped_operator_position(tmp_path, expr, child):
    g = build(tmp_path, f"function pick(a,b) return {expr} end")
    # 原有子树的归属序号保留左括号位置，不能因表身份解析而挪动。
    indices = [int(e["index"]) for e in g.es.select(label="own")
               if g.vs[e.target]["name"] == child]
    assert 1 in indices
