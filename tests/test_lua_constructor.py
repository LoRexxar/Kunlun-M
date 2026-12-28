"""Lua 直接调用的词法目标和每次构造表的字段来源。"""
import pytest

from tests.test_lua_delivery import build, incoming, origins, returned


@pytest.mark.parametrize("body,decl,result", [
    ("put()", 0, "9"),
    ("(put)()", 0, "9"),
    ("((put))()", 0, "9"),
    ("", None, "4"),
    ("do local function put() n=13 end; (put)() end", 1, "13"),
    ("do local function put() n=13 end end; (put)()", 0, "9"),
])
def test_lexical_call(tmp_path, body, decl, result):
    g = build(tmp_path, f"local n=4 local function put() n=9 end; {body} return n")
    functions = g.vs.select(label="function", name="put")
    expected = [] if decl is None else [functions[decl].index]
    for label in ("use", "cg"):
        assert [e.target for e in g.es if e["label"] == label] == expected
    assert origins(g, returned(g)[0]) == [result]


@pytest.mark.parametrize("expr", ["n", "(n)", "((n))", "source.x", "((source).x)"])
def test_fresh_fields(tmp_path, expr):
    g = build(tmp_path, f"""
        local n=4 local source={{x=4}} local t
        local function set() t={{["a"]={expr}, b=31}} end
        set() local first=t
        n=9 source.x=9 set() local second=t
        n=17 source.x=17 ; ((set))()
        return first.a,second.a,t.a,t.b
    """)
    assert [origins(g, r) for r in returned(g)] == [["4"], ["9"], ["17"], ["31"]]


def test_equal_writes(tmp_path):
    g = build(tmp_path, """
        local n=12 local t
        local function store() t={a=(n)} end
        store() local first=t
        n=12 store() return first.a,t.a
    """)
    constants = g.vs.select(label="const", name="12").indices
    assert len(constants) == len(returned(g)) == 2
    for read, expected in zip(returned(g), constants):
        seen, todo = set(), [read]
        while todo:
            i = todo.pop()
            seen.add(i)
            todo.extend(set(incoming(g, i)) - seen)
        assert seen.intersection(constants) == {expected}


def test_constructor_order(tmp_path):
    g = build(tmp_path, """
        local x=4 local previous=1
        local function bump() previous=x x=7 end
        local t={a=x, ignored=bump(), b=x}
        return t.a,t.b,previous
    """)
    assert [origins(g, r) for r in returned(g)] == [["4"], ["7"], ["4"]]
