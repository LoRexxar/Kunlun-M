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
