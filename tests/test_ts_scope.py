"""块、字段和循环头的声明身份与写回。"""
import pytest

from tests.test_ts_values import build, call_bindings
from core.graph.typescript import update_parts


def origins(g, point):
    return [e.source for e in g.es.select(label="dfg", type="same", _target=point)]


@pytest.mark.parametrize("body,slot", [("let i=2;", 0), ("const i=2;{let i=1;}", 0),
                                       ("i++;", 1), ("i+=2;", 2), ("let j=1;", 0)])
def test_slot(tmp_path, body, slot):
    g = build(tmp_path, f"function f(a:any){{let i=0;{{{body}}}a[i]++;return [a[0],a[1],a[2]]}}")
    u = update_parts(g, g.vs.select(type="update")[-1].index)
    items = [e.target for e in g.es.select(label="ast", role="item")]
    assert [i for i in items if u.write in origins(g, i)] == [items[slot]]
    if not slot:
        assert origins(g, g.vs.select(name="i")[-1].index) == [g.vs.select(name="i")[0].index]


@pytest.mark.parametrize("body", ["let a=3;", "let a=3;a++;", "let a=3;{let a=4;a--;}"])
def test_scalar(tmp_path, body):
    g = build(tmp_path, f"function f(a:number){{a++;{{{body}}}return a}}")
    assert origins(g, g.vs.select(name="a")[-1].index) == [update_parts(g, g.vs.select(type="update")[0].index).write]


def test_receiver(tmp_path):
    g = build(tmp_path, "function f(a:any){a.x++;{let a={x:5};a.x--}return a.x}")
    assert origins(g, g.vs.select(name="a")[-1].index) == [g.vs.select(label="parameter")[0].index]
    assert origins(g, g.vs.select(name="x")[-1].index) == [update_parts(g, g.vs.select(type="update")[0].index).write]


@pytest.mark.parametrize("write,read,hit", [
    ("a.x", "a['x']", True), ('a["x"]', "a.x", True), ("a['x']", 'a["x"]', True),
    ("a.x", "a.x", True), ("a.x", "b.x", False), ("a.x", "a.y", False),
    ("a[k]", "a[k]", False), ("a.x", r"a['\x78']", False),
])
def test_field_keys(tmp_path, write, read, hit):
    g = build(tmp_path, f"function f(a:any,b:any,k:string){{{write}++;return {read}}}")
    root, = g.es.select(label="ast", role="value")
    update = update_parts(g, g.vs.select(type="update")[0].index)
    assert (update.write in origins(g, root.target)) == hit


@pytest.mark.parametrize("body,mode", [
    ("for(let undefined=2;undefined<4;undefined++){pick(undefined)}", "possible"),
    ("for(const undefined in obj){pick(undefined)}", "possible"),
    ("for(const undefined in obj){} pick(undefined)", "default"),
    ("for(var undefined of xs){} pick(undefined)", "possible"),
    ("for(const {p:undefined} of xs){pick(undefined)}", "possible"),
    ("for(const {undefined:p} of xs){pick(undefined)}", "default"),
    ("for(const [undefined] of xs){pick(undefined)}", "possible"),
    ("function nested(){for(var undefined in obj){}} pick(undefined)", "default"),
    ("for(undefined of xs){pick(undefined)}", "default"),
])
def test_loop_binding(tmp_path, body, mode):
    g = build(tmp_path, "function pick(a=7){return a} function wrap(){"
              + body + "} pick(undefined)")
    calls = g.vs.select(type="call", name="pick")
    assert [call_bindings(g, c.index)[0].mode for c in calls] == [mode, "default"]


@pytest.mark.parametrize("gap", ["", "other();"])
def test_assignment_survives_call(tmp_path, gap):
    g = build(tmp_path, f"function f(a:number){{a=3;{gap}return a}}")
    written, = g.es.select(label="ast", role="lhs")
    returned, = g.es.select(label="ast", role="value")
    assert origins(g, returned.target) == [written.target]
