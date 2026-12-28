"""类型擦除、逐字段取值、计算位置与绑定范围。"""
import pytest

from tests.test_ts_values import build, call_bindings


@pytest.mark.parametrize("prefix,slot", [("", 0), ("this:void,/*页*/", 0), ("{x}:any,", 1)])
def test_runtime_slots(tmp_path, prefix, slot):
    g = build(tmp_path, f"function pick({prefix}a:number,b=7){{return b}} pick(9,3)")
    call, = g.vs.select(type="call")
    assert [(g.vs[e.target]["name"], int(e["index"])) for e in g.es.select(label="own")
            if g.vs[e.target]["label"] == "parameter"] == [("a", slot), ("b", slot + 1)]
    assert [g.vs[b.sources[0]]["name"] for b in call_bindings(g, call.index)] == (
        ["3", "7"] if slot else ["9", "3"])


@pytest.mark.parametrize("arg,mode", [("", "default"), ("undefined", "default"),
                                     ("{x:9,y:undefined}", "argument"), ("{y:9,x:9}", "argument")])
def test_field_root(tmp_path, arg, mode):
    g = build(tmp_path, f"function pick(t={{x:7,y:2}}){{return [t.x++,t.x,t.y]}}pick({arg})")
    b, = call_bindings(g, g.vs.select(type="call")[0].index)
    root, = b.sources
    assert b.mode == mode and g.vs[root]["type"] == "object"
    from core.graph.typescript import field_source, update_parts
    x, y = (field_source(g, root, k) for k in "xy")
    assert x != y and g.vs[x]["name"] == ("9" if mode == "argument" else "7")
    write = update_parts(g, g.vs.select(type="update")[0].index).write
    assert [g.vs[e.target]["name"] for e in g.es.select(label="dfg", _source=write)] == ["x"]


def test_field_identity(tmp_path):
    g = build(tmp_path, "function pick(t:any){return t.x} pick({x:2,x:4});pick({x:8});pick({x:3,[k]:5})")
    from core.graph.typescript import field_source
    roots = [call_bindings(g, c.index)[0].sources[0] for c in g.vs.select(type="call")]
    assert [g.vs[field_source(g, r, "x")]["name"] for r in roots[:2]] == ["4", "8"]
    assert field_source(g, roots[2], "x") is None


@pytest.mark.parametrize("expr,slot", [("i=1", 1), ("i*=2", 4), ("i-=1", 1), ("i+=0", 2),
                                       ("i+=d", None), ("i/=3", None), ("i+=i++", 4)])
def test_computed(tmp_path, expr, slot):
    g = build(tmp_path, f"function pick(a:number[],d:any){{let i=2;{expr};a[i]++;"
                        "return [a[0],a[1],a[2],a[3],a[4]]}")
    from core.graph.typescript import update_parts
    updates = [update_parts(g, x.index) for x in g.vs.select(type="update")]
    assert len(updates) == 1 + int("++" in expr)
    items = [e.target for e in g.es.select(label="ast", role="item")]
    assert [items.index(e.target) for e in g.es.select(label="dfg", _source=updates[-1].write)
            if e.target in items] == ([] if slot is None else [slot])


@pytest.mark.parametrize("body,mode", [
    ("const {x:undefined}=obj;", "possible"),
    ("const {undefined:x}=obj;", "default"),
    ("const [undefined]=xs;", "possible"),
    ("{var undefined=13}", "possible"),
    ("{let undefined=13}", "default"),
    ("function inner(){var undefined=13}", "default"),
])
def test_origin(tmp_path, body, mode):
    g = build(tmp_path, "function pick(a=7){return a} function wrap(){"
              + body + "return pick(undefined)} pick(undefined)")
    assert [call_bindings(g, c.index)[0].mode for c in g.vs.select(
        name="pick", type="call")] == [mode, "default"]


def test_default_write_identity(tmp_path):
    g = build(tmp_path, "let ticks=0;function pick(p=++ticks){return [p,ticks]}"
              "function other(){let ticks=99;return ticks}pick();pick(9);pick(undefined);pick(0)")
    from core.graph.typescript import update_parts
    action, = g.vs.select(type="update")
    u = update_parts(g, action.index)
    outer, local = g.vs.select(name="ticks", raw_type="variable_declarator")
    returned = g.es.select(label="ast", role="item")[1].target
    for point in (u.operand, returned):
        assert g.es.select(label="dfg", _source=outer.index, _target=point)
        assert not g.es.select(label="dfg", _source=local.index, _target=point)
    calls = g.vs.select(type="call")
    assert [(e.source, e["condition"]) for e in g.es.select(
        label="ast", role="default_argument", _target=action.index)] == [
            (calls[0].index, "default"), (calls[2].index, "default")]
    assert not g.es.select(label="dfg", _source=u.write, _target=returned)
