"""TypeScript 调用、参数及更新的实际图关系。"""
import pytest

from tests.test_js_semantics import pipeline
from core.graph.javascript import call_bindings


def build(tmp_path, code, ext=".ts"):
    path = tmp_path / ("book" + ext)
    path.write_text(code, encoding="utf8")
    g = pipeline.build_ast_graph(files=[(ext, dict(list=[str(path)], count=1))],
                                 language=["typescript"], target_directory=str(tmp_path))
    assert not pipeline.graph_build_issue(g)
    return g


@pytest.mark.parametrize("callee", ["pick", "obj.pick", "new Book"])
def test_positions(tmp_path, callee):
    g = build(tmp_path, f"function pick(a:number,/*x*/b:number){{return a}} {callee}(9,/*x*/3,)")
    assert [int(e["index"]) for e in g.es.select(label="own")
            if g.vs[e.target]["label"] == "parameter"] == [0, 1]
    assert [(int(e["arg_index"]), g.vs[e.target]["name"]) for e in g.es.select(label="ast", role="arg")
            if g.vs[e.target]["label"] == "const"] == [(0, "9"), (1, "3")]
    if callee == "pick":
        assert sorted((g.vs[e.source]["name"], g.vs[e.target]["name"]) for e in g.es.select(label="dfg")
                if g.vs[e.target]["label"] == "parameter") == [("3", "b"), ("9", "a")]


@pytest.mark.parametrize("params", ["a", "(a:number,/*x*/b:number)"])
def test_arrow(tmp_path, params):
    g = build(tmp_path, f"const pick={params}=>a")
    assert [int(e["index"]) for e in g.es.select(label="own")
            if g.vs[e.target]["label"] == "parameter"] == ([0] if params == "a" else [0, 1])


@pytest.mark.parametrize("arg,mode", [("", "default"), ("undefined", "default"),
                                      ("null", "argument"), ("0", "argument"),
                                      ("9", "argument"), ("u", "possible")])
def test_default(tmp_path, arg, mode):
    g = build(tmp_path, f"function pick(a:number=7){{return a}} pick({arg})")
    call, = g.vs.select(type="call")
    b, = call_bindings(g, call.index)
    assert b.mode == mode
    assert [g.vs[i]["name"] for i in b.sources] == (
        ["7"] if mode == "default" else [arg, "7"] if mode == "possible" else [arg])
    assert [e["condition"] for e in g.es.select(label="ast", role="default_argument")] == (
        [] if mode == "argument" else [mode])


def test_shadow(tmp_path):
    g = build(tmp_path, "function pick(a=7){return a} function f(undefined:any){pick(undefined)} pick(undefined)")
    assert [call_bindings(g, c.index)[0].mode for c in g.vs.select(type="call")] == ["possible", "default"]


def test_prior(tmp_path):
    g = build(tmp_path, "function pick(a=5,b=a){return b} pick();pick(11);pick(1,0)")
    assert [[g.vs[b.sources[0]]["name"] for b in call_bindings(g, c.index)]
            for c in g.vs.select(type="call")] == [["5", "5"], ["11", "11"], ["1", "0"]]


@pytest.mark.parametrize("expr,delta,old", [("a++", 1, True), ("--a", -1, False),
                                            ("a--", -1, True), ("++a", 1, False)])
def test_update(tmp_path, expr, delta, old):
    g = build(tmp_path, f"function pick(a:number){{return [{expr},a]}} pick(9)")
    action, = g.vs.select(raw_type="update_expression")
    from core.graph.typescript import update_parts
    u = update_parts(g, action.index)
    assert u.delta == delta and u.result == (u.operand if old else u.write)
    assert len(g.es.select(label="dfg", _source=u.operand, _target=u.write)) == 1
    assert len(g.es.select(label="dfg", _source=u.result, _target=action.index)) == 1
    array, = g.vs.select(type="array")
    first, last = g.es.select(_source=array.index, label="ast", role="item")
    assert first.target == action.index
    assert [e.source for e in g.es.select(label="dfg", _target=last.target)] == [u.write]


@pytest.mark.parametrize("expr,count", [("a++,++a,a", 2), ("a.pages--,a.pages", 1),
                                         ("a[i++]++,a[0],a[1],i", 2)])
def test_after(tmp_path, expr, count):
    g = build(tmp_path, f"function pick(a:any){{let i=0;return [{expr}]}}")
    assert len(g.vs.select(raw_type="update_expression")) == count
    from core.graph.typescript import update_parts
    writes = [update_parts(g, n.index).write for n in g.vs.select(raw_type="update_expression")]
    items = [e.target for e in g.es.select(label="ast", role="item")]
    assert len(items) == len(expr.split(","))
    assert g.es.select(label="dfg", _source_in=writes, _target=items[1])
    if count == 2:
        assert g.es.select(label="dfg", _source_in=writes, _target=items[-1])


def test_jsx(tmp_path):
    g = build(tmp_path, "const view=<span>{3}</span>", ".tsx")
    assert len(g.vs.select(name="3")) == 1


def test_unknown_spread(tmp_path):
    g = build(tmp_path, "function pick(a=4,b=6){return a} pick(...xs,3)")
    call, = g.vs.select(type="call")
    assert [b.mode for b in call_bindings(g, call.index)] == ["possible", "possible"]
    assert not [e for e in g.es.select(label="dfg") if g.vs[e.target]["label"] == "parameter"]


def test_conditional_update(tmp_path):
    g = build(tmp_path, "let n=0;function pick(a=++n){return a} pick();pick(9);pick(undefined);pick(0)")
    calls = g.vs.select(type="call")
    action, = g.vs.select(raw_type="update_expression")
    assert [e.source for e in g.es.select(label="ast", role="default_argument",
                                         _target=action.index)] == [calls[0].index, calls[2].index]
