"""JavaScript 构造、链前求值及声明环境。"""
import pytest

from tests.test_js_semantics import build, result
from core.graph.javascript import chain_steps, call_bindings


@pytest.mark.parametrize("target", ["Book", "shelf.Book", "shelf['Book']"])
@pytest.mark.parametrize("args", ["", "5, 8"])
def test_new_target(tmp_path, target, args):
    g = build(tmp_path, f"function Book(n){{this.id=n}} const shelf={{Book}};"
                       f"new {target}({args}).id; function tail(){{return 11}}")
    ctor, = g.vs.select(raw_type="NewExpression")
    assert ctor["type"] == "new"
    callee, = g.es.select(_source=ctor.index, label="ast", role="callee")
    if target == "Book":
        assert g.vs[callee.target]["name"] == target
    else:
        member, = g.es.select(_target=callee.target, label="member")
        assert g.vs[member.source]["name"] == "shelf"
        right, = g.es.select(_source=callee.target, label="ast", role="right")
        assert g.vs[right.target]["name"].strip("'") == "Book"
    assert sorted((int(e["arg_index"]), g.vs[e.target]["name"])
                  for e in g.es.select(_source=ctor.index, label="ast", role="arg")) == (
        [(0, "5"), (1, "8")] if args else [])
    assert len(g.vs.select(label="function", name="tail")) == 1


@pytest.mark.parametrize("prefix", ["", "new "])
def test_before_optional(tmp_path, prefix):
    g = build(tmp_path, f"function read(){{return {prefix}Book(5)?.id}}")
    step, = chain_steps(g, result(g))
    assert step.guards == (0,)
    assert g.vs[step.receiver]["raw_type"] == ("NewExpression" if prefix else "CallExpression")
    assert len(g.vs.select(raw_type="NewExpression")) == int(bool(prefix))


@pytest.mark.parametrize("expr,expected", [
    ("a.b?.c", [("b", ()), ("c", (1,))]),
    ("a.b()?.c", [("b", ()), ([], ()), ("c", (2,))]),
    ("a['b'](9)?.c", [("b", ()), (["9"], ()), ("c", (2,))]),
    ("a.b(9)?.(8)", [("b", ()), (["9"], ()), (["8"], (2,))]),
    ("getBook()?.b().c", [("b", (0,)), ([], (0,)), ("c", (0,))]),
    ("(a?.b())().c", [("b", (0,)), ([], (0,)), ([], ()), ("c", ())]),
    ("(a?.b)()", [("b", (0,)), ([], ())]),
])
def test_call_order(tmp_path, expr, expected):
    g = build(tmp_path, f"function read(a){{return {expr}}}")
    steps = chain_steps(g, result(g))
    assert [(g.vs[s.key]["name"].strip("'") if s.key is not None else
             [g.vs[i]["name"] for i in s.args], s.guards) for s in steps] == expected
    calls = [s for s in steps if s.key is None]
    for i, call in enumerate(calls):
        edge, = g.es.select(_source=call.node, label="ast", role="callee")
        assert edge.target == call.receiver
        uses = g.es.select(_source=call.node, label="use")
        assert len(uses) == int(i == 0)
        assert all(g.vs[e.target]["name"] != "chain" for e in uses)
    if calls:
        assert not g.es.select(_source=steps[0].node, label="use")


@pytest.mark.parametrize("expr", ["a.b(x?.y)", "a[x?.y]()"])
def test_nested_chain_is_separate(tmp_path, expr):
    g = build(tmp_path, f"function read(a,x){{return {expr}}}")
    assert not any(s.guards for s in chain_steps(g, result(g)))


@pytest.mark.parametrize("body,modes", [
    ("function read({title:undefined}){pick(undefined)}", ["possible"]),
    ("function read({undefined:other}){pick(undefined)}", ["default"]),
    ("function read({x:{y:undefined=3}}){pick(undefined)}", ["possible"]),
    ("const {title:undefined}=book; pick(undefined)", ["possible"]),
    ("class Shelf{read(undefined){pick(undefined)}}", ["possible"]),
    ("class Shelf{static read(undefined){pick(undefined)}}", ["possible"]),
    ("const Shelf=class undefined {read(){pick(undefined)}}", ["possible"]),
    ("const shelf={read(undefined){pick(undefined)}}", ["possible"]),
    ("function read(undefined){return ()=>pick(undefined)}", ["possible"]),
    ("switch(pick(undefined)){case 7:let undefined=1;pick(undefined)}",
     ["default", "possible"]),
    ("switch(1){case 1:pick(undefined);break;case 2:let undefined=1}", ["possible"]),
])
def test_visible_binding(tmp_path, body, modes):
    g = build(tmp_path, "function pick(a=7){return a} {" + body + ";} pick(undefined)")
    calls = g.vs.select(type="call", name="pick")
    for call, expected in zip(calls, modes + ["default"], strict=True):
        binding, = call_bindings(g, call.index)
        arg, = g.es.select(_source=call.index, label="ast", role="arg")
        default, = g.es.select(_source=call.index, label="ast", role="default_argument")
        assert binding.mode == default["condition"] == expected
        local = expected == "possible"
        assert g.vs[arg.target]["undefined_origin"] == ("local" if local else "builtin")
        assert len(g.es.select(_source=arg.target, _target=binding.parameter, label="dfg")) == int(local)
        assert (arg.target in binding.sources) == local
