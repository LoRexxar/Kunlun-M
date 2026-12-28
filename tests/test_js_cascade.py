"""连续调用只绑定实际被调声明。"""
import pytest

from tests.test_js_semantics import build
from core.graph.javascript import call_bindings


def verify(tmp_path, expression, argument):
    g = build(tmp_path, "function launch(n=17){return function next(x){return n+x}}"
              f"function run(){{return {expression}}}")
    decl, = g.vs.select(name="launch", raw_type="FunctionDeclaration")
    caller, = g.vs.select(name="run", raw_type="FunctionDeclaration")
    first, = g.vs.select(name="launch", raw_type="CallExpression")
    assert [e.source for e in g.es.select(label="use", _target=decl.index)] == [first.index]
    assert len(g.es.select(label="cg", _source=caller.index, _target=decl.index)) == 1
    binding, = call_bindings(g, first.index)
    assert [g.vs[i]["name"] for i in binding.sources] == [argument or "17"]
    assert binding.mode == ("argument" if argument else "default")
    assert [g.vs[e.source]["name"] for e in g.es.select(
        label="dfg", _target=binding.parameter)] == ([argument] if argument else [])
    defaults = g.es.select(label="ast", role="default_argument")
    assert [(e.source, e.target, e["condition"]) for e in defaults] == (
        [] if argument else [(first.index, binding.sources[0], "default")])
    for call in g.vs.select(raw_type="CallExpression"):
        if call.index == first.index:
            continue
        assert not g.es.select(label="use", _source=call.index)
        assert not call_bindings(g, call.index)
        callee, = g.es.select(label="ast", _source=call.index, role="callee")
        source = callee.target
        if g.vs[source]["raw_type"] == "ChainExpression":
            inner, = g.es.select(label="ast", role="expression", _source=source)
            assert len(g.es.select(label="dfg", _source=inner.target, _target=source)) == 1
            source = inner.target
        assert len(g.es.select(label="dfg", _source=source, _target=call.index)) == 1
        for edge in g.es.select(label="ast", _source=call.index, role="arg"):
            assert int(edge["arg_index"]) == 0
            assert len(g.es.select(label="dfg", _source=edge.target, _target=call.index)) == 1


@pytest.mark.parametrize("arg", ["", "8"])
@pytest.mark.parametrize("expr", ["launch({})", "launch({})?.()", "(launch({}))?.(6)",
                                  "launch({})?.page", "launch({})?.(6)?.(2)"])
def test_optional(tmp_path, arg, expr):
    verify(tmp_path, expr.format(arg), arg)


@pytest.mark.parametrize("arg", ["", "8"])
@pytest.mark.parametrize("expr", ["launch({})()", "(launch({}))(6)", "launch({})(6)(2)",
                                  "(launch?.({}))(6)"])
def test_result_call(tmp_path, arg, expr):
    verify(tmp_path, expr.format(arg), arg)


@pytest.mark.parametrize("expr", ["s.book()(2)", "s.book(5)(2)", "s.book()?.(2)"])
def test_method_result(tmp_path, expr):
    g = build(tmp_path, f"function run(s){{return {expr}}}")
    member, = g.vs.select(raw_type="MemberExpression")
    first, = g.es.select(label="ast", role="callee", _target=member.index)
    outer, = g.es.select(label="ast", role="callee", _target=first.source)
    assert g.vs[first.source]["raw_type"] == "CallExpression"
    assert len(g.es.select(label="use", _source=first.source)) == 1
    assert not g.es.select(label="use", _source=outer.source)
    assert not g.es.select(label="use", _source=member.index)
    assert len(g.es.select(label="dfg", _source=first.source, _target=outer.source)) == 1


def test_independent_calls(tmp_path):
    g = build(tmp_path, "function book(i=1){return i} book();book(5);")
    assert [[g.vs[i]["name"] for i in call_bindings(g, c.index)[0].sources]
            for c in g.vs.select(raw_type="CallExpression")] == [["1"], ["5"]]
