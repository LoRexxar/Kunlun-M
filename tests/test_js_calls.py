"""JavaScript 链内调用、词法遮蔽及展开的逐次读取。"""
import pytest

from tests.test_js_semantics import build, result
from core.graph.javascript import chain_steps, call_bindings, array_items


@pytest.mark.parametrize("expr,keys,guards", [
    ("a?.b", ["b"], [(0,)]),
    ("a?.b()", ["b", None], [(0,), (0,)]),
    ("a?.b().c", ["b", None, "c"], [(0,)] * 3),
    ("a?.b?.().c", ["b", None, "c"], [(0,), (0, 1), (0, 1)]),
    ("a?.b()().c", ["b", None, None, "c"], [(0,)] * 4),
    ("(a?.b)().c", ["b", None, "c"], [(0,), (), ()]),
    ("getBook()?.b().c", ["b", None, "c"], [(0,)] * 3),
])
def test_call_steps(tmp_path, expr, keys, guards):
    g = build(tmp_path, f"function read(a){{return {expr}}}")
    steps = chain_steps(g, result(g))
    assert [s.guards for s in steps] == guards
    assert [g.vs[s.key]["name"] if s.key is not None else None for s in steps] == keys
    for s in steps:
        if s.key is None:
            edge, = g.es.select(_source=s.node, label="ast", role="callee")
            assert edge.target == s.receiver
            assert g.vs[s.node]["raw_type"] == "CallExpression"


def test_guarded_argument(tmp_path):
    g = build(tmp_path, "function read(a){return a?.read(count++, 42)}")
    member, call = chain_steps(g, result(g))
    assert call.receiver == member.node
    assert [g.vs[i]["name"] for i in call.args] == ["postfix ++", "42"]
    assert len(g.vs.select(raw_type="UpdateExpression")) == 1
    assert [int(all(values[i] for i in call.guards)) for values in ([False], [True])] == [0, 1]
    assert len(g.es.select(_source=call.node, label="use")) == 1
    assert not g.es.select(_source=member.node, label="use")
