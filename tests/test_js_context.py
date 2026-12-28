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
