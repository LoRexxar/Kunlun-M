"""JavaScript 语义关系与按调用读取。"""
import os

import django
import pytest

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Kunlun_M.settings_ci")
django.setup()

from core.graph import graph_pipeline as pipeline


def build(tmp_path, source):
    path = tmp_path / "shelf.js"
    path.write_text(source, encoding="utf8")
    g = pipeline.build_ast_graph(files=[(".js", dict(list=[str(path)], count=1))],
                                 language=["javascript"], target_directory=str(tmp_path))
    assert not pipeline.graph_build_issue(g)
    return g


def result(g):
    return next(e.target for e in g.es if e["label"] == "ast" and e["role"] == "value"
                and g.vs[e.source]["label"] == "return")


@pytest.mark.parametrize("expr,guards", [
    ("a.b", [()]), ("a?.b", [(0,)]), ("a?.b.c", [(0,), (0,)]),
    ("(a?.b).c", [(0,), ()]), ("a?.b?.c", [(0,), (0, 1)]),
])
def test_chain(tmp_path, expr, guards):
    g = build(tmp_path, f"function pick(a){{return {expr}}}")
    members = [e for e in g.es if e["label"] == "member"]
    assert len(members) == len(guards)
    from core.graph.javascript import chain_steps
    steps = chain_steps(g, result(g))
    assert [step.guards for step in steps] == guards
    assert [g.vs[s.key]["name"] for s in steps] == ["b", "c"][:len(guards)]
    assert all((s.receiver, s.node) in [(e.source, e.target) for e in members] for s in steps)


def test_key_and_call(tmp_path):
    g = build(tmp_path, "function pick(){return getBook()?.[(count++, 'pages')]?.(x)}")
    assert len(g.vs.select(name="getBook", type="call")) == 1
    from core.graph.javascript import chain_steps
    key, call = chain_steps(g, result(g))
    assert key.computed and key.guards == (0,) and call.guards == (0, 1)
    assert g.vs[key.key]["type"] == "sequence"
    assert [g.vs[i]["name"] for i in call.args] == ["x"]
    assert len(g.vs.select(raw_type="UpdateExpression")) == 1
