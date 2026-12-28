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


@pytest.mark.parametrize("default,kind", [("1", "number"), ("2", "number"), ("'1'", "string")])
def test_defaults(tmp_path, default, kind):
    g = build(tmp_path, f"function pick(a={default}){{return a}} pick(); pick(undefined);"
                       "pick(9);pick(null);pick(0);pick(false);pick(other)")
    param, = g.vs.select(label="parameter")
    edge, = g.es.select(_source=param.index, label="ast", role="default")
    assert g.vs[edge.target]["type"] == kind
    from core.graph.javascript import call_bindings
    calls = g.vs.select(type="call", name="pick")
    entries = [call_bindings(g, c.index)[0] for c in calls]
    assert [b.mode for b in entries] == ["default"] * 2 + ["argument"] * 4 + ["possible"]
    assert [g.vs[b.sources[0]]["name"] for b in entries[:6]] == [
        default, default, "9", "null", "0", "false"]
    assert entries[-1].sources == (next(iter(g.vs.select(name="other"))).index, edge.target)
    assert [b.call for b in entries] == calls.indices
    for call, binding in zip(calls, entries):
        assert len(g.es.select(_source=call.index, label="ast", role="default_argument")) == (
            0 if binding.mode == "argument" else 1)


def test_previous_parameter(tmp_path):
    g = build(tmp_path, "function pick(a,b=a){return b} pick(37);pick(41)")
    from core.graph.javascript import call_bindings
    for call, want in zip(g.vs.select(type="call"), ["37", "41"], strict=True):
        first, second = call_bindings(g, call.index)
        assert first.mode == "argument" and second.mode == "default"
        assert first.sources == second.sources and g.vs[first.sources[0]]["name"] == want


def test_shadow_and_effect(tmp_path):
    g = build(tmp_path, "function pick(a=(++count,8)){return a} "
                       "function invoke(undefined){pick(undefined)} pick();pick(null)")
    from core.graph.javascript import call_bindings
    calls = g.vs.select(type="call", name="pick")
    assert [call_bindings(g, c.index)[0].mode for c in calls] == [
        "possible", "default", "argument"]
    assert len(g.vs.select(raw_type="UpdateExpression")) == 1


@pytest.mark.parametrize("expr,expected", [
    ("[...[9,3]]", ["9", "3"]), ("[[9,3]]", ["array"]),
    ("[...[]]", []), ("[[]]", ["array"]),
    ("[1,...[2,3],...[4],5]", ["1", "2", "3", "4", "5"]),
    ("[...[[2],3]]", ["array", "3"]), ("[...[2,2],2]", ["2", "2", "2"]),
])
def test_array(tmp_path, expr, expected):
    g = build(tmp_path, f"function pick(){{return {expr}}}")
    root = result(g)
    assert g.vs[root]["type"] == "array"
    from core.graph.javascript import array_items
    items = array_items(g, root)
    assert [g.vs[i.source]["name"] for i in items] == expected
    assert [i.index for i in items] == list(range(len(expected)))
    assert len(set(i.source for i in items)) == len(expected)


def test_unknown_length(tmp_path):
    g = build(tmp_path, "function pick(a){return [1,...a,3]}")
    from core.graph.javascript import array_items
    first, spread, last = array_items(g, result(g))
    assert (first.index, spread.index, last.index) == (0, 1, None)
    assert spread.spread and not last.spread
    assert g.vs[spread.source]["name"] == "a"
    edge, = g.es.select(_source=spread.node, label="ast", role="operand")
    assert edge.target == spread.source
    assert len(g.es.select(_source=spread.node, _target=result(g), label="dfg")) == 1


def test_other_spread_sites(tmp_path):
    g = build(tmp_path, "function pick(src){send(...src);return {...src}}")
    args = [g.vs[e.target]["name"] for e in g.es if e["label"] == "ast" and e["role"] == "arg"]
    assert args == ["src", "src"]
