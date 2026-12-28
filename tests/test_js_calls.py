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


@pytest.mark.parametrize("decl", [
    "", "function extra(undefined){return undefined}", "function extra(){const undefined=7}",
    "{let undefined=2}", "function extra(){function undefined(){}}",
])
def test_builtin_after_scope(tmp_path, decl):
    g = build(tmp_path, f"function pick(p=31){{return p}} {decl} pick(undefined);pick(undefined)")
    calls = g.vs.select(type="call", name="pick")
    assert len(calls) == 2
    for call in calls:
        edge, = g.es.select(_source=call.index, label="ast", role="arg")
        assert not g.es.select(_target=edge.target, label="dfg")
        binding, = call_bindings(g, call.index)
        assert binding.mode == "default" and g.vs[binding.sources[0]]["name"] == "31"
        assert not g.es.select(_source=edge.target, _target=binding.parameter, label="dfg")
        selected, = g.es.select(_source=call.index, label="ast", role="default_argument")
        assert selected["condition"] == "default"


@pytest.mark.parametrize("body", [
    "return pick(undefined)", "function inner(){return pick(undefined)} return inner()",
])
def test_captured_shadow(tmp_path, body):
    g = build(tmp_path, f"function pick(p=5){{return p}} function read(undefined){{{body}}} pick(undefined)")
    calls = g.vs.select(type="call", name="pick")
    for call, mode in zip(calls, ["possible", "default"], strict=True):
        binding, = call_bindings(g, call.index)
        edge, = g.es.select(_source=call.index, label="ast", role="default_argument")
        assert binding.mode == edge["condition"] == mode


def test_other_file(tmp_path):
    from core.graph import graph_pipeline as pipeline
    paths = [tmp_path / "extra.js", tmp_path / "books.js"]
    paths[0].write_text("function read(undefined){return undefined}", encoding="utf8")
    paths[1].write_text("function pick(a=6){return a} pick(undefined)", encoding="utf8")
    g = pipeline.build_ast_graph(files=[(".js", dict(list=list(map(str, paths)), count=2))],
                                 language=["javascript"], target_directory=str(tmp_path))
    assert not pipeline.graph_build_issue(g)
    call, = g.vs.select(type="call", name="pick")
    assert call_bindings(g, call.index)[0].mode == "default"


@pytest.mark.parametrize("expr,actual,want", [
    ("[0,...a,4]", "[2,3]", ["0", "2", "3", "4"]),
    ("[0,...[...a],4]", "[2,3]", ["0", "2", "3", "4"]),
    ("[...[...a,...a],4]", "[7]", ["7", "7", "4"]),
    ("[...[...[...a]],4]", "[]", ["4"]),
    ("[...[1,...a,3],4]", "[[2]]", ["1", "array", "3", "4"]),
    ("[...[a],4]", "[7]", ["a", "4"]),
])
def test_nested_binding(tmp_path, expr, actual, want):
    g = build(tmp_path, f"function read(a){{return {expr}}} read({actual})")
    call, = g.vs.select(type="call", name="read")
    arg, = call_bindings(g, call.index)[0].sources
    mapping = {n.index: arg for n in g.vs.select(label="identifier", name="a")}
    items = array_items(g, result(g), mapping)
    assert [g.vs[i.source]["name"] for i in items] == want
    assert [i.index for i in items] == list(range(len(want)))
    assert all(not i.spread for i in items)
    if want.count("7") == 2:
        assert items[0].source == items[1].source


def test_mixed_length(tmp_path):
    g = build(tmp_path, "function read(a,b){return [...[...a,...b,...a],6]} read([8],other)")
    call, = g.vs.select(type="call", name="read")
    known, = call_bindings(g, call.index)[0].sources
    bound = {n.index: known for n in g.vs.select(label="identifier", name="a")}
    items = array_items(g, result(g), bound)
    assert [(g.vs[i.source]["name"], i.index, i.spread) for i in items] == [
        ("8", 0, False), ("b", 1, True), ("8", None, False), ("6", None, False)]


def test_cyclic_binding(tmp_path):
    g = build(tmp_path, "function read(a){return [...a,6]}")
    arg, = g.vs.select(label="identifier", name="a")
    items = array_items(g, result(g), {arg.index: result(g)})
    assert [(i.spread, i.index) for i in items] == [(True, 0), (False, None)]


@pytest.mark.parametrize("args", ["", "9"])
def test_call_result_is_not_the_same_method(tmp_path, args):
    g = build(tmp_path, f"function read(a){{return a?.open({args})()}}")
    member, first, following = chain_steps(g, result(g))
    assert first.receiver == member.node and following.receiver == first.node
    assert len(g.es.select(_source=first.node, label="use")) == 1
    assert not g.es.select(_source=following.node, label="use")
    assert not g.es.select(_source=member.node, label="use")
    assert len(g.es.select(_source=first.node, _target=following.node, label="dfg")) == 1
