"""只用合成的 C 翻译单元检查生产图和直接边。"""
import pytest

from tests.test_js_semantics import pipeline


def build(tmp_path, *units):
    paths = []
    for index, source in enumerate(units):
        path = tmp_path / f"shelf{index}.c"
        path.write_text(source, encoding="utf8")
        paths.append(str(path))
    g = pipeline.build_ast_graph(files=[(".c", dict(list=paths, count=len(paths)))],
                                 language=["c"], target_directory=str(tmp_path))
    assert not pipeline.graph_build_issue(g)
    return g


def inputs(g, i):
    return [e.source for e in g.es.select(_target=i, label="dfg")]


@pytest.mark.parametrize("spec,want", [
    ("short", "short"), ("int", "int"), ("signed char", "signed char"),
    ("unsigned /*宽度*/ short", "unsigned short"), ("const int*", "const int *"),
    ("int * *", "int * *"), ("int *const *", "int * const *"),
])
def test_cast(tmp_path, spec, want):
    g = build(tmp_path, f"int page(int count){{return ({spec})count;}}")
    cast, = g.vs.select(raw_type="CastExpression")
    value, = g.es.select(_source=cast.index, label="ast", role="value")
    assert inputs(g, cast.index) == [value.target]
    assert g.vs[value.target]["name"] == "count"
    assert cast["name"] == f"({want})"
    from core.graph.c import cast_parts
    assert cast_parts(g, cast.index) == (want, value.target, None)


def test_alias(tmp_path):
    g = build(tmp_path, "typedef unsigned short Sheet; int read(int v){return (int)(Sheet)v;}")
    outer, inner = g.vs.select(raw_type="CastExpression")
    assert inputs(g, outer.index) == [inner.index]
    val, = inputs(g, inner.index)
    from core.graph.c import cast_parts
    _, _, decl = cast_parts(g, inner.index)
    assert g.vs[val]["name"] == "v"
    assert g.vs[decl]["name"] == "Sheet"
    assert g.vs[decl]["underlying_type"] == "unsigned short"


def test_plain(tmp_path):
    g = build(tmp_path, "int page(int n){return (n);}")
    assert not list(g.vs.select(raw_type="CastExpression"))
