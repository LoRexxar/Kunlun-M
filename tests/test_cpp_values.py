"""使用合成翻译单元检验 C++ 直接语义边。"""
import pytest

from tests.test_js_semantics import pipeline
from core.graph.c import cast_parts, macro_sources, ordinary_candidates


def build(tmp_path, *sources):
    paths = []
    for i, text in enumerate(sources):
        f = tmp_path / f"page{i}.cpp"
        f.write_text(text, encoding="utf8")
        paths.append(str(f))
    g = pipeline.build_ast_graph(files=[(".cpp", dict(list=paths, count=len(paths)))],
                                 language=["cpp"], target_directory=str(tmp_path))
    assert not pipeline.graph_build_issue(g)
    return g


def incoming(g, i):
    return [e.source for e in g.es.select(_target=i, label="dfg")]


@pytest.mark.parametrize("kind", ["short", "int", "const int *", "int **", "Sheet"])
def test_conversion(tmp_path, kind):
    g = build(tmp_path, f"typedef unsigned char Sheet; int f(int n){{return ({kind})n;}}")
    cast, = g.vs.select(raw_type="CastExpression")
    target, value, decl = cast_parts(g, cast.index)
    assert target == kind.replace("**", "* *")
    assert incoming(g, cast.index) == [value] and g.vs[value]["name"] == "n"
    if kind == "Sheet":
        assert g.vs[decl]["underlying_type"] == "unsigned char"


def test_plain(tmp_path):
    g = build(tmp_path, "int f(int n){return n;}")
    assert len(g.vs.select(label="parameter")) == 1
