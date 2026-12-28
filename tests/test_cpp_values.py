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


@pytest.mark.parametrize("order", [(7, 13), (13, 7)])
def test_units(tmp_path, order):
    g = build(tmp_path, *(f"#define RATE {n}\nint page{i}(){{return RATE;}}" for i, n in enumerate(order)))
    refs = g.vs.select(raw_type="MacroReference")
    assert len(refs) == 2
    for ref in refs:
        state, ((decl, value),) = macro_sources(g, ref.index)
        assert state == "certain" and incoming(g, ref.index) == [value]
        assert g.vs[decl]["name"] == "RATE"
        owner, = g.es.select(label="own", _target=decl)
        assert str(order[0 if g.vs[owner.source]["name"].endswith("0.cpp") else 1]) == g.vs[value]["name"]


def test_optional_macro(tmp_path):
    g = build(tmp_path, "int f(int x){\n#if OPT\n#define x 8\n#endif\nreturn x;}")
    ref, = g.vs.select(raw_type="MacroReference")
    assert macro_sources(g, ref.index)[0] == "possible"
    assert ordinary_candidates(g, ref.index) == [g.vs.find(label="parameter").index]
    assert not incoming(g, ref.index)


def test_cancel(tmp_path):
    g = build(tmp_path, "#define RATE 8\n#undef RATE\nint f(int RATE){return RATE;}")
    read, = g.vs.select(label="identifier", name="RATE")
    assert g.vs.find(label="parameter").index in incoming(g, read.index)
