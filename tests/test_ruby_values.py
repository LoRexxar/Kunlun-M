"""Ruby 直接方法的实参、默认表达式与返回来源。"""
import pytest

from tests.test_js_semantics import pipeline


def build(tmp_path, code):
    f = tmp_path / "Ledger.rb"
    f.write_text(code, encoding="utf8")
    g = pipeline.build_ast_graph(files=[(".rb", dict(list=[str(f)], count=1))],
                                 language=["ruby"], target_directory=str(tmp_path))
    assert not pipeline.graph_build_issue(g)
    return g


def incoming(g, node):
    return [e.source for e in g.es.select(_target=node, label="dfg")]


def calls(g):
    return [v.index for v in g.vs.select(raw_type="call")]


def test_required(tmp_path):
    g = build(tmp_path, "def bill(a)\n a\nend\ndef run()\n bill(8)\nend")
    assert g.vs[incoming(g, g.vs.find(label="parameter").index)[0]]["name"] == "8"


@pytest.mark.parametrize("arg,mode", [("", "default"), ("nil", "argument"),
                                       ("false", "argument"), ("0", "argument")])
def test_optional(tmp_path, arg, mode):
    g = build(tmp_path, f"def bill(rate=12)\n rate\nend\ndef run()\n bill({arg})\nend")
    param, = g.vs.select(label="parameter")
    from core.graph.ruby import call_bindings
    slot, = call_bindings(g, calls(g)[0])
    assert slot[:3] == (0, param.index, mode)
    assert incoming(g, param.index) == [slot.value]
    assert g.vs[slot.value]["name"] == (arg or "12")


def test_trailing_required(tmp_path):
    g = build(tmp_path, "def bill(a=12,b)\n a+b\nend\ndef run()\n bill(5)+bill(7,8)\nend")
    from core.graph.ruby import call_bindings
    rows = [[(s.mode, g.vs[s.value]["name"]) for s in call_bindings(g, c)] for c in calls(g)]
    assert rows == [[("default", "12"), ("argument", "5")],
                    [("argument", "7"), ("argument", "8")]]


def test_previous(tmp_path):
    g = build(tmp_path, "def bill(a=2,b=a+3,c=b*4)\n c\nend")
    for name in ("a", "b", "c"):
        read = g.vs.find(label="identifier", name=name)
        assert incoming(g, read.index) == [g.vs.find(label="parameter", name=name).index]
