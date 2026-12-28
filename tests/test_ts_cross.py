"""运行形参、调用后声明来源与属性键。"""
import pytest

from tests.test_ts_scope import build, call_bindings, origins, update_parts


@pytest.mark.parametrize("signature,local", [
    ("type Reader=(undefined?:number)=>number;", False),
    ("interface Reader{read(undefined:number):number}", False),
    ("type Reader=(handler:(undefined:any)=>void)=>void;", False),
    ("const read:(undefined:number)=>number = n=>n;", False),
    ("type Reader=(page:number)=>number;", False),
    ("type Reader=(undefined:number)=>number;const undefined=13;", True),
])
def test_type_parameter(tmp_path, signature, local):
    g = build(tmp_path, "function pick(p:any=7){return p} function wrap(){"
              + signature + "return pick(undefined)} pick(undefined)")
    calls = g.vs.select(type="call", name="pick")
    assert len(calls) == 2
    for call, shadow in zip(calls, [local, False]):
        arg, = g.es.select(_source=call.index, label="ast", role="arg")
        assert g.vs[arg.target]["undefined_origin"] == ("local" if shadow else "builtin")
        if shadow:
            declaration, = g.vs.select(raw_type="variable_declarator", name="undefined")
            assert origins(g, arg.target) == [declaration.index]
        else:
            assert not origins(g, arg.target)
        binding, = call_bindings(g, call.index)
        default, = g.es.select(_source=call.index, label="ast", role="default_argument")
        assert default["condition"] == binding.mode == ("possible" if shadow else "default")
        assert [g.vs[i]["name"] for i in binding.sources] == (["undefined", "7"] if shadow else ["7"])


@pytest.mark.parametrize("prefix", ["", "a=3;"])
@pytest.mark.parametrize("gap", [
    "tick();", "{let a=17;}tick();", "{const a=17;tick();}", "tick();{let a=17;}",
])
def test_after_call(tmp_path, prefix, gap):
    g = build(tmp_path, "function tick(){} function pick(a:number){"
              + prefix + gap + "return a} pick(9)")
    source = (g.es.select(label="ast", role="lhs")[0].target if prefix
              else g.vs.select(label="parameter", name="a")[0].index)
    result = g.vs.select(name="a")[-1].index
    assert origins(g, result) == [source]


def test_local_after_call(tmp_path):
    g = build(tmp_path, "function tick(){} function f(){let a=8;{const a=2;}tick();return a}")
    assert origins(g, g.vs.select(name="a")[-1].index) == [g.vs.select(name="a")[0].index]


@pytest.mark.parametrize("left,right,hit", [
    ("a[0]", "a['0']", True), ("a['1']", "a[1]", True),
    ("a[i]", "a['1']", True), ("a[1]", "a[1]", True),
    ("a[0]", "a['00']", False), ("a['01']", "a[i]", False),
    ("a[i]", "b['1']", False), ("a[k]", "a['1']", False),
])
def test_property_key(tmp_path, left, right, hit):
    g = build(tmp_path, f"function f(a:any,b:any,k:number){{let i=1;{left}++;return {right}}}")
    result, = g.es.select(label="ast", role="value")
    update = update_parts(g, g.vs.select(type="update")[0].index)
    assert origins(g, result.target) == ([update.write] if hit else [])
