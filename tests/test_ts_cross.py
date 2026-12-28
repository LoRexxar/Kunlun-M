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
        binding, = call_bindings(g, call.index)
        default, = g.es.select(_source=call.index, label="ast", role="default_argument")
        assert default["condition"] == binding.mode == ("possible" if shadow else "default")
        assert [g.vs[i]["name"] for i in binding.sources] == (["undefined", "7"] if shadow else ["7"])
