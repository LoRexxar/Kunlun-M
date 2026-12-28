"""运行形参与调用前的最后写入。"""
import pytest

from tests.test_ts_scope import build, call_bindings, origins, update_parts


@pytest.mark.parametrize("name", ["page", "undefined"])
@pytest.mark.parametrize("arg,mode", [("17", "argument"), ("", "default"), ("undefined", "default")])
def test_parameter(tmp_path, name, arg, mode):
    g = build(tmp_path, f"function wrap(this:void,{name}:number=19){{tick();return {name}}} wrap({arg})")
    param, = g.vs.select(label="parameter")
    own, = g.es.select(label="own", _target=param.index)
    assert int(own["index"]) == 0 and param["name"] == name
    call, = g.vs.select(name="wrap", type="call")
    b, = call_bindings(g, call.index)
    assert (b.parameter, b.mode) == (param.index, mode)
    assert [g.vs[i]["name"] for i in b.sources] == (["17"] if mode == "argument" else ["19"])
    result, = g.es.select(label="ast", role="value")
    assert origins(g, result.target) == [param.index]


@pytest.mark.parametrize("name", ["page", "undefined"])
@pytest.mark.parametrize("arrow", [True, False])
def test_optional_parameter(tmp_path, name, arrow):
    head = f"({name}?:number)"
    code = ("const wrap=" + head + "=>" if arrow else "function wrap" + head)
    g = build(tmp_path, code + "{return " + name + "}")
    param, = g.vs.select(label="parameter")
    result, = g.es.select(label="ast", role="value")
    assert origins(g, result.target) == [param.index]
