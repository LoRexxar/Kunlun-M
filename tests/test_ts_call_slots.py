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


@pytest.mark.parametrize("body,source", [
    ("a--; tick();", "update_write"),
    ("a-=2; tick();", "augmented_assignment_expression"),
    ("a++; a--; tick();", "update_write"),
    ("a++; a=4; tick();", "identifier"),
    ("tick(a++);", "update_write"),
    ("a+=3; {let a=17;} tick();", "augmented_assignment_expression"),
    ("a++; {let a=17; a--;} tick();", "outer"),
    ("{let a=17; tick();}", "parameter"),
    ("tick(); a++;", "update_write"),
])
def test_last_scalar(tmp_path, body, source):
    g = build(tmp_path, "function tick(){} function wrap(a:number){" + body + "return a}")
    result, = g.es.select(label="ast", role="value")
    if source == "outer":
        expected = update_parts(g, g.vs.select(type="update")[0].index).write
    elif source == "identifier":
        expected = g.es.select(label="ast", role="lhs")[0].target
    else:
        expected = g.vs.select(raw_type=source)[-1].index
    assert origins(g, result.target) == [expected]


@pytest.mark.parametrize("body,read", [
    ("a.x++; tick(a);", "a.x"),
    ("a++; function change(){a=0} change();", "a"),
])
def test_invalidation(tmp_path, body, read):
    g = build(tmp_path, "function wrap(a:any){" + body + "return " + read + "}")
    result, = g.es.select(label="ast", role="value")
    assert update_parts(g, g.vs.select(type="update")[0].index).write not in origins(g, result.target)
