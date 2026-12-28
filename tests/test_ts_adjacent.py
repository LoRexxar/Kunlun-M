"""类型擦除、逐字段取值、计算位置与绑定范围。"""
import pytest

from tests.test_ts_values import build, call_bindings


@pytest.mark.parametrize("prefix,slot", [("", 0), ("this:void,/*页*/", 0), ("{x}:any,", 1)])
def test_runtime_slots(tmp_path, prefix, slot):
    g = build(tmp_path, f"function pick({prefix}a:number,b=7){{return b}} pick(9,3)")
    call, = g.vs.select(type="call")
    assert [(g.vs[e.target]["name"], int(e["index"])) for e in g.es.select(label="own")
            if g.vs[e.target]["label"] == "parameter"] == [("a", slot), ("b", slot + 1)]
    assert [g.vs[b.sources[0]]["name"] for b in call_bindings(g, call.index)] == (
        ["3", "7"] if slot else ["9", "3"])
