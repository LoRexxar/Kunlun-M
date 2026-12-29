"""按求值次序验证可选链。输入仅提供对象、函数与参数。"""
import pytest

from tests.test_cross_language_values import build, one


PAIRS = [
    ("row?.size", "row.size", {"size": 17}, 0),
    ("row?.[0]", "row[0]", [17], 0),
    ("row?.[idx]", "row[idx]", [17], 0),
    ("row?.(idx)", "row(idx)", lambda i: i + 17, 0),
    ("row.add?.(idx)", "row.add(idx)", {"add": lambda i: i + 17}, 1),
    ("row?.add(idx)", "row.add(idx)", {"add": lambda i: i + 17}, 0),
    ("row?.[0].size", "row[0].size", [{"size": 17}], 0),
]


def source(g, i):
    return one(g.es.select(label="dfg", _target=i)).source


def result(g):
    ret, = g.vs.select(label="return")
    return one(g.es.select(_source=ret.index, label="ast", role="value")).target


def evaluate(g, obj, index):
    from core.graph.typescript import chain_steps
    steps = chain_steps(g, result(g))

    def read(i):
        if g.vs[i]["label"] == "const":
            return int(g.vs[i]["name"])
        param = source(g, i)
        assert g.vs[param]["label"] == "parameter"
        slot = one(g.es.select(label="own", _target=param))["index"]
        return (obj, index)[int(slot)]

    current = read(steps[0].receiver)
    skipped = False
    for step in steps:
        if getattr(step, "restart", False):
            skipped = False
        if skipped:
            continue
        if current is None:
            if not step.optional:
                return "TypeError"
            skipped = True
            continue
        if step.kind == "member_expression":
            current = current.get(g.vs[step.node]["name"])
        elif step.kind == "subscript_expression":
            current = current[read(step.key)]
        else:
            assert step.kind == "call_expression"
            current = current(*(read(i) for i in step.args))
    return "undefined" if skipped else current


@pytest.mark.parametrize("left,right,obj,guard", PAIRS)
def test_steps(tmp_path, left, right, obj, guard):
    for i, expr in enumerate((left, right)):
        text = "function quantity(row:any, idx:number){return " + expr + ";}"
        g = build(tmp_path / f"part{i}.ts", "typescript", text)
        from core.graph.typescript import chain_steps
        steps = chain_steps(g, result(g))
        assert [j for j, step in enumerate(steps) if step.optional] == ([] if i else [guard])
        assert evaluate(g, {} if guard else None, 0) == ("TypeError" if i else "undefined")
        assert evaluate(g, obj, 0) == 17
        if len(steps) == 2 and steps[-1].kind == "call_expression":
            assert evaluate(g, None if guard else {}, 0) == "TypeError"
            assert evaluate(g, {"add": lambda x: x}, 23) == 23


@pytest.mark.parametrize("expr", ["box?.[num++]", "box?.(num++)", "box?.read(num++)", "box.read?.(num++)"])
def test_guarded_write(tmp_path, expr):
    g = build(tmp_path / "count.ts", "typescript",
              "function check(box:any,num:number){" + expr + ";return num}")
    merged = source(g, result(g))
    assert g.vs[merged]["type"] == "optional_merge"
    def child(role):
        return one(g.es.select(label="ast", _source=merged, role=role)).target
    assert g.vs[child("ifnullish")]["label"] == "parameter"
    assert g.vs[child("ifpresent")]["type"] == "writeback"
    assert g.vs[child("condition")]["raw_type"] in ("identifier", "member_expression")


@pytest.mark.parametrize("inner,tail,example", [
    ("row?.[0]", ".size", [{"size": 17}]),
    ("row?.item", ".size", {"item": {"size": 17}}),
    ("row?.add", "(idx)", {"add": lambda n: n+17}),
    ("row?.[0]", "(idx)", [lambda n: n+17]),
    ("row?.(idx)", ".size", lambda n: {"size": n+17}),
    ("row?.[0]", "[0]", [[17]]),
    ("row?.(idx)", "(idx)", lambda n: lambda m: n+m+17),
    ("row?.item", "?.size", {"item": {"size": 17}}),
])
def test_group_boundary(tmp_path, inner, tail, example):
    from core.graph.typescript import chain_steps
    for grouped, expr in enumerate((inner+tail, f"({inner}){tail}")):
        g = build(tmp_path / f"g{grouped}.ts", "typescript",
                  "function quantity(row:any,idx:number){return " + expr + ";}")
        first, last = chain_steps(g, result(g))
        assert first.node == last.receiver and first.optional
        assert evaluate(g, example, 0) == 17
        assert evaluate(g, None, 0) == ("TypeError" if grouped and not last.optional else "undefined")
        assert bool(getattr(last, "restart", False)) == bool(grouped)
