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
        read, = g.vs.select(label="identifier", name=name)
        assert incoming(g, read.index) == [g.vs.find(label="parameter", name=name).index]


@pytest.mark.parametrize("args,expected", [("fee: 5", ["5", "9"]), ("tax: 2,fee: 7", ["7", "2"])])
def test_keywords(tmp_path, args, expected):
    g = build(tmp_path, f"def bill(fee:,tax: 9)\n fee+tax\nend\ndef run()\n bill({args})\nend")
    assert len(g.vs.select(label="parameter")) == 2
    from core.graph.ruby import call_bindings
    slots = call_bindings(g, calls(g)[0])
    assert [g.vs[s.value]["name"] for s in slots] == expected
    assert all(incoming(g, s.parameter) == [s.value] for s in slots)


@pytest.mark.parametrize("param,pack,kind", [("n=7", "*", "splat_argument"),
                                              ("n: 7", "**", "hash_splat_argument")])
def test_pack(tmp_path, param, pack, kind):
    g = build(tmp_path, f"def bill({param})\n n\nend\ndef run(xs)\n bill({pack}xs)\nend")
    arg, = g.es.select(label="ast", role="arg")
    assert arg["argument_kind"] == kind
    from core.graph.ruby import call_bindings
    slot, = call_bindings(g, calls(g)[0])
    assert slot.mode == "unknown" and slot.value is None
    assert not incoming(g, slot.parameter)


@pytest.mark.parametrize("tail", ["return cost", "cost"])
def test_exit(tmp_path, tail):
    g = build(tmp_path, f"def bill(cost)\n unused=cost+4\n {tail}\nend\ndef run()\n bill(3)\nend")
    method = g.vs.find(label="function", name="bill")
    ret, = [g.vs[e.target] for e in g.es.select(label="own", _source=method.index)
            if g.vs[e.target]["label"] == "return"]
    val, = g.es.select(label="ast", _source=ret.index, role="value")
    assert g.vs[val.target]["name"] == "cost"
    assert incoming(g, calls(g)[0]).count(val.target) == 1
    assert g.vs.find(name="=").index not in incoming(g, calls(g)[0])


def test_before_write(tmp_path):
    g = build(tmp_path, "def fee(z=7,s=z+5)\n z=4\n s+z\nend\ndef other(z=8)\n z\nend")
    def only(node, role):
        edge, = g.es.select(_source=node.index, label="ast", role=role)
        return g.vs[edge.target]

    first, second = g.vs.select(label="parameter", name="z")
    default = only(g.vs.find(label="parameter", name="s"), "default")
    prior, = [g.vs[e.target] for e in g.es.select(_source=default.index, label="ast")
              if g.vs[e.target]["label"] == "identifier"]
    assert incoming(g, prior.index) == [first.index]
    write = only(g.vs.find(name="="), "lhs")
    assert [g.vs[i]["name"] for i in incoming(g, write.index)] == ["4"]
    later = [r for r in g.vs.select(label="identifier", name="z") if r not in (write, prior)]
    assert sorted(incoming(g, r.index) for r in later) == sorted([[write.index], [second.index]])


def test_local_isolation(tmp_path):
    g = build(tmp_path, "def first(rate=15)\n rate\nend\ndef second()\n rate=23\n rate\nend")
    local, = g.es.select(label="ast", role="lhs")
    assert [g.vs[i]["name"] for i in incoming(g, local.target)] == ["23"]
    param, = g.vs.select(label="parameter")
    reads = [v for v in g.vs.select(label="identifier") if v.index != local.target]
    assert sorted(incoming(g, r.index) for r in reads) == sorted([[local.target], [param.index]])

@pytest.mark.parametrize("body,params,expected", [
    ("quote", "", 1),
    ("quote*10+quote(4)", "", 2),
    ("quote=3\n quote", "", 0),
    ("quote", "quote", 0),
    ("absent", "", 0),
])
def test_bare_method(tmp_path, body, params, expected):
    g = build(tmp_path, f"def total({params})\n {body}\nend\ndef quote(cost=21)\n cost\nend")
    assert len(calls(g)) == expected
    if expected:
        from core.graph.ruby import call_bindings
        call = calls(g)[0]
        use, = g.es.select(_source=call, label="use")
        assert g.vs[use.target]["name"] == "quote"
        slot, = call_bindings(g, call)
        assert slot.mode == "default" and g.vs[slot.value]["name"] == "21"
        read, = g.vs.select(label="identifier", name="cost")
        assert incoming(g, call) == [read.index]
    else:
        name = "absent" if body == "absent" else "quote"
        read = g.vs.select(label="identifier", name=name)[-1]
        assert len(incoming(g, read.index)) == int(body != "absent")

@pytest.mark.parametrize("body", ["return fee; 91", "((return fee))", "return (fee)",
                                  "return fee\n fee=1\n fee"])
def test_straight_exit(tmp_path, body):
    g = build(tmp_path, f"def bill(fee=22)\n {body}\nend\ndef run()\n bill()\nend")
    method, = g.vs.select(label="function", name="bill")
    ret, = [e.target for e in g.es.select(_source=method.index, label="own")
            if g.vs[e.target]["label"] == "return"]
    value, = g.es.select(_source=ret, label="ast", role="value")
    assert g.vs[value.target]["name"] == "fee"
    assert incoming(g, calls(g)[0]) == [value.target]


def test_conditional_exit(tmp_path):
    g = build(tmp_path, "def bill(ok)\n if ok\n return 22\n end\n 31\nend")
    values = [g.vs[e.target]["name"] for v in g.vs.select(label="return")
              for e in g.es.select(_source=v.index, label="ast", role="value")]
    assert sorted(values) == ["22", "31"]

@pytest.mark.parametrize("params,setup,source", [
    ("cost", "", "parameter"),
    ("", "cost=6\n cost=false\n", "false"),
    ("", "cost=nil\n", "nil"),
    ("", "", None),
])
def test_short_keyword(tmp_path, params, setup, source):
    g = build(tmp_path, f"def bill(cost: 17)\n cost\nend\ndef run({params})\n {setup}bill(cost:)\nend")
    from core.graph.ruby import call_bindings
    call, = calls(g)
    arg, = g.es.select(_source=call, label="ast", role="arg")
    slot, = call_bindings(g, call)
    if source is None:
        assert slot.mode == "unknown" and not incoming(g, slot.parameter)
        return
    assert arg["argument_kind"] == "keyword" and arg["keyword"] == "cost"
    assert slot.mode == "argument" and slot.value == arg.target
    assert incoming(g, slot.parameter) == [arg.target]
    assert g.vs[arg.target]["label"] == "identifier"
    origin, = incoming(g, arg.target)
    if source == "parameter":
        assert origin == g.vs.select(label="parameter", name="cost")[-1].index
    else:
        value, = incoming(g, origin)
        assert g.vs[value]["name"] == source


@pytest.mark.parametrize("body,result", [
    ("begin\n due=base+3\n return due\n end\n 90", "due"),
    ("begin\n due=base+3\n due\n end", "due"),
    ("begin\n due=base+3\n end\n due", "due"),
    ("begin\n due=base+3\n end\n 45", "45"),
    ("begin\n return base\n rescue\n 33\n end\n 45", "45"),
])
def test_begin_value(tmp_path, body, result):
    g = build(tmp_path, f"def total(base=8)\n {body}\nend\ndef run()\n total()\nend")
    method, = g.vs.select(label="function", name="total")
    ret, = [e.target for e in g.es.select(_source=method.index, label="own")
            if g.vs[e.target]["label"] == "return"]
    value, = g.es.select(_source=ret, label="ast", role="value")
    assert g.vs[value.target]["name"] == result
    if result == "due":
        lhs, = g.es.select(label="ast", role="lhs")
        assert incoming(g, value.target) == [lhs.target]
        assert incoming(g, calls(g)[0]) == [value.target]
        read, = g.vs.select(label="identifier", name="base")
        assert incoming(g, read.index) == [g.vs.find(label="parameter").index]


@pytest.mark.parametrize("body,explicit", [
    ("(fee=n+3; return fee)\n 41", True),
    ("(fee=n+3; return fee; 51)", True),
    ("(fee=n+3; (return fee; fee=1); fee=2)\n fee=3", True),
    ("(fee=n+3; fee)", False),
])
def test_statement_group(tmp_path, body, explicit):
    g = build(tmp_path, f"def total(n=6)\n {body}\nend\ndef run()\n total()\nend")
    ret = [v for v in g.vs.select(label="return")
           if g.vs[g.es.select(_source=v.index, label="ast", role="value")[0].target]["raw_type"] != "call"]
    exit_node, = ret
    assert (exit_node["raw_type"] == "return") == explicit
    value, = g.es.select(_source=exit_node.index, label="ast", role="value")
    lhs, = g.es.select(label="ast", role="lhs")
    assert incoming(g, value.target) == [lhs.target]
    assert incoming(g, calls(g)[0]) == [value.target]


@pytest.mark.parametrize("setup", ["", "tax=0\n "])
def test_method_keyword(tmp_path, setup):
    g = build(tmp_path, f"def run()\n {setup}bill(tax:)\nend\n"
              "def tax(level=27)\n level\nend\ndef bill(tax: 2)\n tax\nend")
    from core.graph.ruby import call_bindings
    outer, = g.vs.select(raw_type="call", name="bill")
    arg, = g.es.select(_source=outer.index, label="ast", role="arg")
    slot, = call_bindings(g, outer.index)
    assert (arg["keyword"], slot.mode, slot.value) == ("tax", "argument", arg.target)
    assert incoming(g, slot.parameter) == [arg.target]
    if setup:
        assert calls(g) == [outer.index]
        lhs, = g.es.select(label="ast", role="lhs")
        assert incoming(g, arg.target) == [lhs.target]
    else:
        inner, = g.vs.select(raw_type="call", name="tax")
        assert slot.value == inner.index
        use, = g.es.select(label="use", _source=inner.index)
        assert g.vs[use.target]["name"] == "tax"
        default, = call_bindings(g, inner.index)
        assert default.mode == "default" and g.vs[default.value]["name"] == "27"
        read, = g.vs.select(label="identifier", name="level")
        assert incoming(g, inner.index) == [read.index]


@pytest.mark.parametrize("body,expected", [
    ("begin\n end", "nil"), ("p=4\n ()", "nil"),
    ("p=4\n begin\n # note\n end", "nil"), ("p=4\n (())", "nil"),
    ("p=4\n begin\n end\n p", "p"), ("return 8\n ()", "8"),
])
def test_empty_group(tmp_path, body, expected):
    g = build(tmp_path, f"def total()\n {body}\nend\ndef run()\n total()\nend")
    call, = calls(g)
    value, = incoming(g, call)
    assert g.vs[value]["name"] == expected
    if expected == "nil":
        assert g.vs[value]["label"] == "const"
        assert g.vs[value]["lineno"] == (2 if body.startswith("begin") else 3)
    if expected == "8":
        assert not g.vs.select(name="nil")


@pytest.mark.parametrize("name", ["count", "size", "length", "price"])
@pytest.mark.parametrize("assigned", [True, False])
def test_direct_result(tmp_path, name, assigned):
    expr = f"out={name}(6)\n out" if assigned else name
    g = build(tmp_path, f"def {name}(base=12)\n base+3\nend\ndef run()\n {expr}\nend")
    from core.graph.ruby import call_bindings
    call, = calls(g)
    slot, = call_bindings(g, call)
    assert slot.mode == ("argument" if assigned else "default")
    assert incoming(g, slot.parameter) == [slot.value]
    result, = g.vs.select(raw_type="binary")
    if assigned:
        lhs, = g.es.select(label="ast", role="lhs")
        assert sorted(incoming(g, lhs.target)) == sorted([call, result.index])
    else:
        assert incoming(g, call) == [result.index]


@pytest.mark.parametrize("first", [True, False])
@pytest.mark.parametrize("receiver,name", [("[4, 6, 8]", "count"), ("obj", "price")])
def test_receiver_scope(tmp_path, first, receiver, name):
    method = f"def {name}(n=12)\n n+5\nend\n"
    caller = f"def run(obj)\n {name}=7\n {receiver}.{name}()\nend\n"
    g = build(tmp_path, method+caller if first else caller+method)
    call, = calls(g)
    target, = g.vs.select(label="function", name=name)
    assert not g.es.select(_source=call, _target=target.index)
    assert not g.es.select(_source=target.index, _target=call)
    from core.graph.ruby import call_bindings
    assert not call_bindings(g, call)
    operand, = g.es.select(_source=call, label="ast", role="operand")
    recv = g.vs[operand.target]
    if receiver == "obj":
        param, = g.vs.select(label="parameter", name="obj")
        assert incoming(g, recv.index) == [param.index]
    else:
        items = g.es.select(_source=recv.index, label="ast", role="item")
        assert sorted((int(e["index"]), g.vs[e.target]["name"]) for e in items) == [
            (0, "4"), (1, "6"), (2, "8")]


def targets(g, node, role):
    return [e.target for e in g.es.select(_source=node, label="ast") if e["role"] == role]


@pytest.mark.parametrize("op", ["&.", "."])
def test_navigation(tmp_path, op):
    g = build(tmp_path, f"def pick(a)\n a{op}size\nend")
    call, = calls(g)
    assert len(targets(g, call, "operand")) == 1
    from core.graph.ruby import dispatch_enabled
    assert dispatch_enabled(g, call, False)
    assert dispatch_enabled(g, call, None) == (op == ".")


def test_navigation_write(tmp_path):
    g = build(tmp_path, "def pick(items)\n slot=4\n items&.fetch(slot=2)\n slot\nend")
    call, = calls(g)
    join, = g.vs.select(raw_type="safe_merge")
    assert targets(g, join.index, "condition") == targets(g, call, "operand")
    old, = targets(g, join.index, "ifnil")
    new, = targets(g, join.index, "ifpresent")
    assert old != new and sorted(incoming(g, join.index)) == sorted([old, new])
    assert [g.vs[incoming(g, x)[0]]["name"] for x in (old, new)] == ["4", "2"]
    read, = targets(g, g.vs.find(label="return").index, "value")
    assert incoming(g, read) == [join.index]


@pytest.mark.parametrize("expr", ["nil&.quote()", "([3]).quote()", "[3].reverse()&.quote()", "[3].quote()"])
def test_explicit_receiver(tmp_path, expr):
    g = build(tmp_path, f"def quote(n=6)\n n\nend\ndef run()\n {expr}\nend")
    for call in calls(g):
        assert g.vs[call]["type"] == "method_call"
        assert len(targets(g, call, "operand")) == 1
        # 内层 reverse 可有独立的内建目标，但两次调用都不得绑定本地方法。
        assert all(g.vs[e.target]["raw_type"] != "method"
                   for e in g.es.select(_source=call, label="use"))
        assert not any(g.vs[i]["name"] == "n" for i in incoming(g, call))
    assert not incoming(g, g.vs.find(label="parameter").index)


@pytest.mark.parametrize("body", ["{|i| i+a}", "{|i| i+b}", "do |i| i+b end", "{|a| a+a}"])
def test_block_result(tmp_path, body):
    g = build(tmp_path, f"def pick(a,b)\n [1].map {body}\nend")
    call, = calls(g)
    block, = targets(g, call, "block")
    value, = targets(g, block, "value")
    assert incoming(g, block) == [value] and block in incoming(g, call)
    a, b, param = [p.index for p in g.vs.select(label="parameter")]
    assert incoming(g, param) == targets(g, call, "operand")
    lhs, rhs = targets(g, value, "operand")
    assert incoming(g, lhs) == [param]
    assert incoming(g, rhs) == [param if "|a|" in body else b if "+b" in body else a]


@pytest.mark.parametrize("lo,hi", [(1, 3), (4, 4)])
@pytest.mark.parametrize("op", ["..", "..."])
def test_range_receiver(tmp_path, lo, hi, op):
    g = build(tmp_path, f"def pick\n ({lo}{op}{hi}).to_a\nend")
    call, = calls(g)
    span, = targets(g, call, "operand")
    assert g.vs[span]["raw_type"] == "range" and g.vs[span]["operator"] == op
    left, = targets(g, span, "left")
    right, = targets(g, span, "right")
    assert [g.vs[x]["name"] for x in [left, right]] == [str(lo), str(hi)]
    assert sorted(incoming(g, span)) == sorted([left, right])


def _navigation_sources(g, call):
    result = {}
    for join in targets(g, call, "effect"):
        assert targets(g, join, "condition") == targets(g, call, "operand")
        old, = targets(g, join, "ifnil")
        new, = targets(g, join, "ifpresent")
        assert sorted(incoming(g, join)) == sorted([old, new])
        assert g.vs[new]["name"] not in result
        result[g.vs[new]["name"]] = (join, old, new)
    return result


def test_first_write_names(tmp_path):
    g = build(tmp_path, "def run(items)\n items&.fetch(offset=1, fallback=6)\n fallback\nend")
    call, = calls(g)
    paths = _navigation_sources(g, call)
    assert set(paths) == {"offset", "fallback"}
    for arg, name in zip(targets(g, call, "arg"), ("offset", "fallback"), strict=True):
        join, old, new = paths[name]
        assert g.vs[old]["label"] == "const" and g.vs[old]["name"] == "nil"
        assert not incoming(g, old)
        assert targets(g, arg, "lhs") == [new]
        assert incoming(g, new) == targets(g, arg, "rhs")
    read, = targets(g, g.vs.find(label="return").index, "value")
    assert incoming(g, read) == [paths["fallback"][0]]


def test_first_write_repeated(tmp_path):
    g = build(tmp_path, "def run(a)\n a&.fetch(page=1, page=4)\n page\nend")
    call, = calls(g)
    join, old, new = _navigation_sources(g, call)["page"]
    first, last = targets(g, call, "arg")
    assert g.vs[old]["name"] == "nil"
    assert new not in targets(g, first, "lhs") and [new] == targets(g, last, "lhs")
    read, = targets(g, g.vs.find(label="return").index, "value")
    assert incoming(g, read) == [join]


@pytest.mark.parametrize("left,right,expected", [
    (None, None, "nil"), ([8], None, "0"), (None, [8, 9], "1"), ([8], [8, 9], "1"),
])
def test_first_write_chain(tmp_path, left, right, expected):
    from core.graph.ruby import dispatch_enabled
    g = build(tmp_path, "def run(a,b)\n a&.fetch(page=0)\n b&.fetch(page=1)\n page\nend")
    prior = None
    for call, receiver, param in zip(calls(g), (left, right), g.vs.select(label="parameter"), strict=True):
        join, old, new = _navigation_sources(g, call)["page"]
        assert incoming(g, targets(g, call, "operand")[0]) == [param.index]
        if prior is None:
            selected = old
            assert g.vs[old]["name"] == "nil"
        else:
            assert old == prior
        if dispatch_enabled(g, call, receiver):
            selected, = incoming(g, new)
        prior = join
    read, = targets(g, g.vs.find(label="return").index, "value")
    assert incoming(g, read) == [prior]
    assert g.vs[selected]["name"] == expected


@pytest.mark.parametrize("op", [".", "&."])
def test_first_write_override(tmp_path, op):
    g = build(tmp_path, f"def run(a)\n a{op}fetch(page=1)\n page=6\n page\nend")
    read, = targets(g, g.vs.find(label="return").index, "value")
    write, = incoming(g, read)
    value, = incoming(g, write)
    assert g.vs[value]["name"] == "6"
    if op == ".":
        assert not targets(g, calls(g)[0], "effect")
