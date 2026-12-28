"""合成整数函数的图语义。"""
import pytest

from tests.test_js_semantics import pipeline


def build(tmp_path, code):
    f = tmp_path / "Page.kt"
    f.write_text(code + "\n", encoding="utf8")
    g = pipeline.build_ast_graph(files=[(".kt", dict(list=[str(f)], count=1))],
                                 language=["kotlin"], target_directory=str(tmp_path))
    assert not pipeline.graph_build_issue(g)
    return g


def children(g, v, role):
    return [g.vs[e.target] for e in g.es.select(_source=v.index, label="ast", role=role)]


def sources(g, v):
    return [g.vs[e.source] for e in g.es.select(_target=v.index, label="dfg")]


@pytest.mark.parametrize("expr", ["n++", "++n", "n--", "--n", "-n"])
def test_update(tmp_path, expr):
    g = build(tmp_path, f"fun book(a:Int):Int {{\n var n=a\n val v={expr}\n return v*10+n\n}}")
    op, = g.vs.select(type="unary_op")
    old, = children(g, op, "operand")
    decl, = sources(g, old)
    assert decl["name"] == "n" and op["name"] == expr.replace("n", "")
    read, = children(g, g.vs.find(name="+"), "rhs")
    if expr == "-n":
        assert not children(g, op, "writeback") and sources(g, read) == [decl]
        return
    write, = children(g, op, "writeback")
    assert sources(g, write) == [old] and sources(g, read) == [write]
    assert children(g, op, "result") == ([old] if expr.startswith("n") else [write])


@pytest.mark.parametrize("body", [
    "= if(a>b) a else b",
    "{return if(a>b) {a} else {b}}",
    "{if(a>b) {return a} else {return b}}",
    "{return a+b}",
])
def test_branch(tmp_path, body):
    g = build(tmp_path, f"fun pages(a:Int,b:Int):Int {body}")
    returns = g.vs.select(label="return")
    if "+" in body:
        assert children(g, returns[0], "value")[0]["name"] == "+"
        return
    branch, = g.vs.select(raw_type="IfExpression")
    condition, = children(g, branch, "condition")
    assert condition["name"] == ">"
    for role, name in [("iftrue", "a"), ("iffalse", "b")]:
        arm, = children(g, branch, role)
        if len(returns) == 2:
            assert arm["label"] == "return"
            arm, = children(g, arm, "value")
        else:
            assert children(g, returns[0], "value") == [branch]
        assert arm["name"] == name


@pytest.mark.parametrize("subject,labels", [("(a)", "0,2"), ("", "a>0")])
def test_when(tmp_path, subject, labels):
    g = build(tmp_path, f"fun pages(a:Int):Int = when{subject} {{\n {labels} -> {{a+1}}\n else -> 8\n}}")
    branch, = g.vs.select(raw_type="WhenExpression")
    assert len(children(g, branch, "condition")) == bool(subject)
    first, last = children(g, branch, "entry")
    assert [x["name"] for x in children(g, first, "condition")] == (["0", "2"] if subject else [">"])
    assert not children(g, last, "condition") and last["type"] == "default"
    assert [children(g, item, "value")[0]["name"] for item in (first, last)] == ["+", "8"]
    assert children(g, g.vs.find(label="return"), "value") == [branch]


@pytest.mark.parametrize("args,expected", [
    ("", [("default", "4"), ("default", "+")]),
    ("b=3", [("default", "4"), ("argument", "3")]),
    ("b=6,a=8", [("argument", "8"), ("argument", "6")]),
    ("9,2", [("argument", "9"), ("argument", "2")]),
])
def test_slots(tmp_path, args, expected):
    g = build(tmp_path, f"fun f(a:Int=4,b:Int=a+2):Int {{return a+b}}\nfun g():Int {{return f({args})}}")
    call, = g.vs.select(type="call")
    assert len(children(g, call, "arg")) == args.count(",") + bool(args)
    from core.graph.kotlin import call_bindings
    bindings = call_bindings(g, call.index)
    assert [(mode, g.vs[val]["name"]) for _, _, mode, val in bindings] == expected
    for slot, param, _, val in bindings:
        assert g.vs[param]["name"] == "ab"[slot]
        assert sources(g, g.vs[param]) == [g.vs[val]]
    if args == "b=6,a=8":
        assert [v["name"] for v in children(g, call, "arg")] == ["6", "8"]


def test_ambiguous(tmp_path):
    g = build(tmp_path, "fun f(a:Int=3)=a\nfun f(b:Long=4)=b\nfun g()=f()")
    call, = g.vs.select(type="call")
    assert not g.es.select(_source=call.index, label="use")
    assert not children(g, call, "default_argument")


@pytest.mark.parametrize("lhs", ["val size", "var size=31\n size"])
@pytest.mark.parametrize("expr", [
    "if(code>0) 17 else 23",
    "when(code){\n 1 -> 17\n else -> 23\n }",
    "code+8",
])
def test_branch_assignment(tmp_path, lhs, expr):
    g = build(tmp_path, f"fun pages(code:Int):Int {{\n {lhs}={expr}\n return size\n}}")
    read, = children(g, g.vs.find(label="return"), "value")
    target, = sources(g, read)
    assign, = [op for op in g.vs.select(type="assign") if children(g, op, "lhs") == [target]]
    rhs, = children(g, assign, "rhs")
    assert sources(g, target) == [rhs]
    if rhs["type"] == "if":
        assert [children(g, rhs, r)[0]["name"] for r in ("iftrue", "iffalse")] == ["17", "23"]
    if rhs["type"] == "switch":
        assert [children(g, p, "value")[0]["name"] for p in children(g, rhs, "entry")] == ["17", "23"]


@pytest.mark.parametrize("control", ["if", "when"])
@pytest.mark.parametrize("before,other,after", [
    ("", "--count", ""),
    ("", "18", ""),
    ("count++", "18", ""),
    ("count++", "--count", ""),
    ("", "--count", "count=3"),
])
def test_branch_updates(tmp_path, control, before, other, after):
    expr = ("if(tag>0) count++ else " + other if control == "if" else
            "when(tag){\n1 -> count++\nelse -> " + other + "\n}")
    g = build(tmp_path, f"fun books(tag:Int):Int {{\n var count=5\n {before}\n {expr}\n {after}\n return count\n}}")
    read, = children(g, g.vs.find(label="return"), "value")
    result, = sources(g, read)
    if after:
        assert sources(g, result) == [g.vs.find(name="3")]
        return
    assert result["type"] == "update_merge"
    branch, = children(g, result, "selector")
    arms = ([children(g, branch, role)[0] for role in ("iftrue", "iffalse")] if control == "if"
            else [children(g, case, "value")[0] for case in children(g, branch, "entry")])
    old, = children(g, arms[0], "operand")
    initial, = sources(g, old)
    assert initial["type"] == ("update_write" if before else "property")
    expected = [children(g, a, "writeback")[0] if a["type"] == "unary_op" else initial for a in arms]
    paths = sorted((int(e["index"]), g.vs[e.target]) for e in g.es.select(
        _source=result.index, label="ast", role="incoming"))
    assert paths == list(enumerate(expected))
    from core.graph.kotlin import update_paths
    assert update_paths(g, result.index) == (branch.index, {i: v.index for i, v in paths})
    assert sorted(v.index for v in sources(g, result)) == sorted(v.index for v in expected)


def test_reachable_arm(tmp_path):
    g = build(tmp_path, "fun read(flag:Int):Int {\n var size=2\n"
                        " if(flag>0) { var size=9; size++; return size } else ++size\n"
                        " return size\n}")
    assert not g.vs.select(type="update_merge")
    fn, = g.vs.select(label="function")
    ret, = [g.vs[e.target] for e in g.es.select(_source=fn.index, label="own")
            if g.vs[e.target]["label"] == "return"]
    write, = sources(g, children(g, ret, "value")[0])
    branch, = g.vs.select(type="if")
    assert children(g, children(g, branch, "iffalse")[0], "writeback") == [write]


@pytest.mark.parametrize("subject,first,last", [
    ("(tag)", "cursor++", "cursor++"),
    ("", "cursor++==tag", "cursor++==tag"),
    ("(tag)", "1", "cursor++"),
])
def test_missed_when(tmp_path, subject, first, last):
    from core.graph.kotlin import update_paths
    g = build(tmp_path, f"""fun run(tag:Int):Int {{
 var cursor=8
 when{subject}{{
  {first} -> --cursor
  {last} -> ++cursor
 }}
 return cursor
}}""")
    switch, = g.vs.select(type="switch")
    a, b = children(g, switch, "entry")
    def update(entry):
        test, = children(g, entry, "condition")
        return children(g, test, "lhs")[0] if not subject else test

    old, = children(g, update(b), "operand")
    previous = (children(g, update(a), "writeback")[0] if first != "1"
                else g.vs.find(type="property"))
    assert sources(g, old) == [previous]
    read, = children(g, g.vs.find(label="return"), "value")
    merge, = sources(g, read)
    writes = [children(g, children(g, case, "value")[0], "writeback")[0] for case in (a, b)]
    writes.append(children(g, update(b), "writeback")[0])
    assert update_paths(g, merge.index) == (switch.index, dict(enumerate(w.index for w in writes)))


@pytest.mark.parametrize("labels", ["k++, k++", "1, 2"])
def test_label_short_circuit(tmp_path, labels):
    from core.graph.kotlin import update_paths
    g = build(tmp_path, f"""fun value(i:Int):Int {{
 var k=6
 val answer=when(i){{
  {labels} -> k
  else -> k+2
 }}
 return answer+k
}}""")
    switch, = g.vs.select(type="switch")
    entry, fallback = children(g, switch, "entry")
    first, second = children(g, entry, "condition")
    body, = children(g, entry, "value")
    other, = children(g, children(g, fallback, "value")[0], "lhs")
    result, = children(g, children(g, g.vs.find(label="return"), "value")[0], "rhs")
    if labels == "1, 2":
        for read in (body, other, result):
            assert sources(g, read) == [g.vs.find(name="k", type="property")]
        return
    w1, = children(g, first, "writeback")
    w2, = children(g, second, "writeback")
    assert sources(g, children(g, second, "operand")[0]) == [w1]
    selected, = sources(g, body)
    assert update_paths(g, selected.index) == (entry.index, {0: w1.index, 1: w2.index})
    assert sources(g, other) == [w2]
    merged, = sources(g, result)
    assert update_paths(g, merged.index) == (switch.index, {0: selected.index, 1: w2.index})


@pytest.mark.parametrize("init", ["19", "level++", "++level", "8+2"])
@pytest.mark.parametrize("choice", ["if", "when"])
def test_shadow_init(tmp_path, init, choice):
    from core.graph.kotlin import update_paths
    arm = f"{{ val level={init}\n level }}"
    expr = (f"if(tag>0) {arm} else 11" if choice == "if"
            else f"when(tag){{\n 1 -> {arm}\n else -> 11\n}}")
    g = build(tmp_path, f"fun run(tag:Int):Int {{\n var level=4\n val v={expr}\n return v+level\n}}")
    branch, = g.vs.select(type="if" if choice == "if" else "switch")
    body = (children(g, branch, "iftrue")[0] if choice == "if" else
            children(g, children(g, branch, "entry")[0], "value")[0])
    inner, = sources(g, body)
    outer, = [x for x in g.vs.select(type="property", name="level") if x != inner]
    assign, = [x for x in g.vs.select(type="assign") if children(g, x, "lhs") == [inner]]
    rhs, = children(g, assign, "rhs")
    result, = children(g, g.vs.find(label="return"), "value")
    after, = sources(g, children(g, result, "rhs")[0])
    if "++" in init:
        assert sources(g, children(g, rhs, "operand")[0]) == [outer]
        write, = children(g, rhs, "writeback")
        assert update_paths(g, after.index) == (branch.index, {0: write.index, 1: outer.index})
    else:
        assert after == outer
    assert sources(g, inner) == [rhs]
