"""按 Go 原生角色和数据来源核验切片、字段及返回位置。"""
import pytest

from tests.test_js_semantics import pipeline


def build(tmp_path, body):
    path = tmp_path / "Book.go"
    path.write_text("package book\n" + body + "\n", encoding="utf8")
    g = pipeline.build_ast_graph(files=[(".go", dict(list=[str(path)], count=1))],
                                 language=["go"], target_directory=str(tmp_path))
    assert not pipeline.graph_build_issue(g)
    return g


def result(g):
    ret = g.vs.select(raw_type="ReturnStatement")[-1]
    edge, = g.es.select(label="ast", role="value", _source=ret.index)
    return edge.target


def sources(g, target):
    return [e.source for e in g.es.select(label="dfg", _target=target)]


@pytest.mark.parametrize("expr,roles", [
    ("s[:]", {}), ("s[0:]", {"low": "0"}), ("s[:2]", {"high": "2"}),
    ("s[2:]", {"low": "2"}), ("s[1:3:3]", {"low": "1", "high": "3", "max": "3"}),
    ("s[i:j:k]", {"low": "i", "high": "j", "max": "k"}),
])
def test_slice(tmp_path, expr, roles):
    g = build(tmp_path, "func part(s []int,i,j,k int) []int{return " + expr + "}")
    root = result(g)
    assert g.vs[root]["raw_type"] == "slice_expression"
    from core.graph.go import slice_parts
    parts = slice_parts(g, root)
    assert {k: g.vs[i]["name"] for k, i in parts.items()} == dict(roles, operand="s")
    assert sorted(sources(g, root)) == sorted(parts.values())
    for vid in parts.values():
        if g.vs[vid]["label"] == "identifier":
            param, = g.vs.select(label="parameter", name=g.vs[vid]["name"])
            assert sources(g, vid) == [param.index]


def test_plain_return(tmp_path):
    g = build(tmp_path, "func part(s []int) []int{return s}")
    assert g.vs[result(g)]["name"] == "s"


@pytest.mark.parametrize("expr,value,zero", [
    ("Page{top:13}.top", "13", False), ("Page{next:13}.top", "0", True),
    ("Page{top:0,next:13}.top", "0", False), ("Page{5,13}.top", "5", False),
    ("Page{next:13,top:5}.top", "5", False), ("Shelf{p:Page{next:13},top:5}.p.top", "0", True),
    ("Page{top:5,next:5}.next", "5", False),
])
def test_projection(tmp_path, expr, value, zero):
    g = build(tmp_path, "type Page struct{top,next int}\ntype Shelf struct{p Page;top int}\n"
              "func read() int{return " + expr + "}")
    read = result(g)
    assert len(g.vs.select(raw_type="FieldDeclaration")) == 4
    from core.graph.go import field_source
    obj, decl, source = field_source(g, read)
    assert g.vs[obj]["go_type"] == "Page"
    assert g.vs[decl]["name"] == expr.split(".")[-1]
    assert g.vs[source]["name"] == value
    assert (g.vs[source]["raw_type"] == "zero_value") == zero
    assert sources(g, read) == [source]
    if ".next" in expr:
        assert source == g.vs.select(name="5")[-1].index


def test_unknown_struct(tmp_path):
    g = build(tmp_path, "func read() int{return Unknown{other:3}.count}")
    assert not sources(g, result(g))


@pytest.mark.parametrize("body,values,want", [
    ("l,r:=pair(4,8); return l,r", "x, /*页*/ y", ["x", "y"]),
    ("var l,r int; l,r=pair(4,8); return r,l", "y,x", ["x", "y"]),
    ("l, /*忽略*/ _,r:=pair(4,8,6);return l,r", "z,x,y", ["z", "y"]),
    ("var l,r=pair(4,8);return r,l", "17,17", ["17", "17"]),
])
def test_results(tmp_path, body, values, want):
    triple = "z" in values
    params = "x,y,z int" if triple else "x,y int"
    types = "int,int,int" if triple else "int,int"
    g = build(tmp_path, f"func pair({params})({types}){{return {values}}}\n"
              f"func view()(int,int){{{body}}}")
    call, = g.vs.select(name="pair", raw_type="CallExpression")
    ret, final = g.vs.select(raw_type="ReturnStatement")
    edges = g.es.select(label="ast", _source=ret.index, role="value")
    assert sorted(str(e.attributes().get("index")) for e in edges) == (["0", "1", "2"] if triple else ["0", "1"])
    from core.graph.go import result_slots, ordered
    slots = result_slots(g, call.index)
    assert len(slots) == (3 if triple else 2)
    assert [s.value for s in slots] == ordered(g, ret.index, "value")
    assert len(set(s.value for s in slots)) == len(slots)
    reads = ordered(g, final.index, "value")
    actual = []
    for read in reads:
        target, = sources(g, read)
        value, = sources(g, target)
        assert (target, value) in [(s.target, s.value) for s in slots]
        actual.append(g.vs[value]["name"])
    assert actual == want
    for slot in slots:
        if g.vs[slot.target]["name"] == "_":
            assert not sources(g, slot.target)
    if values == "17,17":
        assert sources(g, slots[1].target) == [slots[1].value]


def test_unknown_call(tmp_path):
    g = build(tmp_path, "func read()(int,int){a,b:=unknown();return a,b}")
    call, = g.vs.select(raw_type="CallExpression")
    from core.graph.go import result_slots
    assert not result_slots(g, call.index)


def test_single_call(tmp_path):
    g = build(tmp_path, "func book(a int)int{return a}\nfunc read()int{x:=book(3);return x}")
    target, = sources(g, result(g))
    assert g.vs[target]["name"] == "x"
    assert any(g.vs[i]["name"] == "a" for i in sources(g, target))


@pytest.mark.parametrize("body,values", [
    ("return []int{3,/*页*/7,11}[:2]", ["3", "7", "11"]),
    ("a:=[]int{7,3,11};return a[1:]", ["7", "3", "11"]),
    ("return []int{}[:]", []),
    ("return []int{3,3}[:]", ["3", "3"]),
])
def test_literal_container(tmp_path, body, values):
    from core.graph.go import ordered, slice_parts
    g = build(tmp_path, "func view()[]int{" + body + "}")
    obj = slice_parts(g, result(g))["operand"]
    if g.vs[obj]["label"] == "identifier":
        dec, = sources(g, obj)
        obj, = sources(g, dec)
    assert g.vs[obj]["raw_type"] == "composite_literal"
    elements = []
    for item in ordered(g, obj, "item"):
        edge, = g.es.select(_source=item, label="ast", role="value")
        elements.append(edge.target)
    assert len(set(elements)) == len(values)
    assert [g.vs[i]["name"] for i in elements] == values


@pytest.mark.parametrize("expr,value", [
    ("(Page{top:9}).top", "9"),
    ("((Page{})).top", "0"),
    ("(Shelf{p:Page{top:9},top:4}.p).top", "9"),
    ("Shelf{p:Page{top:9},top:4}.top", "4"),
])
def test_projection_group(tmp_path, expr, value):
    from core.graph.go import field_source
    g = build(tmp_path, "type Page struct{top int}\ntype Shelf struct{p Page;top int}\n"
              "func read() int{return " + expr + "}")
    obj, decl, source = field_source(g, result(g))
    assert g.vs[source]["name"] == value
    assert g.vs[decl]["name"] == "top"
    assert g.vs[obj]["go_type"] == ("Shelf" if value == "4" else "Page")


@pytest.mark.parametrize("fields,init", [
    ("_ int;_ int;last int", "3,5,9"),
    ("_,_,last int", "last:9"),
    ("first,next,last int", "3,5,9"),
])
def test_field_slots(tmp_path, fields, init):
    from core.graph.go import field_source, ordered
    g = build(tmp_path, "type Page struct{" + fields + "}\nfunc view()int{return Page{" + init + "}.last}")
    obj, decl, source = field_source(g, result(g))
    positions = sorted((int(e["index"]), e.target) for e in g.es.select(label="own")
                       if g.vs[e.target]["raw_type"] == "FieldDeclaration")
    assert [i for i, _ in positions] == [0, 1, 2]
    assert positions[-1][1] == decl and g.vs[source]["name"] == "9"
    for item, (_, field) in zip(ordered(g, obj, "item"), positions if "," in init else positions[-1:]):
        edge, = g.es.select(label="ast", role="field_decl", _source=item)
        assert edge.target == field


@pytest.mark.parametrize("body,expected", [
    ("{top,last:=pair(36,48);_=top;_=last}", ["27", "15"]),
    ("{top,last=pair(36,48);_=top;_=last}", ["48", "36"]),
    ("top,next:=pair(36,48);_=next", ["48", "15"]),
    ("top,last=last,top", ["15", "27"]),
])
def test_block_assignment(tmp_path, body, expected):
    from core.graph.go import ordered
    g = build(tmp_path, "func pair(x,y int)(int,int){return y,x}\n"
              "func read()(int,int){top,last:=pair(15,27);" + body + ";return top,last}")
    reads = ordered(g, g.vs.select(raw_type="ReturnStatement")[-1].index, "value")
    actual = []
    for read in reads:
        target, = sources(g, read)
        value, = sources(g, target)
        if body == "top,last=last,top":
            prev, = sources(g, value)
            value, = sources(g, prev)
        param, = sources(g, value)
        # 每次调用按本次实参绑定，不能从形参汇总来源取第一个常量。
        assign, = g.es.select(label="ast", role="lhs", _target=target if body != "top,last=last,top" else prev)
        call, = ordered(g, assign.source, "rhs")
        fn, = g.es.select(label="use", _source=call)
        arg = ordered(g, call, "arg")[ordered(g, fn.target, "param").index(param)]
        actual.append(g.vs[arg]["name"])
    assert actual == expected


@pytest.mark.parametrize("sep", [";", "\n"])
@pytest.mark.parametrize("start", ["var a,b int", "a,b:=pair(15,27)"])
def test_read_before_write(tmp_path, sep, start):
    from core.graph.go import ordered
    body = sep.join([start, "prev:=a", "a,b=pair(36,48)", "_=a", "return prev,b"])
    g = build(tmp_path, "func pair(x,y int)(int,int){return y,x}\nfunc read()(int,int){" + body + "}")
    ret = g.vs.select(raw_type="ReturnStatement")[-1]
    prev, last = ordered(g, ret.index, "value")
    var, = sources(g, prev)
    read, = sources(g, var)
    earlier, = sources(g, read)
    before, after = g.vs.select(raw_type="CallExpression")[0], g.vs.select(raw_type="CallExpression")[-1]
    from core.graph.go import result_slots
    written = result_slots(g, after.index)
    assert sources(g, last) == [written[1].target]
    if start.startswith("var"):
        assert not sources(g, earlier)
        for decl in g.es.select(label="own", _source=g.vs.select(name="read", raw_type="function_declaration")[0].index):
            if g.vs[decl.target]["name"] in ("a", "b"):
                assert not sources(g, decl.target)
    else:
        assert earlier == result_slots(g, before.index)[0].target


@pytest.mark.parametrize("branch,expected", [
    ("if flag {x,y:=pair(31,43);_=x;_=y}", [[19], [11]]),
    ("if flag {x,y=pair(31,43)}", [[19, 43], [11, 31]]),
    ("if flag {x,_=pair(31,43)}", [[19, 43], [11]]),
    ("if flag {x,y=pair(31,43)} else {x,y=pair(53,67)}", [[43, 67], [31, 53]]),
    ("if flag {x,y=pair(31,43);return x,y}", [[19], [11]]),
    ("if flag {x,y=pair(31,43)};x,y=pair(53,67)", [[67], [53]]),
    ("for flag {x,y=pair(31,43);break}", [[19, 43], [11, 31]]),
    ("switch flag {case true:x,y=pair(31,43)}", [[19, 43], [11, 31]]),
    ("for flag {if x>0 {x,y=pair(31,43);break};x,y=pair(53,67)}", [[19, 43, 67], [11, 31, 53]]),
])
def test_block_exits(tmp_path, branch, expected):
    from core.graph.go import ordered, result_slots
    g = build(tmp_path, "func pair(a,b int)(int,int){return b,a}\n"
              "func pages(flag bool)(int,int){x,y:=pair(11,19)\n" + branch + "\nreturn x,y}")
    fn, = g.vs.select(name="pages", raw_type="function_declaration")
    ret, = [e.target for e in g.es.select(_source=fn.index, label="own")
            if g.vs[e.target]["raw_type"] == "ReturnStatement"]
    origins = {}
    for call in g.vs.select(raw_type="CallExpression"):
        for slot in result_slots(g, call.index):
            param, = sources(g, slot.value)
            pos = ordered(g, slot.function, "param").index(param)
            arg = ordered(g, call.index, "arg")[pos]
            origins[slot.target] = int(g.vs[arg]["name"])
    assert [sorted(origins[i] for i in sources(g, read))
            for read in ordered(g, ret, "value")] == expected


@pytest.mark.parametrize("extra", ["n++", "if n>0 {n--}", "for n<0 {break}", "_=n"])
def test_prior_read_survives_control(tmp_path, extra):
    from core.graph.go import ordered
    g = build(tmp_path, "func view(n int)(int,int){var pages int\nold:=pages\npages=8\n"
              "{pages:=17;_=pages}\n" + extra + "\nreturn old,pages}")
    ret, = g.vs.select(raw_type="ReturnStatement")
    old, current = ordered(g, ret.index, "value")
    saved, = sources(g, old)
    read, = sources(g, saved)
    decl, = sources(g, read)
    assert not sources(g, decl)
    target, = sources(g, current)
    value, = sources(g, target)
    assert g.vs[value]["name"] == "8"


@pytest.mark.parametrize("head,roles", [
    ("arranged", ["condition"]),
    ("/* range */ arranged", ["condition"]),
    ("(!arranged)", ["condition"]),
    (";arranged;", ["condition"]),
    ("i:=0;i<2;i++", ["initializer", "condition", "update"]),
    ("i:=0;;i++", ["initializer", "update"]),
    ("range []int{1,2}", ["range"]),
    ("", []),
])
def test_loop_header(tmp_path, head, roles):
    g = build(tmp_path, "func pages(arranged bool)int{for " + head + "{break};return 1}")
    loop, = g.vs.select(raw_type="ForRangeStatement" if "range" in roles else "ForStatement")
    edges = g.es.select(label="ast", _source=loop.index)
    assert sorted(e["role"] for e in edges) == sorted(roles)
    if "update" in roles:
        update, = [e.target for e in edges if e["role"] == "update"]
        operand, = g.es.select(label="ast", _source=update, role="operand")
        assert sources(g, update) == [operand.target]
    if "arranged" in head:
        read = edges[0].target
        if "!" in head:
            assert g.vs[read]["operator"] == "!"
            operand, = g.es.select(label="ast", _source=read, role="value")
            read = operand.target
        param, = g.vs.select(label="parameter")
        assert sources(g, read) == [param.index]


@pytest.mark.parametrize("body,want", [
    ("for {n=7;break}", [7]),
    ("for ;; {if flag {n=7;break};n=8;break}", [7, 8]),
    ("for flag {n=7;break}", [3, 7]),
    ("for {switch flag {case true:break};n=8;break}", [8]),
])
def test_loop_exit(tmp_path, body, want):
    g = build(tmp_path, "func count(flag bool)int{n:=3;" + body + ";return n}")
    assert sorted(int(g.vs[sources(g, write)[0]]["name"]) for write in sources(g, result(g))) == want


@pytest.mark.parametrize("tail,want", [
    ("", [3, 7]), ("continue", [3, 7]), ("break", [3]),
])
def test_back_edge(tmp_path, tail, want):
    from core.graph.go import ordered
    g = build(tmp_path, "func read()(int,int){n:=3;old:=n;copy:=n\n"
              "for i:=0;i<2;i++{copy=n;n=7;" + tail + "}\nreturn old,copy}")
    for assign in g.vs.select(raw_type="AssignmentStatement"):
        lhs, = ordered(g, assign.index, "lhs")
        if g.vs[lhs]["name"] == "copy":
            inside, = ordered(g, assign.index, "rhs")
    old, = g.vs.select(name="old", go_binding="declare")
    before, = sources(g, old.index)
    for read, expected in [(inside, want), (before, [3])]:
        assert sorted(int(g.vs[sources(g, w)[0]]["name"]) for w in sources(g, read)) == expected


@pytest.mark.parametrize("jump,expected", [("break", [8]), ("break /*页*/ Shelf", [5])])
def test_jump_values(tmp_path, jump, expected):
    g = build(tmp_path, "func read()int{n:=3;Shelf: /*书*/ for {for {n=5;" + jump +
              "};n=8;break Shelf};return n}")
    assert [int(g.vs[sources(g, w)[0]]["name"]) for w in sources(g, result(g))] == expected
    # 跳转后即使赋值不可达，左值也不能被当作同名读取。
    for assign in g.vs.select(raw_type="AssignmentStatement"):
        lhs, = g.es.select(label="ast", role="lhs", _source=assign.index)
        assert not list(g.es.select(label="dfg", type="same", _target=lhs.target))


@pytest.mark.parametrize("jump,outer", [
    ("break", False), ("break Row", False), ("break Shelf", True),
    ("continue", False), ("continue Row", False), ("continue Shelf", True),
])
def test_jump_destination(tmp_path, jump, outer):
    # 两层都不改变返回值，目标只能从控制关系核实。
    label = "Row: " if jump.endswith("Row") else ""
    body = "Shelf: for flag {" + label + "for flag {" + jump + "};break Shelf}"
    g = build(tmp_path, "func read(flag bool)int{" + body + ";return 3}")
    loops = g.vs.select(raw_type="ForStatement")
    nested, = [v for v in loops if any(g.vs[e.source]["raw_type"] == "ForStatement"
                                     for e in g.es.select(label="own", _target=v.index))]
    control, = [e.target for e in g.es.select(label="own", _source=nested.index)
                if g.vs[e.target]["raw_type"] in ("break_statement", "continue_statement")]
    dest, = g.es.select(label="use", role="jump_target", _source=control)
    assert dest.target in [v.index for v in loops]
    assert (dest.target != nested.index) == outer


@pytest.mark.parametrize("statement", ["break Missing", "continue Missing"])
def test_unresolved_jump(tmp_path, statement):
    g = build(tmp_path, "func view(flag bool)int{for flag {" + statement + "};return 2}")
    jump, = g.vs.select(raw_type=statement.split()[0] + "_statement")
    assert not list(g.es.select(label="use", _source=jump.index))
