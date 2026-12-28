"""合成 C# 程序的声明、操作数及实际数据来源。"""
import pytest

from tests.test_js_semantics import pipeline


def build(tmp_path, code):
    f = tmp_path / "Book.cs"
    f.write_text(code, encoding="utf8")
    g = pipeline.build_ast_graph(files=[(".cs", dict(list=[str(f)], count=1))],
                                 language=["csharp"], target_directory=str(tmp_path))
    assert not pipeline.graph_build_issue(g)
    return g


def children(g, v, role):
    return [g.vs[e.target] for e in g.es.select(_source=v.index, label="ast", role=role)]


def sources(g, v):
    return [g.vs[e.source] for e in g.es.select(_target=v.index, label="dfg")]


@pytest.mark.parametrize("role,names", [
    ("condition", [">", ">"]), ("iftrue", ["<ternary>", "a"]), ("iffalse", ["4", "b"]),
])
def test_ternary(tmp_path, role, names):
    g = build(tmp_path, "class C{int f(int a,int b){return a>0 ? /*分*/ (b>0?a:b) : 4;}}")
    assert [x["name"] for v in g.vs.select(type="ternary") for x in children(g, v, role)] == names


@pytest.mark.parametrize("part", ["selector", "cases", "exit"])
def test_switch(tmp_path, part):
    g = build(tmp_path, """class C{int f(int x){int y=6;
        switch(x){default:y=14;break;case 1:case 3:y=8;break;case 4:return 17;}
        return y;}}""")
    branch, = g.vs.select(type="switch")
    if part == "selector":
        assert [n["name"] for n in children(g, branch, "condition")] == ["x"]
    elif part == "cases":
        arms = children(g, branch, "iftrue")
        assert [a["type"] for a in arms] == ["default", "case", "case"]
        assert [[k["name"] for k in children(g, a, "key")] for a in arms] == [[], ["1", "3"], ["4"]]
        assert len(g.vs.select(type="break")) == 2
    else:
        read, = [x for r in g.vs.select(label="return") for x in children(g, r, "value") if x["name"] == "y"]
        assert sorted(z["name"] for x in sources(g, read) for z in sources(g, x)) == ["14", "8"]


@pytest.mark.parametrize("expr,expected", [
    ("take(second:6)", ["8", "6"]), ("take(second:4,first:3)", ["3", "4"]),
    ("take(2,7)", ["2", "7"]), ("take()", ["8", "1"]),
])
def test_binding(tmp_path, expr, expected):
    g = build(tmp_path, "class C{int take(int first=8,int second=1){return first+second;}"
              "int use(){return " + expr + ";}}")
    call, = g.vs.select(raw_type="invocation_expression")
    args = g.es.select(_source=call.index, label="ast", role_in=["arg", "default_argument"])
    assert [g.vs[e.target]["name"] for e in sorted(args, key=lambda e: int(e["arg_index"]))] == expected
    from core.graph.csharp import call_bindings
    slots = call_bindings(g, call.index)
    assert [g.vs[v]["name"] for _, _, _, v in slots] == expected
    for _, param, _, value in slots:
        assert [x.index for x in sources(g, g.vs[param])] == [value]


def test_binding_owner(tmp_path):
    g = build(tmp_path, "class A{public static int f(int x=3){return x;}}"
              "class B{int f(int y=5){return y;}int use(){return A.f()+f();}}")
    for call in g.vs.select(raw_type="invocation_expression"):
        edge, = g.es.select(_source=call.index, label="use")
        parent, = g.es.select(_target=edge.target, label="own")
        assert g.vs[parent.source]["name"] == ("A" if "." in call["name"] else "B")


def test_binding_required(tmp_path):
    g = build(tmp_path, "class C{int f(int x){return x;}int use(){return f(2);}}")
    x, = g.vs.select(label="parameter")
    assert [v["name"] for v in sources(g, x)] == ["2"]


def test_binding_ambiguous(tmp_path):
    g = build(tmp_path, "class C{int f(int x=7){return x;}int f(long x=4){return 5;}int use(){return f();}}")
    call, = g.vs.select(raw_type="invocation_expression")
    assert not g.es.select(_source=call.index, label="use")
    assert not children(g, call, "default_argument")


@pytest.mark.parametrize("body,want", [
    ("return this.Count;", "8"), ("return Count;", "8"), ("return A.Count;", "6"),
])
def test_property_owner(tmp_path, body, want):
    g = build(tmp_path, "class A{public static int Count=>6;}class B{int Count{get{return 8;}set{}}"
              "int see(){" + body + "}}")
    reads = [v for v in g.vs.select(name="Count") if v["raw_type"] != "property_declaration"]
    read, = reads
    getter, = children(g, read, "getter")
    assert getter["name"] == "get"
    assert [v["name"] for v in sources(g, read)] == [want]


def test_property_auto(tmp_path):
    g = build(tmp_path, "class B{int N{get;set;}int see(){return N;}}")
    prop, = g.vs.select(raw_type="property_declaration")
    get, = g.vs.select(name="get")
    assert children(g, get, "storage") == [prop]
    assert not g.vs.select(label="const")


def test_property_shadow(tmp_path):
    g = build(tmp_path, "class B{int N{get{return 8;}}int see(int N){return N;}}")
    p, = g.vs.select(label="parameter")
    read, = [v for v in g.vs.select(name="N") if v["label"] == "identifier"
             and v["raw_type"] != "property_declaration"]
    assert not children(g, read, "getter")
    assert sources(g, read) == [p]


def test_combined_returns(tmp_path):
    g = build(tmp_path, """class C{int N{get{return 21;}}
        int pick(int i=6){switch(i){case 6:return N; default:return 9;}}
        int use(){return pick();}}""")
    call, = g.vs.select(raw_type="invocation_expression")
    assert sorted(x["name"] for x in sources(g, call)) == ["9", "N"]


def test_combined_null(tmp_path):
    from core.graph.csharp import call_bindings
    g = build(tmp_path, 'class C{int f(string s="b"){return s==null?8:9;}'
              'int use(){return f()+f(null);}}')
    slots = [call_bindings(g, v.index)[0] for v in g.vs.select(raw_type="invocation_expression")]
    assert sorted((mode, g.vs[value]["name"]) for _, _, mode, value in slots) == [
        ("argument", "null"), ("default", '"b"')]


@pytest.mark.parametrize("accessors,initializer,root,parts", [
    ("get;set;", "", None, []),
    ("get;set;", " = 0;", "0", []),
    ("get;", " = 16;", "16", []),
    ("get;set;", " = -12;", "-", ["12"]),
    ("get;set;", " = 4+9;", "+", ["4", "9"]),
])
def test_property_initializer(tmp_path, accessors, initializer, root, parts):
    g = build(tmp_path, "class C{int Size{" + accessors + "}" + initializer +
              " int Read(){return Size+this.Size;}}")
    prop, = g.vs.select(raw_type="property_declaration")
    getter, = g.vs.select(name="get")
    assert children(g, getter, "storage") == [prop]
    assert not children(g, getter, "value")
    assert not sources(g, getter)
    reads = [v for v in g.vs if children(g, v, "getter")]
    assert len(reads) == 2
    for read in reads:
        assert children(g, read, "getter") == [getter]
        assert sources(g, read) == [prop]
    init = children(g, prop, "initializer")
    assert sources(g, prop) == init
    if root is None:
        assert not init and not g.vs.select(label="const")
        return
    value, = init
    assert value["name"] == root
    operands = children(g, value, "operand") + children(g, value, "lhs") + children(g, value, "rhs")
    assert [v["name"] for v in operands] == parts
    assert len(g.vs.select(label="const")) == (len(parts) or 1)


def test_property_initializer_owners(tmp_path):
    g = build(tmp_path, "class A{public static int Size{get;}=7;}"
              "class B{static int Size{get;}=8;static int Read(){return Size+A.Size;}}")
    values = {}
    for read in g.vs:
        if children(g, read, "getter"):
            prop, = sources(g, read)
            owner, = g.es.select(_target=prop.index, label="own")
            value, = sources(g, prop)
            values[g.vs[owner.source]["name"]] = value["name"]
            assert children(g, prop, "initializer") == [value]
    assert values == {"A": "7", "B": "8"}


def test_property_initializer_single_call(tmp_path):
    g = build(tmp_path, "class C{static int Start(){return 4;}"
              "int Size{get;set;}=Start();int Read(){return Size+Size;}}")
    prop, = g.vs.select(raw_type="property_declaration")
    call, = g.vs.select(raw_type="invocation_expression")
    assert children(g, prop, "initializer") == sources(g, prop) == [call]
    assert not children(g, call, "getter")
