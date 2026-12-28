"""使用合成翻译单元检验 C++ 直接语义边。"""
import pytest

from tests.test_js_semantics import pipeline
from core.graph.c import cast_parts, macro_sources, ordinary_candidates


def build(tmp_path, *sources):
    paths = []
    for i, text in enumerate(sources):
        f = tmp_path / f"page{i}.cpp"
        f.write_text(text, encoding="utf8")
        paths.append(str(f))
    g = pipeline.build_ast_graph(files=[(".cpp", dict(list=paths, count=len(paths)))],
                                 language=["cpp"], target_directory=str(tmp_path))
    assert not pipeline.graph_build_issue(g)
    return g


def incoming(g, i):
    return [e.source for e in g.es.select(_target=i, label="dfg")]


@pytest.mark.parametrize("kind", ["short", "int", "const int *", "int **", "Sheet"])
def test_conversion(tmp_path, kind):
    g = build(tmp_path, f"typedef unsigned char Sheet; int f(int n){{return ({kind})n;}}")
    cast, = g.vs.select(raw_type="CastExpression")
    target, value, decl = cast_parts(g, cast.index)
    assert target == kind.replace("**", "* *")
    assert incoming(g, cast.index) == [value] and g.vs[value]["name"] == "n"
    if kind == "Sheet":
        assert g.vs[decl]["underlying_type"] == "unsigned char"


def test_plain(tmp_path):
    g = build(tmp_path, "int f(int n){return n;}")
    assert len(g.vs.select(label="parameter")) == 1


@pytest.mark.parametrize("order", [(7, 13), (13, 7)])
def test_units(tmp_path, order):
    g = build(tmp_path, *(f"#define RATE {n}\nint page{i}(){{return RATE;}}" for i, n in enumerate(order)))
    refs = g.vs.select(raw_type="MacroReference")
    assert len(refs) == 2
    for ref in refs:
        state, ((decl, value),) = macro_sources(g, ref.index)
        assert state == "certain" and incoming(g, ref.index) == [value]
        assert g.vs[decl]["name"] == "RATE"
        owner, = g.es.select(label="own", _target=decl)
        assert str(order[0 if g.vs[owner.source]["name"].endswith("0.cpp") else 1]) == g.vs[value]["name"]


def test_optional_macro(tmp_path):
    g = build(tmp_path, "int f(int x){\n#if OPT\n#define x 8\n#endif\nreturn x;}")
    ref, = g.vs.select(raw_type="MacroReference")
    assert macro_sources(g, ref.index)[0] == "possible"
    assert ordinary_candidates(g, ref.index) == [g.vs.find(label="parameter").index]
    assert not incoming(g, ref.index)


def test_cancel(tmp_path):
    g = build(tmp_path, "#define RATE 8\n#undef RATE\nint f(int RATE){return RATE;}")
    read, = g.vs.select(label="identifier", name="RATE")
    assert g.vs.find(label="parameter").index in incoming(g, read.index)


@pytest.mark.parametrize("source,expected", [
    ("int f(int a=7){return a;} int g(){return f();}", [("default", "7")]),
    ("int f(int a=7){return a;} int g(){return f(4);}", [("argument", "4")]),
    ("int f(int v=8); int f(int x){return x;} int g(){return f();}", [("default", "8")]),
    ("namespace P{int f(int a=6){return a;}} namespace Q{int f(int a=9){return a;}}"
     "int g(){return Q::f();}", [("default", "9")]),
])
def test_call(tmp_path, source, expected):
    g = build(tmp_path, source)
    call, = g.vs.select(raw_type="CallExpression")
    target, = g.es.select(_source=call.index, label="use")
    assert g.vs[target.target]["raw_type"] == "FunctionDefinition"
    from core.graph.cpp import call_bindings
    assert [(kind, g.vs[value]["name"]) for _, _, kind, value in call_bindings(g, call.index)] == expected


def test_ambiguous(tmp_path):
    g = build(tmp_path, "int f(int x=3); int f(long y=9); int g(){return f();}")
    call, = g.vs.select(raw_type="CallExpression")
    assert not g.es.select(_source=call.index, label="use")


def test_per_call(tmp_path):
    g = build(tmp_path, "int f(int a,int b=8){return a+b;} int g(){return f(1)+f(2,3);}")
    from core.graph.cpp import call_bindings
    assert sorted([[g.vs[v]["name"] for _, _, _, v in call_bindings(g, c.index)]
                   for c in g.vs.select(raw_type="CallExpression")]) == [["1", "8"], ["2", "3"]]


@pytest.mark.parametrize("capture,name,mode", [
    ("=", "a", "value"), ("=", "b", "value"), ("a", "a", "value"), ("&a", "a", "reference")
])
def test_capture(tmp_path, capture, name, mode):
    g = build(tmp_path, f"int f(int a,int b){{return [{capture}](){{return {name};}}();}}")
    call, = g.vs.select(raw_type="CallExpression")
    closure, = g.vs.select(raw_type="LambdaExpression")
    assert [e.target for e in g.es.select(_source=call.index, label="use")] == [closure.index]
    from core.graph.cpp import captures
    read, = g.vs.select(label="identifier", name=name)
    source = g.vs.find(label="parameter", name=name).index
    assert captures(g, closure.index) == [(mode, source)]
    assert incoming(g, read.index) == [source]
    assert incoming(g, call.index) == [read.index]


def test_shadow(tmp_path):
    g = build(tmp_path, "int f(int n){{int n=41;return [=](){return n;}();}}")
    ref, = g.vs.select(raw_type="LambdaExpression")
    from core.graph.cpp import captures
    (_, src), = captures(g, ref.index)
    assert g.vs[src]["label"] == "identifier"
    assert [g.vs[i]["name"] for i in incoming(g, src)] == ["41"]


def test_separate(tmp_path):
    g = build(tmp_path, "int f(int n){return [](int n){return n;}(53)+[](int n){return n;}(27);}")
    from core.graph.cpp import call_bindings, captures
    targets = set()
    for call in g.vs.select(raw_type="CallExpression"):
        use, = g.es.select(_source=call.index, label="use")
        assert not captures(g, use.target)
        (_, param, _, arg), = call_bindings(g, call.index)
        assert incoming(g, param) == [arg]
        targets.add(param)
    assert len(targets) == 2


@pytest.mark.parametrize("body,target", [
    ("auto choose=[](){return 42;};return choose();", "LambdaExpression"),
    ("auto choose=[](){return 42;};return ::choose();", "FunctionDefinition"),
    ("{auto choose=[](){return 42;};}return choose();", "FunctionDefinition"),
])
def test_local_callable(tmp_path, body, target):
    g = build(tmp_path, "int choose(int x=16){return x;} int f(){" + body + "}")
    c, = g.vs.select(raw_type="CallExpression")
    edge, = g.es.select(label="use", _source=c.index)
    assert g.vs[edge.target]["raw_type"] == target
    assert len(g.es.select(_source=c.index, role="default_argument")) == (target == "FunctionDefinition")


def test_shadow_callback(tmp_path):
    g = build(tmp_path, "int choose(int x=16){return x;} int f(int (*choose)()){return choose();}")
    c, = g.vs.select(raw_type="CallExpression")
    assert not g.es.select(label="use", _source=c.index)
    assert not incoming(g, c.index)


@pytest.mark.parametrize("expr,expected", [
    ("(choose)()", [("default", "12")]),
    ("((choose))(31)", [("argument", "31")]),
    ("([](int x=43){return x;})()", [("default", "43")]),
    ("[](int x=43){return x;}(47)", [("argument", "47")]),
    ("[](int a,int b=5){return a+b;}(7)", [("argument", "7"), ("default", "5")]),
])
def test_callable_slots(tmp_path, expr, expected):
    from core.graph.cpp import call_bindings
    g = build(tmp_path, "int choose(int x=12){return x;} int f(){return " + expr + ";}")
    c, = g.vs.select(raw_type="CallExpression")
    assert [(kind, g.vs[val]["name"]) for _, _, kind, val in call_bindings(g, c.index)] == expected


def test_lambda_defaults_separate(tmp_path):
    from core.graph.cpp import call_bindings
    g = build(tmp_path, "int f(){return [](int n=19){return n;}()+[](int n=23){return n;}();}")
    slots = [call_bindings(g, c.index)[0] for c in g.vs.select(raw_type="CallExpression")]
    assert len({s[1] for s in slots}) == 2
    assert sorted(g.vs[s[3]]["name"] for s in slots) == ["19", "23"]


@pytest.mark.parametrize("body,expected", [
    ("int pages=61; return pages;", []),
    ("{int pages=67; return pages;}", []),
    ("int old=pages; {int pages=73; return old+pages;}", ["value"]),
    ("int old=pages; return old;", ["value"]),
])
def test_capture_reads_only(tmp_path, body, expected):
    from core.graph.cpp import captures
    g = build(tmp_path, "int f(){int pages=31;return [=](){" + body + "}();}")
    closure, = g.vs.select(raw_type="LambdaExpression")
    for edge in g.es.select(label="ast", role="value"):
        if g.vs[edge.source]["label"] == "identifier":
            assert g.vs[edge.source]["cpp_binding"] == "declaration"
            assert incoming(g, edge.source) == [edge.target]
    assert [mode for mode, _ in captures(g, closure.index)] == expected


@pytest.mark.parametrize("body,local", [
    ("auto find=[](){return 2;};return find();", True),
    ("auto find=[](){return 2;};return ::find();", False),
    ("{auto find=[](){return 2;};}return find();", False),
])
def test_callable_name_source(tmp_path, body, local):
    g = build(tmp_path, "int find(int a=8){return a;} int f(){" + body + "}")
    obj, = g.vs.select(cpp_binding="declaration", name="find")
    ref, = [v for v in g.vs.select(label="identifier", name="find") if v.index != obj.index]
    assert incoming(g, ref.index) == ([obj.index] if local else [])


@pytest.mark.parametrize("body,value", [
    ("int read(int y=42);return read();", "42"),
    ("int read(int y=42);return ::read();", "18"),
    ("{int read(int y=42);}return read();", "18"),
    ("int read(int y=42);return read(25);", "25"),
])
def test_block_default(tmp_path, body, value):
    from core.graph.cpp import call_bindings
    g = build(tmp_path, "int read(int x=18){return x;} int f(){" + body + "}")
    c, = g.vs.select(raw_type="CallExpression")
    (_, param, _, v), = call_bindings(g, c.index)
    assert g.vs[param]["name"] == "x" and g.vs[v]["name"] == value


@pytest.mark.parametrize("expr", ["([](int x=45){return x;})", "(([](int x=45){return x;}))"])
def test_parenthesized_object(tmp_path, expr):
    from core.graph.cpp import call_bindings
    g = build(tmp_path, "int f(){auto item=" + expr + ";return item();}")
    c, = g.vs.select(raw_type="CallExpression")
    assert g.vs[call_bindings(g, c.index)[0][3]]["name"] == "45"


@pytest.mark.parametrize("statement,decl", [("int (pages)=65;", True), ("return int(pages);", False)])
def test_parenthesized_integer(tmp_path, statement, decl):
    tail = "return pages;" if decl else ""
    g = build(tmp_path, "int f(int pages){return [=](){" + statement + tail + "}();}")
    if not decl:
        assert len(g.vs.select(raw_type="CallExpression")) == 2
    assert bool(g.vs.select(name="pages", cpp_binding="declaration")) == decl


@pytest.mark.parametrize("body,value", [
    ("{auto get=[](){return 71;};}return get();", "32"),
    ("{auto get=[](){return 71;};return get();}", "71"),
])
def test_closure_lookup(tmp_path, body, value):
    g = build(tmp_path, "int f(){auto get=[](){return 32;};" + body + "}")
    c, = g.vs.select(raw_type="CallExpression")
    ref, = g.es.select(_source=c.index, role="callee")
    target, = g.es.select(_source=c.index, label="use")
    origin, = incoming(g, ref.target)
    assert incoming(g, origin) == [target.target]
    assert [g.vs[i]["name"] for i in incoming(g, c.index)] == [value]


@pytest.mark.parametrize("name,count", [("::get", 0), ("get", 1)])
def test_qualified_capture(tmp_path, name, count):
    from core.graph.cpp import captures
    g = build(tmp_path, "int get(){return 3;} int f(){auto get=[](){return 32;};"
              "return [=](){return " + name + "();}();}")
    assert sum(len(captures(g, x.index)) for x in g.vs.select(raw_type="LambdaExpression")) == count


@pytest.mark.parametrize("body,values", [
    ("auto idle=[](){return 98;};return 22;", ["22"]),
    ("if(flag){return 7;}return 22;", ["22", "7"]),
    ("return [](){return 22;}();", ["<lambda>"]),
])
def test_only_own_returns(tmp_path, body, values):
    g = build(tmp_path, "int f(int flag){" + body + "} int run(){return f(1);}")
    c, = g.vs.select(raw_type="CallExpression", name="f")
    assert sorted(g.vs[i]["name"] for i in incoming(g, c.index)) == sorted(["1", *values])


@pytest.mark.parametrize("statement,local,mode", [
    ("int ((( /*页*/ pages )))=52;return pages;", "pages", []),
    ("int ((copy))=pages;return copy;", "copy", ["value"]),
    ("return int(((pages)));", None, ["value"]),
])
def test_grouped_name(tmp_path, statement, local, mode):
    from core.graph.cpp import captures
    g = build(tmp_path, "int f(){int pages=4;return [=](){" + statement + "}();}")
    closure, = g.vs.select(raw_type="LambdaExpression")
    assert [m for m, _ in captures(g, closure.index)] == mode
    assert len(g.vs.select(raw_type="CallExpression")) == (1 if local else 2)
    if local:
        read, = g.vs.select(name=local, cpp_binding="read")
        decl, = incoming(g, read.index)
        assert g.vs[decl]["cpp_binding"] == "declaration"
        source, = incoming(g, decl)
        assert g.vs[source]["name"] == ("pages" if mode else "52")


@pytest.mark.parametrize("outer,body,modes", [
    ("=", "return [=](){return pages;}();", ["value", "value"]),
    ("&", "return [pages](){return pages;}();", ["reference", "value"]),
    ("=", "return pages+[&](){return pages;}();", ["value", "reference"]),
    ("=", "int pages=8;return [&](){return pages;}();", [None, "reference"]),
    ("=", "return [=](){int pages=9;return pages;}();", [None, None]),
    ("=", "return [&](){return [=](){return pages;}();}();", ["value", "reference", "value"]),
])
def test_nested_capture_identity(tmp_path, outer, body, modes):
    from core.graph.cpp import captures
    g = build(tmp_path, "int f(){int pages=6;return [" + outer + "](){" + body + "}();}")
    closures = g.vs.select(raw_type="LambdaExpression")
    assert len(closures) == len(modes)
    declarations = g.vs.select(name="pages", cpp_binding="declaration")
    for closure, mode in zip(closures, modes):
        expected = [(mode, declarations[-1].index)] if mode else []
        assert list(captures(g, closure.index)) == expected
        edges = g.es.select(_source=closure.index, label="ast", role="capture")
        assert [(e["mode"], e.target) for e in edges] == expected
