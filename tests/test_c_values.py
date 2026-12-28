"""只用合成的 C 翻译单元检查生产图和直接边。"""
import pytest

from tests.test_js_semantics import pipeline


def build(tmp_path, *units):
    paths = []
    for index, source in enumerate(units):
        path = tmp_path / f"shelf{index}.c"
        path.write_text(source, encoding="utf8")
        paths.append(str(path))
    g = pipeline.build_ast_graph(files=[(".c", dict(list=paths, count=len(paths)))],
                                 language=["c"], target_directory=str(tmp_path))
    assert not pipeline.graph_build_issue(g)
    return g


def inputs(g, i):
    return [e.source for e in g.es.select(_target=i, label="dfg")]


@pytest.mark.parametrize("spec,want", [
    ("short", "short"), ("int", "int"), ("signed char", "signed char"),
    ("unsigned /*宽度*/ short", "unsigned short"), ("const int*", "const int *"),
    ("int * *", "int * *"), ("int *const *", "int * const *"),
])
def test_cast(tmp_path, spec, want):
    g = build(tmp_path, f"int page(int count){{return ({spec})count;}}")
    cast, = g.vs.select(raw_type="CastExpression")
    value, = g.es.select(_source=cast.index, label="ast", role="value")
    assert inputs(g, cast.index) == [value.target]
    assert g.vs[value.target]["name"] == "count"
    assert cast["name"] == f"({want})"
    from core.graph.c import cast_parts
    assert cast_parts(g, cast.index) == (want, value.target, None)


def test_alias(tmp_path):
    g = build(tmp_path, "typedef unsigned short Sheet; int read(int v){return (int)(Sheet)v;}")
    outer, inner = g.vs.select(raw_type="CastExpression")
    assert inputs(g, outer.index) == [inner.index]
    val, = inputs(g, inner.index)
    from core.graph.c import cast_parts
    _, _, decl = cast_parts(g, inner.index)
    assert g.vs[val]["name"] == "v"
    assert g.vs[decl]["name"] == "Sheet"
    assert g.vs[decl]["underlying_type"] == "unsigned short"


def test_plain(tmp_path):
    g = build(tmp_path, "int page(int n){return (n);}")
    assert not list(g.vs.select(raw_type="CastExpression"))


@pytest.mark.parametrize("head,expected", [
    ("#define SIZE 4", ["4"]),
    ("#define SIZE (4 + 3)", ["(4 + 3)"]),
    ("#if 0\n#define SIZE 4\n#else\n#define SIZE 8\n#endif", ["8"]),
    ("#if defined(LARGE)\n#define SIZE 4\n#else\n#define SIZE 8\n#endif", ["4", "8"]),
    ("#define SIZE COUNT\n#define COUNT 5", ["COUNT"]),
])
def test_macro(tmp_path, head, expected):
    g = build(tmp_path, head + "\nint pages(void){return SIZE;}")
    ref, = g.vs.select(raw_type="MacroReference")
    from core.graph.c import macro_sources
    mode, entries = macro_sources(g, ref.index)
    assert sorted(g.vs[value]["name"] for _, value in entries) == expected
    assert mode == ("certain" if len(expected) == 1 else "possible")
    assert inputs(g, ref.index) == ([entries[0][1]] if mode == "certain" else [])


@pytest.mark.parametrize("head", ["#define N 3\n#undef N", "#define N(x) (x)", ""])
def test_parameter(tmp_path, head):
    g = build(tmp_path, head + "\nint page(int N){return N;}")
    read, = g.vs.select(raw_type="identifier", name="N")
    param, = inputs(g, read.index)
    assert g.vs[param]["label"] == "parameter"


@pytest.mark.parametrize("order", [(11, 41), (41, 11)])
def test_units(tmp_path, order):
    g = build(tmp_path, *(f"#define SIZE {n}\nint page{i}(void){{return SIZE;}}"
                          for i, n in enumerate(order)))
    refs = g.vs.select(raw_type="MacroReference")
    assert len(refs) == 2
    for ref in refs:
        value, = inputs(g, ref.index)
        assert g.vs[value]["file_path"] == ref["file_path"]
        assert ref["file_path"].endswith(f"shelf{order.index(int(g.vs[value]['name']))}.c")


def test_redefine(tmp_path):
    g = build(tmp_path, "#define N 3\nint a(void){return N;}\n#undef N\n"
              "#define N 7\nint b(void){return N;}")
    refs = g.vs.select(raw_type="MacroReference")
    assert [[g.vs[i]["name"] for i in inputs(g, r.index)] for r in refs] == [["3"], ["7"]]


@pytest.mark.parametrize("decl", ["Page", "Page, Other", "Other, Page",
                                  "*const Ref, Page", "Page, *const Ref", "*Page"])
def test_declarators(tmp_path, decl):
    from core.graph.c import cast_parts
    g = build(tmp_path, f"typedef unsigned short {decl}; int read(int n){{return (Page)n;}}")
    defs = g.vs.select(raw_type="TypeDefinition")
    assert [d["name"] for d in defs] == [part.split()[-1].strip("*") for part in decl.split(",")]
    for d in defs:
        suffix = " * const" if d["name"] == "Ref" else " *" if decl == "*Page" else ""
        assert d["underlying_type"] == "unsigned short" + suffix
    cast, = g.vs.select(raw_type="CastExpression")
    _, value, target = cast_parts(g, cast.index)
    assert target == defs.select(name="Page")[0].index
    assert inputs(g, cast.index) == [value]


@pytest.mark.parametrize("condition,want", [
    ("1", "unsigned char"), ("0", "signed char"), ("defined(WIDE)", None),
])
def test_alias_branch(tmp_path, condition, want):
    from core.graph.c import cast_parts
    g = build(tmp_path, "typedef signed char Tag;\nint pick(int n){int a=(Tag)n;{\n"
              f"#if {condition}\ntypedef unsigned char Tag;\n#endif\n"
              "a=(Tag)n;}return (Tag)n;}")
    decls = [cast_parts(g, cast.index)[2] for cast in g.vs.select(raw_type="CastExpression")]
    assert [g.vs[i]["underlying_type"] if i is not None else None for i in decls] == [
        "signed char", want, "signed char"]
    assert decls[0] == decls[-1]


@pytest.mark.parametrize("prefix,other,source", [
    ("", "", "parameter"),
    ("int COST=6;", "", "identifier"),
    ("{int COST=9;}", "", "parameter"),
    ("", "#else\n#define COST 23", None),
    ("", "#else\n#undef COST", "parameter"),
])
def test_absent_path(tmp_path, prefix, other, source):
    g = build(tmp_path, "int other(int COST){return COST;}\nint page(int COST){{" + prefix +
              "\n#if defined(LARGE)\n#define COST 71\n" + other + "\n#endif\nreturn COST;}}")
    ref, = g.vs.select(raw_type="MacroReference")
    assert not inputs(g, ref.index)
    targets = [e.target for e in g.es.select(_source=ref.index, label="use", role="ordinary_candidate")]
    assert [g.vs[j]["label"] for j in targets] == ([] if source is None else [source])
    if source == "parameter":
        assert targets == [g.vs.select(label="parameter")[-1].index]
    from core.graph.c import ordinary_candidates
    assert ordinary_candidates(g, ref.index) == targets


def test_no_visible_name(tmp_path):
    g = build(tmp_path, "int other(int N){return N;}\n#if defined(W)\n#define N 5\n#endif\n"
              "int page(void){return N;}")
    ref, = g.vs.select(raw_type="MacroReference")
    assert not list(g.es.select(_source=ref.index, label="use", role="ordinary_candidate"))


@pytest.mark.parametrize("stars,params,names", [
    ("", "int slot", ["slot"]),
    ("*", "int slot", ["slot"]),
    ("**", "int slot", ["slot"]),
    ("**", "int (*cb)(int slot), int row", ["cb", "row"]),
])
def test_function_chain(tmp_path, stars, params, names):
    from core.graph.c import ordinary_candidates
    g = build(tmp_path, f"int {stars}read({params}){{\n#if defined(BIG)\n#define slot 4\n"
              "#endif\nreturn 0+slot;}")
    fn, = g.vs.select(name="read", label="function")
    owned = [e.target for e in g.es.select(label="own", _source=fn.index)
             if g.vs[e.target]["label"] == "parameter"]
    assert [g.vs[i]["name"] for i in owned] == names
    ref, = g.vs.select(raw_type="MacroReference")
    assert ordinary_candidates(g, ref.index) == (owned if names == ["slot"] else [])
    assert not inputs(g, ref.index)


@pytest.mark.parametrize("decl", ["pos, cost=8", "cost=8, pos", "(pos)=weight", "pos=weight"])
def test_declaration_order(tmp_path, decl):
    from core.graph.c import ordinary_candidates
    init = "pos=cost;" if "cost" in decl else ""
    g = build(tmp_path, f"int page(void){{\nint weight=9;\nint {decl};\n{init}\n"
              "#if defined(X)\n#define pos 5\n#endif\nreturn pos;}")
    ref, = g.vs.select(raw_type="MacroReference")
    target, = ordinary_candidates(g, ref.index)
    assert g.vs[target]["lineno"] == 3
    if not init:
        read, = g.vs.select(name="weight", lineno=3)
        original, = g.vs.select(name="weight", lineno=2)
        assert inputs(g, read.index) == [original.index]
        lhs, = g.es.select(_target=target, label="ast", role="lhs")
        rhs, = g.es.select(_source=lhs.source, label="ast", role="rhs")
        assert rhs.target == read.index


@pytest.mark.parametrize("first,second,other", [
    ("(Byte)", "*Ptr", "unsigned char *"),
    ("*Ptr", "(Byte)", "unsigned char *"),
    ("( /*书*/ Byte)", "*Ptr", "unsigned char *"),
    ("Byte", "Ptr(int)", "unsigned char ( int )"),
    ("Byte", "(*Ptr)(int)", "unsigned char ( * ) ( int )"),
    ("Byte", "Ptr[4]", "unsigned char [ 4 ]"),
])
def test_alias_form(tmp_path, first, second, other):
    from core.graph.c import cast_parts
    g = build(tmp_path, f"typedef unsigned char {first}, {second}; int read(int n){{return (Byte)n;}}")
    defs = g.vs.select(raw_type="TypeDefinition")
    assert [(v["name"], v["underlying_type"]) for v in defs] == [
        ("Byte", "unsigned char") if "Byte" in part else ("Ptr", other) for part in (first, second)]
    cast, = g.vs.select(raw_type="CastExpression")
    _, value, target = cast_parts(g, cast.index)
    assert defs.select(name="Byte")[0].index == target
    assert inputs(g, cast.index) == [value]


@pytest.mark.parametrize("body", [
    "int left=a, right=b;",
    "int left=a; int right=b;",
    "int left=a, /* 分列 */\n right=b;",
    "if(a){int left=a, right=b; right=a; return right;}",
])
def test_own_order(tmp_path, body):
    branch = body.startswith("if")
    tail = "return a;" if branch else "right=a; return right;"
    g = build(tmp_path, f"int pick(int a,int b){{{body}{tail}}} int other(int n){{return n;}}")
    for func, names in [("pick", ["a", "b"]), ("other", ["n"])]:
        owner = g.vs.find(name=func, label="function").index
        slots = {g.vs[e.target]["name"]: int(e["index"]) for e in g.es.select(
            _source=owner, label="own") if g.vs[e.target]["label"] == "parameter"}
        assert slots == dict(zip(names, range(len(names))))
    owner = g.vs.find(label="branch" if branch else "function").index
    positions = {e.target: int(e["index"]) for e in g.es.select(_source=owner, label="own")}

    def operand(i, role):
        edge, = g.es.select(_source=i, label="ast", role=role)
        return edge.target

    ops = {}
    for i in positions:
        if g.vs[i]["name"] == "=":
            left, right = operand(i, "lhs"), operand(i, "rhs")
            ops[g.vs[left]["name"], g.vs[right]["name"]] = (left, i)
    ret, = [i for i in positions if g.vs[i]["label"] == "return"]
    sequence = [*ops["left", "a"], *ops["right", "b"], ops["right", "a"][1], ret]
    assert all(positions[x] < positions[y] for x, y in zip(sequence, sequence[1:]))


def test_own_order_single_return(tmp_path):
    g = build(tmp_path, "int pick(int arg){return arg;}")
    own = g.es.select(label="own", _source=g.vs.find(label="function").index)
    assert {g.vs[e.target]["label"]: int(e["index"]) for e in own} == {"parameter": 0, "return": 2}
