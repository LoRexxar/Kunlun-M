"""Rust 整数模式、结果与词法绑定。"""
import pytest

from tests.test_js_semantics import pipeline


def graph(tmp_path, body):
    path = tmp_path / "book.rs"
    path.write_text("fn read(p:i32,q:i32)->i32{" + body + "}", encoding="utf8")
    g = pipeline.build_ast_graph(files=[(".rs", dict(list=[str(path)], count=1))],
                                 language=["rust"], target_directory=str(tmp_path))
    assert not pipeline.graph_build_issue(g)
    return g


def child(g, node, role):
    edge, = g.es.select(_source=node.index, label="ast", role=role)
    return g.vs[edge.target]


def source(g, node):
    edge, = g.es.select(_target=node.index, label="dfg")
    return g.vs[edge.source]


def test_explicit(tmp_path):
    g = graph(tmp_path, "return p;")
    assert child(g, g.vs.find(label="return"), "value")["name"] == "p"


@pytest.mark.parametrize("result", ["p", "q", "{let r=q;r}"])
def test_tail(tmp_path, result):
    g = graph(tmp_path, "match p {1|3 if q>0=>" + result + ",_=>4}")
    match = child(g, g.vs.find(label="return"), "value")
    from core.graph.rust import match_arms
    first, last = match_arms(g, match.index)
    assert [g.vs[i]["name"] for i in first.patterns] == ["1", "3"]
    assert g.vs[first.guard]["name"] == ">"
    assert g.vs[first.value]["name"] == ("r" if result.startswith("{") else result)
    assert last.default and g.vs[last.value]["name"] == "4"


def test_guard(tmp_path):
    g = graph(tmp_path, "match p {v if v>q=>v,_=>q}")
    decl, = g.vs.select(raw_type="pattern_binding")
    assert source(g, decl)["name"] == "p"
    assert [source(g, v).index for v in g.vs.select(name="v") if v != decl] == [decl.index]*2


@pytest.mark.parametrize("pat,rhs,path,name", [
    ("(x,y)", "(p,q)", (0,), "p"),
    ("(_,x)", "(p,q)", (1,), "q"),
    ("(y,(_,x))", "(p,(q,p))", (1,1), "p"),
    ("(p,x)", "(q,p)", (1,), "p"),
    ("(y,x)", "(q,q)", (1,), "q"),
])
def test_slots(tmp_path, pat, rhs, path, name):
    g = graph(tmp_path, f"let {pat}={rhs};x")
    read = child(g, g.vs.find(label="return"), "value")
    decl = source(g, read)
    from core.graph.rust import projection
    assert projection(g, decl.index) == (path, source(g, decl).index)
    assert source(g, decl)["name"] == name
    assert source(g, source(g, decl))["label"] == "parameter"
    assert not g.vs.select(name="_", label="identifier")


def test_old(tmp_path):
    g = graph(tmp_path, "let x=p;let (x,y)=(q,x);y")
    y = source(g, child(g, g.vs.find(label="return"), "value"))
    old = source(g, source(g, y))
    assert source(g, old)["name"] == "p"


def test_no_tail(tmp_path):
    g = graph(tmp_path, "return q;")
    assert len(g.vs.select(label="return")) == 1


def test_selected_value(tmp_path):
    g = graph(tmp_path, "let r=match p {0=>q,_=>p};r")
    decl = source(g, child(g, g.vs.find(label="return"), "value"))
    assert source(g, decl)["raw_type"] == "MatchExpression"


def arms_of(g):
    from core.graph.rust import match_arms
    match = child(g, g.vs.find(label="return"), "value")
    return list(match_arms(g, match.index))


@pytest.mark.parametrize("choices", ["7|4", "7|4|9", "7|4|9|1|6"])
def test_or_guard(tmp_path, choices):
    g = graph(tmp_path, f"match p {{{choices} if q>1=>q,7=>p,_=>0}}")
    first, second, last = arms_of(g)
    assert [g.vs[i]["name"] for i in first.patterns] == choices.split("|")
    assert g.vs[first.guard]["name"] == ">"
    assert g.vs[first.value]["name"] == "q"
    assert second.guard is None and g.vs[second.value]["name"] == "p"
    assert last.default and not last.patterns


@pytest.mark.parametrize("choices", ["8|3", "8|-8", "-8|3|-2"])
def test_signed_options(tmp_path, choices):
    g = graph(tmp_path, f"match p {{{choices}=>q,_=>p}}")
    first, last = arms_of(g)
    assert [g.vs[i]["name"] for i in first.patterns] == choices.split("|")
    assert all(g.vs[i]["label"] == "const" for i in first.patterns)
    assert last.default


@pytest.mark.parametrize("count", [3, 12])
def test_numeric_order(tmp_path, count):
    options = [str(i) for i in range(count)]
    cases = "".join(f"{i}=>{i}," for i in options)
    g = graph(tmp_path, "match p {" + cases + "_=>q}")
    arms = arms_of(g)
    assert [g.vs[a.value]["name"] for a in arms[:-1]] == options
    assert arms[-1].default
    h = graph(tmp_path, "match p {" + "|".join(options) + "=>p,_=>q}")
    assert [h.vs[i]["name"] for i in arms_of(h)[0].patterns] == options


@pytest.mark.parametrize("pat,rhs,path", [
    ("(x,)", "(q,)", (0,)),
    ("((x,),_)", "((q,),p)", (0, 0)),
    ("((x,_))", "(q,p)", (0,)),
    ("(x,_)", "((q,p))", (0,)),
    ("(((x,_)))", "(((q,p)))", (0,)),
    ("(_,((x,)))", "(p,((q,)))", (1, 0)),
])
def test_grouped_tuple(tmp_path, pat, rhs, path):
    from core.graph.rust import projection
    g = graph(tmp_path, f"let {pat}={rhs};x")
    decl = source(g, child(g, g.vs.find(label="return"), "value"))
    item = source(g, decl)
    assert projection(g, decl.index) == (path, item.index)
    assert item["name"] == "q" and source(g, item)["label"] == "parameter"
    assert len(g.vs.select(name="q", label="identifier")) == 1


def test_unknown_tuple(tmp_path):
    from core.graph.rust import projection
    g = graph(tmp_path, "let (x,_)=pair(p,q);x")
    decl = source(g, child(g, g.vs.find(label="return"), "value"))
    assert projection(g, decl.index) == ((0,), None)
    assert not g.es.select(_target=decl.index, label="dfg")


@pytest.mark.parametrize("pattern", ["-8|2|6", "(-8)|2|6", "((-8|2)|6)", "((-8)|((2|6)))"])
def test_grouped_options(tmp_path, pattern):
    g = graph(tmp_path, f"match p {{{pattern} if q>3=>q,-8=>p,_=>0}}")
    first, fallback, last = arms_of(g)
    assert [g.vs[i]["name"] for i in first.patterns] == ["-8", "2", "6"]
    assert g.vs[first.guard]["name"] == ">" and g.vs[first.value]["name"] == "q"
    assert [g.vs[i]["name"] for i in fallback.patterns] == ["-8"]
    assert fallback.guard is None and last.default


@pytest.mark.parametrize("pattern", ["leaf", "((/* 名字 */ leaf))"])
def test_grouped_binding(tmp_path, pattern):
    g = graph(tmp_path, f"match p {{{pattern} if leaf>q=>leaf,_=>q}}")
    first, last = arms_of(g)
    binding, = first.patterns
    decl = g.vs[binding]
    assert decl["raw_type"] == "pattern_binding"
    match = child(g, g.vs.find(label="return"), "value")
    assert source(g, decl) == child(g, match, "condition")
    assert source(g, child(g, g.vs[first.guard], "lhs")) == decl
    assert source(g, g.vs[first.value]) == decl
    assert source(g, g.vs[last.value])["label"] == "parameter"


@pytest.mark.parametrize("pattern", ["_", "((_))"])
def test_grouped_wildcard(tmp_path, pattern):
    g = graph(tmp_path, f"match p {{{pattern} if q>1=>p,_=>q}}")
    first, last = arms_of(g)
    assert first.default and not first.patterns and first.guard is not None
    assert last.default and not last.patterns and last.guard is None


def test_one_tuple_pattern(tmp_path):
    g = graph(tmp_path, "match (p,) {((2,))=>p,_=>q}")
    first, last = arms_of(g)
    item, = first.patterns
    assert not first.default and last.default
    assert g.vs[item]["raw_type"] == "tuple_pattern"
