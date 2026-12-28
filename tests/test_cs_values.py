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
