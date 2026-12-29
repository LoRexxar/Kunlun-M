"""跨语言书目对照。先核实原生解析，再从图和调用入参独立取得结果。"""
import pytest

from tests.test_js_semantics import pipeline


EXT = dict(typescript="ts", javascript="js", go="go", c="c", cpp="cpp",
           csharp="cs", kotlin="kt", lua="lua", rust="rs", ruby="rb")

# 甲乙正文、外部输入与两个预期。更新表达式同时观察交付值与写回值。
CASES = {
    ('typescript', 'A-前后'): (
        'function pick(a:number,b:number):number {\n  return a++;\n}\n\npick(9,3);\n',
        'function pick(a:number,b:number):number {\n  return ++a;\n}\n\npick(9,3);\n',
        (9, 3), (9, 10), (10, 10)),
    ('typescript', 'A-加减'): (
        'function pick(a:number,b:number):number {\n  return a++;\n}\n\npick(9,3);\n',
        'function pick(a:number,b:number):number {\n  return a--;\n}\n\npick(9,3);\n',
        (9, 3), (9, 10), (9, 8)),
    ('csharp', 'A-分支'): (
        'class Book {\n public static int pick(int a,int b) {\n return a > b ? a : b;\n }\n}\n',
        'class Book {\n public static int pick(int a,int b) {\n return a > b ? b : a;\n }\n}\n',
        (9, 3), 9, 3),
    ('kotlin', 'A-前后'): (
        'fun pick(a: Int,b: Int): Int {\n var x=a\n return x++\n}\n',
        'fun pick(a: Int,b: Int): Int {\n var x=a\n return ++x\n}\n',
        (9, 3), (9, 10), (10, 10)),
    ('kotlin', 'A-分支'): (
        'fun pick(a: Int,b: Int): Int {\n return if (a>b) a else b\n}\n',
        'fun pick(a: Int,b: Int): Int {\n return if (a>b) b else a\n}\n',
        (9, 3), 9, 3),
    ('javascript', 'B-可选'): (
        'function pick(a) {return a?.b;}\n\n\n\n\n',
        'function pick(a) {return a.b;}\n\n\n\n\n',
        (None,), 'undefined', 'TypeError'),
    ('javascript', 'B-默认参数'): (
        'function pick(a=1){return a;}\n\n\n\n\n',
        'function pick(a=2){return a;}\n\n\n\n\n',
        (), 1, 2),
    ('javascript', 'B-展开'): (
        'function pick(a){return [...a];}\n\n\n\n\n',
        'function pick(a){return [a];}\n\n\n\n\n',
        ([9, 3],), [9, 3], [[9, 3]]),
    ('typescript', 'B-断言'): (
        'function pick(a: unknown) {\n return <number>a;\n}\n\n\n\n\n',
        'function pick(a: unknown) {\n return <number>2;\n}\n\n\n\n\n',
        (11,), 11, 2),
    ('typescript', 'B-加减复用'): (
        'function pick(a:number){ a++;return a;}\n\n\n\n\n',
        'function pick(a:number){ a--;return a;}\n\n\n\n\n',
        (9,), 10, 8),
    ('typescript', 'B-默认参数'): (
        'function pick(a:number=1) {return a;}\n\n\n\n\n',
        'function pick(a:number=2) {return a;}\n\n\n\n\n',
        (), 1, 2),
}


def build(path, language, source):
    path.write_bytes(source.encode())
    with pipeline.ParseContext(None) as context:
        tree = pipeline._parse_source(str(path), language, context)
        assert tree is not None
        if language == "javascript":
            assert tree.type == "Program" and not tree.errors
        else:
            assert not tree.root_node.has_error
    g = pipeline.build_ast_graph(files=[(path.suffix, dict(list=[str(path)], count=1))],
                                 language=[language], target_directory=str(path.parent))
    assert not pipeline.graph_build_issue(g)
    return g


def one(items):
    item, = items
    return item


def observe(g, language, group, *args):
    """只解释本组整数、数组及直接返回关系。所有单值关系要求唯一。"""
    def edges(i, role):
        return g.es.select(_source=i, label="ast", role=role)

    def child(i, role):
        return one(edges(i, role)).target

    def src(i):
        return one(g.es.select(_target=i, label="dfg")).source

    def owned(i, label):
        return one(e.target for e in g.es.select(_source=i, label="own")
                   if g.vs[e.target]["label"] == label)

    def node(**attrs):
        return one(g.vs.select(**attrs)).index

    def name(i):
        return g.vs[i]["name"]

    def value(i):
        v = g.vs[i]
        if v["label"] == "const":
            return int(name(i))
        if v["label"] == "parameter":
            slot = int(one(g.es.select(_target=i, label="own"))["index"])
            return args[slot] if slot < len(args) else value(child(i, "default"))
        if v["label"] == "return":
            return value(child(i, "value"))
        assert v["label"] == "identifier"
        return value(src(i))

    if group in ("A-前后", "A-加减", "B-加减复用"):
        if language == "typescript":
            from core.graph.typescript import update_parts
            action = node(type="update")
            update = update_parts(g, action)
            operand, write, result, delta = update.operand, update.write, update.result, update.delta
        else:
            action = node(type="unary_op")
            operand, write = child(action, "operand"), child(action, "writeback")
            result = child(action, "result")
            delta = {"++": 1, "--": -1}[name(action)]
        assert src(write) == operand
        old = value(operand)
        new = old + delta
        returned = child(node(label="return"), "value")
        if group == "B-加减复用":
            assert src(returned) == write
            return new
        assert returned == action and result in (operand, write)
        return (old if result == operand else new), new

    if group in ("A-分支", "B-条件体"):
        branch = node(label="branch")
        if group == "A-分支":
            assert child(node(label="return"), "value") == branch
        cond = child(branch, "condition")
        a, b = value(child(cond, "lhs")), value(child(cond, "rhs"))
        hit = {">": a > b, "<": a < b}[name(cond)]
        return value(child(branch, "iftrue" if hit else "iffalse"))

    if group == "B-默认参数":
        if language == "cpp":
            from core.graph.cpp import call_bindings
            call = node(type="call")
            slot, param, kind, default = one(call_bindings(g, call))
            assert (slot, kind, default) == (0, "default", child(param, "default"))
            assert src(src(call)) == param
            return value(default)
        read = child(node(label="return"), "value")
        assert src(read) == node(label="parameter")
        return value(read)

    ret = node(label="return")
    root = child(ret, "value")
    if group == "B-可选":
        from core.graph.javascript import chain_steps
        step = one(chain_steps(g, root))
        obj = value(step.receiver)
        if obj is None:
            return "undefined" if step.guards else "TypeError"
        return obj[name(step.key)]
    if group == "B-展开":
        from core.graph.javascript import array_items
        item = one(array_items(g, root))
        return list(value(item.source)) if item.spread else [value(item.source)]
    if group == "B-断言":
        assert src(root) == child(root, "operand")
        return value(src(root))
    raise AssertionError(group)


@pytest.mark.parametrize("key", CASES, ids=[" ".join(key) for key in CASES])
def test_pair(tmp_path, key):
    lang, group = key
    left, right, args, first, second = CASES[key]
    for side, source, expected in (("left", left, first), ("right", right, second)):
        g = build(tmp_path / (side + "." + EXT[lang]), lang, source)
        assert observe(g, lang, group, *args) == expected
        if group == "B-默认参数" and lang != "cpp":
            assert observe(g, lang, group, 27) == 27
            if lang in ("javascript", "ruby"):
                assert observe(g, lang, group, None) is None
        if group == "A-分支":
            assert observe(g, lang, group, *reversed(args)) == expected
        if group == "B-可选":
            assert observe(g, lang, group, {"b": 37}) == 37
