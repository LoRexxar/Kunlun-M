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
    ('go', 'B-区间端'): (
        'package book\nfunc pick(a []int) []int{\nreturn a[1:]\n}',
        'package book\nfunc pick(a []int) []int{\nreturn a[:1]\n}',
        ([9, 3, 2],), (2, 3), (1, 9)),
    ('go', 'B-结构键'): (
        'package book\ntype T struct {a,b int}\nfunc pick() int {return T{a:7}.a}\n',
        'package book\ntype T struct {a,b int}\nfunc pick() int {return T{b:7}.a}\n',
        (), 7, 0),
    ('go', 'B-多返回'): (
        'package book\nfunc pick(a,b int) (int,int) {return a,b}\n',
        'package book\nfunc pick(a,b int) (int,int) {return b,a}\n',
        (9, 3), (9, 3), (3, 9)),
    ('c', 'B-显式转换'): (
        'int pick(int a,int b){\nreturn (short)a;\n}\n',
        'int pick(int a,int b){\nreturn (int)a;\n}\n',
        (65537, 0), 1, 65537),
    ('c', 'B-宏常量'): (
        '#define RATE 1\nint pick(int a){return a+RATE;}\n',
        '#define RATE 2\nint pick(int a){return a+RATE;}\n',
        (1,), 2, 3),
    ('cpp', 'B-显式转换'): (
        'int pick(int a,int b){\nreturn (short)a;\n}\n',
        'int pick(int a,int b){\nreturn (int)a;\n}\n',
        (65537, 0), 1, 65537),
    ('cpp', 'B-宏常量'): (
        '#define RATE 1\nint pick(int a){return a+RATE;}\n',
        '#define RATE 2\nint pick(int a){return a+RATE;}\n',
        (1,), 2, 3),
    ('cpp', 'B-默认参数'): (
        'int pick(int v=1){return v;} int use(){return pick();}',
        'int pick(int v=2){return v;} int use(){return pick();}',
        (), 1, 2),
    ('cpp', 'B-匿名'): (
        'int pick(int a,int b){return [=](){return a;}();}',
        'int pick(int a,int b){return [=](){return b;}();}',
        (9, 3), 9, 3),
    ('csharp', 'B-选择'): (
        'class Book { public static int pick(int a,int b){\nswitch (a){case 1:return a;default:return 0;}\n}\n}',
        'class Book { public static int pick(int a,int b){\nswitch (a){case 1:return b;default:return 0;}\n}\n}',
        (1, 7), 1, 7),
    ('csharp', 'B-默认参数'): (
        'class Book{ int pick(int x=1) {return x;} }',
        'class Book{ int pick(int x=2) {return x;} }',
        (), 1, 2),
    ('csharp', 'B-属性'): (
        'class Book{ int Pages {get { return 1; }} }',
        'class Book{ int Pages {get { return 2; }} }',
        (), 1, 2),
    ('kotlin', 'B-条件体'): (
        'fun pick(a:Int,b:Int):Int {\n if (a > b){ return 1 } else { return 2 }\n}',
        'fun pick(a:Int,b:Int):Int {\n if (a < b){ return 1 } else { return 2 }\n}',
        (9, 3), 1, 2),
    ('kotlin', 'B-默认参数'): (
        'fun pick(a:Int=1):Int {return a}',
        'fun pick(a:Int=2):Int {return a}',
        (), 1, 2),
    ('kotlin', 'B-模式'): (
        'fun pick(a:Int,b:Int):Int{return when (a){ 0 -> a\nelse -> 0\n}}',
        'fun pick(a:Int,b:Int):Int{return when (a){ 0 -> b\nelse -> 0\n}}',
        (0, 7), 0, 7),
    ('lua', 'B-隐式接收'): (
        'function pick(a,b)\n return a:f(b)\nend',
        'function pick(a,b)\n return a.f(b)\nend',
        (), 2, 1),
    ('lua', 'B-局部'): (
        'a=0\nfunction pick()\n local a=1\n return a\nend\npick()\nreturn a',
        'a=0\nfunction pick()\n a=1\n return a\nend\npick()\nreturn a',
        (), 0, 1),
    ('lua', 'B-表字段'): (
        'function pick()\n local t={a=1}\n return t.a\nend',
        'function pick()\n local t={b=1}\n return t.a\nend',
        (), 1, None),
    ('rust', 'B-模式'): (
        'fn pick(a:i32,b:i32)->i32{match a {0=>a,_=>0}}',
        'fn pick(a:i32,b:i32)->i32{match a {0=>b,_=>0}}',
        (0, 7), 0, 7),
    ('rust', 'B-元组'): (
        'fn pick(a:i32,b:i32)->i32{ let (x,y)=(a,b);x }',
        'fn pick(a:i32,b:i32)->i32{ let (x,y)=(b,a);x }',
        (9, 3), 9, 3),
    ('ruby', 'B-默认参数'): (
        'def pick(a=1)\n a\nend',
        'def pick(a=2)\n a\nend',
        (), 1, 2),
    ('ruby', 'B-范围'): (
        'def pick\n (1..3).to_a\nend',
        'def pick\n (1...3).to_a\nend',
        (), [1, 2, 3], [1, 2]),
    ('ruby', 'B-块'): (
        'def pick(a,b)\n [1].map{|i| i+a}\nend',
        'def pick(a,b)\n [1].map{|i| i+b}\nend',
        (8, 23), [9], [24]),
    ('ruby', 'B-空导航'): (
        'def pick(a)\n a&.size\nend',
        'def pick(a)\n a.size\nend',
        (None,), None, 'NoMethodError'),
    ('typescript', 'B-可选'): (
        'function pick(a: any) {return a?.b;}\n\n\n\n\n',
        'function pick(a: any) {return a.b;}\n\n\n\n\n',
        (None,), 'undefined', 'TypeError'),
    ('csharp', 'B-持久赋值'): (
        'class Book { public static int pick(int a,int b){\na += b; return a;\n}\n}',
        'class Book { public static int pick(int a,int b){\na -= b; return a;\n}\n}',
        (13, 5), 18, 8),
    ('csharp', 'B-显式转换'): (
        'class Book { public static int pick(int a,int b){\nreturn (short)a;\n}\n}',
        'class Book { public static int pick(int a,int b){\nreturn (int)a;\n}\n}',
        (65537, 0), 1, 65537),
    ('rust', 'B-范围'): (
        'fn pick()->i32 { (1..3).sum() }',
        'fn pick()->i32 { (1..=3).sum() }',
        (), 3, 6),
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
            if language == "go":
                edge = one(g.es.select(_target=i, label="ast", role="param"))
            else:
                edge = one(g.es.select(_target=i, label="own"))
            slot = int(edge["index"])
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

    if group == "B-匿名":
        from core.graph.cpp import captures
        call = node(type="call")
        closure = child(call, "callee")
        mode, declaration = one(captures(g, closure))
        assert mode == "value" and src(src(call)) == declaration
        assert child(owned(closure, "return"), "value") == src(call)
        return value(declaration)
    if group == "B-属性":
        getter = owned(node(type="property"), "function")
        assert name(getter) == "get"
        return value(owned(getter, "return"))
    if group == "B-局部":
        return value(owned(node(label="file"), "return"))
    if group in ("B-选择", "B-模式"):
        if language == "rust":
            from core.graph.rust import match_arms
            branch = child(node(label="return"), "value")
            first, last = match_arms(g, branch)
            assert last.default and not first.default
            assert [first.value, last.value] == [
                e.source for e in sorted(g.es.select(_target=branch, label="dfg", type="arm"),
                                         key=lambda e: int(e["index"]))]
            hit = value(child(branch, "condition")) == value(one(first.patterns))
            return value(first.value if hit else last.value)
        branch = node(type="switch")
        subject = value(child(branch, "condition"))
        role = "entry" if language == "kotlin" else "iftrue"
        first, last = sorted(edges(branch, role), key=lambda e: int(e["index"]))
        assert g.vs[last.target]["type"] == "default"
        label = child(first.target, "condition" if language == "kotlin" else "key")
        selected = first.target if subject == value(label) else last.target
        if language == "kotlin":
            assert child(node(label="return"), "value") == branch
            return value(child(selected, "value"))
        return value(owned(selected, "return"))

    ret = node(label="return")
    if group == "B-多返回":
        from core.graph.go import ordered
        return tuple(map(value, ordered(g, ret, "value")))
    root = child(ret, "value")
    if group == "B-区间端":
        from core.graph.go import slice_parts
        parts = slice_parts(g, root)
        assert len(parts) == 2
        data = value(parts["operand"])
        sliced = data[value(parts["low"]) if "low" in parts else None:
                      value(parts["high"]) if "high" in parts else None]
        return len(sliced), sliced[0]
    if group == "B-结构键":
        from core.graph.go import field_source
        item = child(child(root, "receiver"), "item")
        if child(item, "field_decl") != child(root, "field_decl"):
            assert field_source(g, root)[2] == src(root) != child(item, "value")
            assert g.vs[src(root)]["raw_type"] == "zero_value"
            return value(src(root))
        assert field_source(g, root)[2] == child(item, "value") == src(root)
        return value(src(root))
    if group == "B-显式转换":
        from core.graph.c import cast_parts
        target, operand, _ = cast_parts(g, root)
        assert operand == src(root)
        bits = {"short": 16, "int": 32}[target]  # 本组 wasm32 和 C# 的整数宽度
        half = 1 << (bits - 1)
        return (value(operand) + half) % (2 * half) - half
    if group == "B-宏常量":
        from core.graph.c import macro_sources
        read = child(root, "right")
        state, pairs = macro_sources(g, read)
        declaration, replacement = one(pairs)
        assert src(read) == child(declaration, "replacement") == replacement
        assert name(root) == "+"
        return value(child(root, "left")) + value(replacement)
    if group == "B-隐式接收":
        actual = [e.target for e in sorted(edges(root, "arg"), key=lambda e: int(e["arg_index"]))]
        receiver = child(child(root, "callee"), "table")
        assert len(actual) in (1, 2)
        assert (receiver in actual) == (len(actual) == 2)
        assert int(one(g.es.select(_target=src(receiver), label="own"))["index"]) == 0
        assert int(one(g.es.select(_target=src(actual[-1]), label="own"))["index"]) == 1
        return len(actual)
    if group == "B-表字段":
        table = src(src(child(root, "table")))
        item = child(table, "item")
        if name(child(item, "key")) != name(root):
            assert not g.es.select(_target=root, label="dfg")
            return None
        assert src(root) == child(item, "value")
        return value(src(root))
    if group == "B-元组":
        from core.graph.rust import projection
        pair = node(raw_type="tuple_expression")
        for edge in edges(pair, "item"):
            decl = one(g.es.select(_source=edge.target, label="dfg", type="assign")).target
            assert projection(g, decl) == ((int(edge["index"]),), edge.target)
        assert projection(g, src(root))[0] == (0,)
        return value(root)
    if group == "B-范围" and language == "ruby":
        receiver = child(root, "operand")
        assert g.vs[root]["ruby_member"] == "to_a"
        end = value(child(receiver, "right")) + {"..": 1, "...": 0}[name(receiver)]
        return list(range(value(child(receiver, "left")), end))
    if group == "B-块":
        block = child(root, "block")
        body = child(block, "value")
        assert g.vs[root]["ruby_member"] == "map" and g.vs[body]["operator"] == "+"
        loop, free = sorted(edges(body, "operand"), key=lambda e: int(e["index"]))
        assert src(loop.target) == owned(block, "parameter")
        assert src(src(loop.target)) == child(root, "operand")
        assert one(g.es.select(_target=root, label="dfg", type="block_result")).source == block
        return [value(item.target) + value(free.target) for item in edges(child(root, "operand"), "item")]
    if group == "B-空导航":
        receiver = value(child(root, "operand"))
        assert g.vs[root]["ruby_member"] == "size"
        if receiver is None:
            return {"safe": None, "member": "NoMethodError"}[g.vs[root]["ruby_dispatch"]]
        return len(receiver)

    if group == "B-可选" and language == "typescript":
        obj = value(child(root, "operand"))
        if obj is None:
            return {"True": "undefined", "False": "TypeError"}[str(g.vs[root]["optional"])]
        return obj[name(root)]
    if group == "B-持久赋值":
        assign = node(type="aug_assign")
        left = child(assign, "lhs")
        right = child(assign, "rhs")
        assert src(root) == left
        param = one(e.source for e in g.es.select(_target=left, label="dfg", type="same"))
        assert sorted(e.source for e in g.es.select(_target=left, label="dfg")) == sorted([param, right])
        a, b = value(param), value(right)
        return {"+=": a + b, "-=": a - b}[g.vs[assign]["operator"]]
    if group == "B-范围" and language == "rust":
        method = child(root, "callee")
        assert name(method) == "sum"
        interval = child(method, "operand")
        assert g.vs[interval]["raw_type"] == "range_expression"
        start, end = child(interval, "lhs"), child(interval, "rhs")
        assert sorted(e.source for e in g.es.select(_target=interval, label="dfg")) == sorted([start, end])
        return sum(range(value(start), value(end) + {"..": 0, "..=": 1}[name(interval)]))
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
        if group in ("B-模式", "B-选择"):
            assert observe(g, lang, group, 4, 7) == 0


def test_renamed_reversed(tmp_path):
    g = build(tmp_path / "order.rs", "rust",
              "fn order(price:i32,qty:i32)->i32{let (first,last)=(qty,price);first}")
    assert observe(g, "rust", "B-元组", 23, 41) == 41
    assert observe(g, "rust", "B-元组", 41, 23) == 23
