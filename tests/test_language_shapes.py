"""普通书目函数的声明与运算关系。"""
import os

import django
import pytest

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings_ci')
django.setup()

from core.graph import graph_pipeline


def build(tmp_path, lang, ext, source):
    path = tmp_path / ('Book.' + ext)
    path.write_text(source + '\n', encoding='utf8')
    graph = graph_pipeline.build_ast_graph(
        files=[(path.suffix, {'list': [str(path)]})], language=[lang], target_directory=str(tmp_path))
    assert graph_pipeline.graph_build_issue(graph) is None
    return graph


def parameters(g, owner, field):
    fn, = [v for v in g.vs if v['label'] == 'function' and v['name'] == owner]
    result = []
    for e in g.es.select(_source=fn.index):
        v = g.vs[e.target]
        if v['label'] == 'parameter':
            result.append((int(e['index']), v['name'], v[field]))
    return fn, result


@pytest.mark.parametrize('args', ['', 'a int', 'a,b int,shelf []int', 'a int,b int,shelf []int'])
def test_go_groups(tmp_path, args):
    g = build(tmp_path, 'go', 'go', f'package main\nfunc (r Book) pages({args}) int {{return 1}}')
    fn, actual = parameters(g, 'pages', 'go_type')
    expected = [(0, 'a', 'int'), (1, 'b', 'int'), (2, 'shelf', '[]int')][:args.count(',') + bool(args)]
    assert actual == expected
    assert fn['signature'] == 'int pages(' + ', '.join(t + ' ' + n for _, n, t in expected) + ')'


@pytest.mark.parametrize('args', ['', 'int a,int b', 'int a,int b,Book shelf'])
def test_csharp_owners(tmp_path, args):
    code = f'class Book {{static int pages({args}){{return 1;}} int read(int a){{return a;}}}}'
    g = build(tmp_path, 'csharp', 'cs', code)
    fn, actual = parameters(g, 'pages', 'csharp_type')
    expected = [(0, 'a', 'int'), (1, 'b', 'int'), (2, 'shelf', 'Book')][:args.count(',') + bool(args)]
    assert actual == expected
    assert fn['signature'] == 'int pages(' + args.replace(',', ', ') + ')'
    assert parameters(g, 'read', 'csharp_type')[1] == [(0, 'a', 'int')]
    assert sum(v['label'] == 'parameter' for v in g.vs) == len(expected) + 1
    assert any(v['label'] == 'identifier' and v['name'] == 'a' for v in g.vs)


@pytest.mark.parametrize('declaration,kind', [
    ('price', 'int'), ('*price', 'int*'), ('**price', 'int**'),
    ('* * price', 'int**'), ('price[3]', 'int[3]'), ('(*price)(int)', 'int(*)(int)'),
])
def test_c_declarators(tmp_path, declaration, kind):
    g = build(tmp_path, 'c', 'c', f'int pages(int {declaration}){{return 1;}}')
    fn, actual = parameters(g, 'pages', 'c_type')
    assert actual == [(0, 'price', kind)]
    assert fn['signature'] == f'int pages({kind} price)'


@pytest.mark.parametrize('declaration,kind', [
    ('price', 'int'), ('*price', 'int*'), ('**price', 'int**'),
    ('* * price', 'int**'), ('price[3]', 'int[3]'), ('(*price)(int)', 'int(*)(int)'),
    ('&price', 'int&'), ('&&price', 'int&&'),
])
def test_cpp_declarators(tmp_path, declaration, kind):
    g = build(tmp_path, 'cpp', 'cpp', f'int pages(int {declaration}){{return 1;}}')
    fn, actual = parameters(g, 'pages', 'c_type')
    assert actual == [(0, 'price', kind)]
    assert fn['signature'] == f'int pages({kind} price)'


def child(g, owner, role):
    target, = [g.vs[e.target] for e in g.es.select(_source=owner.index)
               if e['label'] == 'ast' and e.attributes().get('role') == role]
    return target


@pytest.mark.parametrize('expr', ['a', '3', '(a + b)', 'shelf[1]'])
@pytest.mark.parametrize('prefix', ['', '-'])
def test_java_sign(tmp_path, expr, prefix):
    code = f'class Book {{static int pages(int a,int b,int[] shelf){{return {prefix}{expr};}}}}'
    g = build(tmp_path, 'java', 'java', code)
    ret, = [v for v in g.vs if v['label'] == 'return']
    value = child(g, ret, 'value')
    assert sum(v['type'] == 'unary_op' for v in g.vs) == bool(prefix)
    if prefix:
        assert value['type'] == 'unary_op' and value['operator'] == '-'
        value = child(g, value, 'operand')
    if expr.startswith('('):
        assert value['type'] == 'binary_op'
        assert [g.vs[e.target]['name'] for e in g.es.select(_source=value.index)
                if e['label'] == 'ast'] == ['a', 'b']
    elif expr == 'shelf[1]':
        assert value['name'] == 'shelf' and child(g, value, 'operand')['name'] == '1'
    else:
        assert value['name'] == expr


@pytest.mark.parametrize('expr', ['a', '3', '(a + b)', 'shelf[1]'])
@pytest.mark.parametrize('prefix', ['', '-'])
def test_ruby_sign(tmp_path, expr, prefix):
    code = f'def pages(a,b,shelf)\n return {prefix}{expr}\nend'
    g = build(tmp_path, 'ruby', 'rb', code)
    ret, = [v for v in g.vs if v['label'] == 'return']
    value = child(g, ret, 'value')
    assert sum(v['type'] == 'unary_op' for v in g.vs) == bool(prefix)
    if prefix:
        assert value['type'] == 'unary_op' and value['operator'] == '-'
        value = child(g, value, 'operand')
    if expr.startswith('('):
        assert value['type'] == 'binary_op'
        assert [g.vs[e.target]['name'] for e in g.es.select(_source=value.index)
                if e['label'] == 'ast'] == ['a', 'b']
    elif expr == 'shelf[1]':
        assert value['raw_type'] == 'element_reference' and value['name'] == 'shelf[1]'
    else:
        assert value['name'] == expr


@pytest.mark.parametrize('expr', ['a', '3', '(a + b)', 'shelf[1]'])
@pytest.mark.parametrize('prefix', ['', '-'])
def test_kotlin_sign(tmp_path, expr, prefix):
    code = f'fun pages(a:Int,b:Int,shelf:IntArray):Int {{return {prefix}{expr}}}'
    g = build(tmp_path, 'kotlin', 'kt', code)
    ret, = [v for v in g.vs if v['label'] == 'return']
    value = child(g, ret, 'value')
    assert sum(v['type'] == 'unary_op' for v in g.vs) == bool(prefix)
    if prefix:
        assert value['type'] == 'unary_op' and value['operator'] == '-'
        value = child(g, value, 'operand')
    if expr.startswith('('):
        assert value['type'] == 'binary_op'
        assert [g.vs[e.target]['name'] for e in g.es.select(_source=value.index)
                if e['label'] == 'ast'] == ['a', 'b']
    elif expr == 'shelf[1]':
        assert child(g, value, 'base')['name'] == 'shelf'
        assert child(g, value, 'index')['name'] == '1'
    else:
        assert value['name'] == expr


def check_pick(g, negative, negative_arg, indexed=False):
    ret = [v for v in g.vs if v['label'] == 'return'][-1]
    call = child(g, ret, 'value')
    if negative:
        assert call['type'] == 'unary_op' and call['name'] == '-'
        call = child(g, call, 'operand')
    if indexed:
        assert child(g, call, 'index')['name'] == '0'
        call = child(g, call, 'base')
    assert call['name'].split('.')[-1] == 'pick'
    a, b = [g.vs[e.target] for e in g.es.select(_source=call.index)
            if e['label'] == 'ast' and e['role'] == 'arg']
    if negative_arg:
        assert a['name'] == '-'
        a = child(g, a, 'operand')
    assert (a['name'], b['name']) == ('a', 'b')
    assert sum(v['type'] == 'unary_op' for v in g.vs) == negative + negative_arg
    assert [g.vs[e.target]['name'] for e in g.es if e['label'] == 'cg'
            and g.vs[e.source]['name'] == 'pages'] == ['pick']
    assert not any(v['name'] == '-' and v['label'] == 'function' for v in g.vs)
    return call


@pytest.mark.parametrize('expr', ['pick(a,b)', '-pick(a,b)', 'pick(-a,b)', '-Book.pick(a,b)'])
def test_java_scope(tmp_path, expr):
    code = ('class Book {static int pick(int x,int y){return x;}'
            f'static int pages(int a,int b){{return {expr};}}}}')
    check_pick(build(tmp_path, 'java', 'java', code), expr.startswith('-'), '(-a' in expr)


@pytest.mark.parametrize('expr', ['pick(a,b)', '-pick(a,b)', 'pick(-a,b)', '-pick(a,b)[0]', '-(pick(a,b))'])
def test_kotlin_scope(tmp_path, expr):
    indexed = expr.endswith('[0]')
    return_type, result = ('IntArray', 'intArrayOf(x,y)') if indexed else ('Int', 'x')
    code = (f'fun pick(x:Int,y:Int):{return_type} {{return {result}}}\n'
            f'fun pages(a:Int,b:Int):Int {{return {expr}}}')
    g = build(tmp_path, 'kotlin', 'kt', code)
    call = check_pick(g, expr.startswith('-'), '(-a' in expr, indexed)
    assert child(g, call, 'callee')['name'] == 'pick'
    assert all(g.vs[e.target]['name'] != '-' for e in g.es if e['label'] in ('use', 'cg'))


@pytest.mark.parametrize('args', ['int[] rest', 'params int[] rest', 'int a,int b,params /* tail */ int[] rest'])
def test_csharp_scope(tmp_path, args):
    code = (f'class Book {{static int pages({args}){{return 1;}}'
            'static int other(params Book[] rest){return 2;}}')
    g = build(tmp_path, 'csharp', 'cs', code)
    expected = [(0, 'a', 'int'), (1, 'b', 'int')] if ',' in args else []
    expected.append((len(expected), 'rest', 'params int[]' if 'params' in args else 'int[]'))
    fn, actual = parameters(g, 'pages', 'csharp_type')
    assert actual == expected
    assert fn['signature'] == 'int pages(' + ', '.join(t + ' ' + n for _, n, t in expected) + ')'
    other, params = parameters(g, 'other', 'csharp_type')
    assert params == [(0, 'rest', 'params Book[]')]
    assert other['signature'] == 'int other(params Book[] rest)'
    assert sum(v['label'] == 'parameter' for v in g.vs) == len(expected) + 1


@pytest.mark.parametrize('expr', ['pick(a,b)[0]', '-pick(a,b)[1]', 'Book.pick(a,b)[a]', '-pick(a,b)[0][b]'])
def test_java_suffix(tmp_path, expr):
    dims = '[]' * expr.count('[')
    code = (f'class Book {{static int{dims} pick(int x,int y){{return null;}}'
            f'static int pages(int a,int b){{return {expr};}}}}')
    g = build(tmp_path, 'java', 'java', code)
    ret = [v for v in g.vs if v['label'] == 'return'][-1]
    val = child(g, ret, 'value')
    if expr.startswith('-'):
        assert val['name'] == '-'
        val = child(g, val, 'operand')
    for ix in reversed(expr.split('[')[1:]):
        assert val['name'] == '[]'
        assert child(g, val, 'index')['name'] == ix[:-1]
        val = child(g, val, 'base')
    assert val['name'] == ('Book.pick' if expr.startswith('Book') else '.pick')
    assert child(g, val, 'callee')['name'] == 'pick'
    assert [g.vs[e.target]['name'] for e in g.es.select(_source=val.index)
            if e['label'] == 'ast' and e['role'] == 'arg'] == ['a', 'b']
    assert [g.vs[e.target]['name'] for e in g.es if e['label'] == 'cg'
            and g.vs[e.source]['name'] == 'pages'] == ['pick']


@pytest.mark.parametrize('expr', ['Book.pick(a,b)', '-Book.pick(a,b)', 'Book.pick(-a,b)',
                                  '-Book.pick(a,b)[0]', 'Book.pick(a,b)[-a]', '-(Book.pick(a,b)[1])'])
def test_kotlin_suffix(tmp_path, expr):
    indexed = '[' in expr
    kind, body = ('IntArray', 'intArrayOf(x,y)') if indexed else ('Int', 'x')
    code = (f'object Book {{fun pick(x:Int,y:Int):{kind} {{return {body}}};}}\n'
            f'fun pages(a:Int,b:Int):Int {{return {expr}}}')
    g = build(tmp_path, 'kotlin', 'kt', code)
    ret = [v for v in g.vs if v['label'] == 'return'][-1]
    value = child(g, ret, 'value')
    assert sum(v['type'] == 'unary_op' for v in g.vs) == expr.count('-')
    if expr.startswith('-'):
        assert value['name'] == '-'
        value = child(g, value, 'operand')
    if indexed:
        ix = child(g, value, 'index')
        if '[-a]' in expr:
            assert ix['name'] == '-' and child(g, ix, 'operand')['name'] == 'a'
        else:
            assert ix['name'] == expr.split('[')[1][0]
        value = child(g, value, 'base')
    assert value['name'] == 'Book.pick' and child(g, value, 'callee')['name'] == 'pick'
    a, b = [g.vs[e.target] for e in g.es.select(_source=value.index)
            if e['label'] == 'ast' and e['role'] == 'arg']
    if '(-a' in expr:
        assert a['name'] == '-'
        a = child(g, a, 'operand')
    assert (a['name'], b['name']) == ('a', 'b')
    assert [g.vs[e.target]['name'] for e in g.es if e['label'] == 'cg'
            and g.vs[e.source]['name'] == 'pages'] == ['pick']
    assert not any(v['name'] == '-' and v['label'] == 'function' for v in g.vs)


def test_java_suffix_receiver(tmp_path):
    code = ('class Book {static Book source(){return null;} int[] pick(int a){return null;}'
            'int pages(int a){return -source().pick(a)[a];}}')
    g = build(tmp_path, 'java', 'java', code)
    ret = [v for v in g.vs if v['label'] == 'return'][-1]
    sign = child(g, ret, 'value')
    assert sign['name'] == '-' and sum(v['type'] == 'unary_op' for v in g.vs) == 1
    access = child(g, sign, 'operand')
    assert child(g, access, 'index')['name'] == 'a'
    call = child(g, access, 'base')
    assert call['name'] == 'source().pick'
    assert [g.vs[e.target]['name'] for e in g.es.select(_source=call.index)
            if e['label'] == 'ast' and e['role'] == 'callee'] == ['.source', 'pick']


def targets(g, v, label):
    return [g.vs[e.target] for e in g.es.select(_source=v.index) if e['label'] == label]


@pytest.mark.parametrize('reverse', [True, False])
@pytest.mark.parametrize('receiver', ['', 'this.'])
@pytest.mark.parametrize('arg,kind', [('1', 'int'), ('"1"', 'String'), ('x', 'String'), ('unknown()', None)])
def test_java_overload(tmp_path, reverse, receiver, arg, kind):
    methods = ['int pick(int a){return 8;}', 'int pick(String a){return 3;}']
    g = build(tmp_path, 'java', 'java', 'class Book {' + ''.join(methods[::-1] if reverse else methods)
              + 'int pages(String x){return ' + receiver + 'pick(' + arg + ');}}')
    call, = [v for v in g.vs if v['name'].endswith('.pick')]
    pages, = [v for v in g.vs if v['name'] == 'pages']
    for node, label in [(call, 'use'), (pages, 'cg')]:
        assert [x['signature'] for x in targets(g, node, label) if x['name'] == 'pick'] == (
            [f'int pick({kind} a)'] if kind else [])


@pytest.mark.parametrize('expr', ['this.price', 'b.price', 'this.price()', 'b.price()'])
def test_java_field(tmp_path, expr):
    g = build(tmp_path, 'java', 'java', 'class Book {int price=8;int price(){return 3;}'
              'int pages(){Book b=this;return ' + expr + ';}}')
    ret = [v for v in g.vs if v['label'] == 'return'][-1]
    value = child(g, ret, 'value')
    assert [x['name'] for x in targets(g, value, 'use')] == (['price'] if '(' in expr else [])
    if '(' not in expr:
        assert child(g, value, 'base')['name'] == expr.split('.')[0]
        assert child(g, value, 'right')['name'] == 'price'


@pytest.mark.parametrize('name', ['a', 'book.price', 'counts[0]'])
@pytest.mark.parametrize('value', ['', ' = 3'])
def test_python_annotation(tmp_path, name, value):
    g = build(tmp_path, 'python', 'py', f'def pages():\n    {name} = 8\n    {name}: int{value}\n    return {name}')
    writes = [v for v in g.vs if v['type'] == 'assign']
    assert len(writes) == 1 + bool(value)
    assert child(g, writes[-1], 'rhs')['name'] == ('3' if value else '8')
    read = child(g, g.vs.select(label_eq='return')[0], 'value')
    target = child(g, writes[-1], 'lhs')
    assert target['name'] == read['name']
    if name != 'counts[0]':
        assert read in targets(g, target, 'dfg')


@pytest.mark.parametrize('expr,kind,count', [('[]', 'list', 0), ('()', 'tuple', 0),
                                             ('[8]', 'list', 1), ('(8,)', 'tuple', 1),
                                             ('[*a, 3]', 'list', 2), ('[[8]]', 'list', 1)])
def test_python_return_root(tmp_path, expr, kind, count):
    g = build(tmp_path, 'python', 'py', f'def pages(a):\n    x={expr}\n    pick({expr})\n    return {expr}')
    for node_type, role in [('Assign', 'rhs'), ('Call', 'arg'), (None, 'value')]:
        owner, = [v for v in g.vs if (v['raw_type'] == node_type if node_type else v['label'] == 'return')]
        root = child(g, owner, role)
        assert (root['container_kind'], int(root['item_count'])) == (kind, count)
        items = [e for e in g.es.select(_source=root.index) if e['label'] == 'ast']
        assert [int(e['index']) for e in items] == list(range(count))
        if '*' in expr:
            assert [e['arg_kind'] for e in items] == ['star', 'value']
        if '[[' in expr:
            assert g.vs[items[0].target]['container_kind'] == 'list'


@pytest.mark.parametrize('base', ['this.counts', 'b.counts', 'counts'])
def test_java_array_field(tmp_path, base):
    g = build(tmp_path, 'java', 'java', 'class Book {int[][] counts;'
              'int pages(int i){Book b=this; return -' + base + '[i][0];}}')
    root = child(g, g.vs.select(label_eq='return')[0], 'value')
    assert root['name'] == '-'
    value = child(g, root, 'operand')
    for expected in ('0', 'i'):
        assert value['name'] == '[]'
        assert child(g, value, 'index')['name'] == expected
        value = child(g, value, 'base')
    assert value['name'] == base
    assert not targets(g, value, 'use')


@pytest.mark.parametrize('expr', ['i++', 'i--', '++i', '--i'])
def test_java_update(tmp_path, expr):
    g = build(tmp_path, 'java', 'java', 'class Book {int pages(){int i=4; int a='
              + expr + '; return a*10+i;}}')
    initial, save = [v for v in g.vs if v['name'] == 'var']
    op = child(g, save, 'rhs')
    assert op['name'] == expr.replace('i', '')
    assert op['result_version'] == ('old' if expr.startswith('i') else 'new')
    target = child(g, op, 'lhs')
    assert target == child(g, op, 'operand')
    assert target in targets(g, child(g, initial, 'lhs'), 'dfg')
    ret = child(g, g.vs.select(label_eq='return')[0], 'value')
    assert child(g, ret, 'right') in targets(g, target, 'dfg')


@pytest.mark.parametrize('expr', ['{x,x,3}', 'new int[]{x,x,3}', 'new int[x]', 'new int[]{}'])
def test_java_array_create(tmp_path, expr):
    g = build(tmp_path, 'java', 'java', 'class Book {int x=8;int[] counts=' + expr +
              '; int pages(){int[] a=' + expr + ';return a.length;}}')
    field, local = [v for v in g.vs if v['name'] in ('counts', 'a') and
                    v.attributes().get('raw_type') in ('FieldDeclaration', 'VariableDeclarator')]
    for owner in [field, local]:
        root = child(g, owner, 'value')
        if expr.startswith('new'):
            assert root['raw_type'] == 'ArrayCreator'
            assert int(root['rank']) == 1
            if expr == 'new int[x]':
                assert child(g, root, 'dimension')['name'] == 'x'
                continue
            root = child(g, root, 'initializer')
        assert root['raw_type'] == 'ArrayInitializer'
        edges = [e for e in g.es.select(_source=root.index) if e['label'] == 'ast']
        assert [(int(e['index']), g.vs[e.target]['name']) for e in edges] == (
            [] if '{}' in expr else [(0, 'x'), (1, 'x'), (2, '3')])
        assert len({e.target for e in edges}) == len(edges)


@pytest.mark.parametrize('target', ['counts[0]', 'counts[:1]', 'counts["title"]'])
def test_python_delete(tmp_path, target):
    for action in ('', 'del '):
        g = build(tmp_path, 'python', 'py', 'def pages(counts):\n    ' + action + target +
                  '\n    counts[0]=8\n    return counts[0]')
        deletes = [v for v in g.vs if v['raw_type'] == 'Delete']
        assert len(deletes) == bool(action)
        if action:
            sub = child(g, deletes[0], 'target')
            assert sub['raw_type'] == 'Subscript'
            assert child(g, sub, 'container')['name'] == 'counts'
            assert child(g, sub, 'index') != child(g, sub, 'container')
            write, = [v for v in g.vs if v['type'] == 'assign']
            assert child(g, write, 'rhs')['name'] == '8'
            assert child(g, write, 'lhs') != sub


@pytest.mark.parametrize('catch', ['except', 'except*'])
@pytest.mark.parametrize('body,exit_kind,expected', [
    ('raise ValueError()', 'else', {'3'}), ('raise ValueError()', 'finally', {'5'}),
    ('a=1', 'else', {'5'}), ('work()', 'else', {'3', '5'}),
])
def test_python_exits(tmp_path, catch, body, exit_kind, expected):
    g = build(tmp_path, 'python', 'py',
              f'def pages():\n    a=8\n    try:\n        {body}\n    {catch} ValueError:\n'
              f'        a=3\n    {exit_kind}:\n        a=5\n    return a')
    ret = child(g, g.vs.select(label_eq='return')[0], 'value')
    values = {child(g, v, 'rhs')['name'] for v in g.vs if v['type'] == 'assign'
              and ret in targets(g, child(g, v, 'lhs'), 'dfg')}
    assert values == expected
    branch, = [v for v in g.vs if v['type'] == 'try']
    assert branch['raw_type'] == ('TryStar' if '*' in catch else 'Try')
    assert sorted(v['type'] for v in targets(g, branch, 'own') if v['label'] == 'branch') == ['catch', exit_kind]


@pytest.mark.parametrize('call', ['b.pick("1")', 'Book.pick("1")', 'b.pick(1)', 'Book.pick(1)',
                                  'pick(-1)', 'pick(1, 2)'])
def test_java_typed_overload(tmp_path, call):
    g = build(tmp_path, 'java', 'java', 'class Book {static int pick(int a){return 8;}'
              'static int pick(String a){return 3;} int pages(Book b){return ' + call + ';}}')
    ret = g.vs.select(label_eq='return')[-1]
    actual = targets(g, child(g, ret, 'value'), 'use')
    expected = [] if ',' in call else ['int pick(String a)' if '"' in call else 'int pick(int a)']
    assert [v['signature'] for v in actual] == expected


@pytest.mark.parametrize('receiver', ['', 'this.', 'b.'])
@pytest.mark.parametrize('parent,arg,expected', [
    ('String', '"1"', 'Shelf'), ('int', '1', 'Shelf'),
    ('String', '1', 'Book'), ('int', '"1"', 'Book'),
    ('String', 'unknown()', None), ('int', 'unknown()', None),
    ('int', 'override', 'Book'),
])
def test_inherited_overload(tmp_path, receiver, parent, arg, expected):
    own = 'int' if parent == 'String' or arg == 'override' else 'String'
    expr = '1' if arg == 'override' else arg
    g = build(tmp_path, 'java', 'java',
              f'class Shelf {{int pick({parent} a){{return 3;}}}}'
              f'class Book extends Shelf {{int pick({own} b){{return 8;}}'
              f'int pages(){{Book b=this;return {receiver}pick({expr});}}}}')
    call = child(g, g.vs.select(label_eq='return')[-1], 'value')
    pages, = [v for v in g.vs if v['name'] == 'pages']
    for v, label in [(call, 'use'), (pages, 'cg')]:
        found = [f['fullname'] for f in targets(g, v, label) if f['name'] == 'pick']
        assert found == ([expected + '.pick'] if expected else [])


@pytest.mark.parametrize('sign', ['', '-'])
@pytest.mark.parametrize('item,index', [('3', '1'), ('-3', '-i')])
def test_java_creator_prefix(tmp_path, sign, item, index):
    g = build(tmp_path, 'java', 'java', 'class Book { int pages(int i) {return '
              + sign + 'new int[]{' + item + ',8}[' + index + '];}}')
    value = child(g, g.vs.select(label_eq='return')[0], 'value')
    if sign:
        assert value['name'] == sign
        value = child(g, value, 'operand')
    assert value['name'] == '[]'
    creator = child(g, value, 'base')
    assert creator['raw_type'] == 'ArrayCreator'
    init = child(g, creator, 'initializer')
    first, second = [g.vs[e.target] for e in g.es.select(_source=init.index) if e['label'] == 'ast']
    assert second['name'] == '8'
    for node, expr in [(first, item), (child(g, value, 'index'), index)]:
        if expr.startswith('-'):
            assert node['name'] == '-'
            node = child(g, node, 'operand')
        assert node['name'] == expr.lstrip('-')
    assert len(g.vs.select(name_eq='-')) == (sign + item + index).count('-')
    assert len(g.vs.select(raw_type_eq='ArrayInitializer')) == 1


@pytest.mark.parametrize('catch', ['except', 'except*'])
@pytest.mark.parametrize('body,handler,tail,want', [
    ('work()', 'a=3', 'else: pass', {'8', '3'}),
    ('work()', 'pass', 'else: a=5', {'8', '5'}),
    ('work()', 'a=6; a=3', 'else: a=5', {'3', '5'}),
    ('raise ValueError()', 'a=3', 'CATCH TypeError: a=5', {'3'}),
    ('raise TypeError()', 'a=5', 'CATCH TypeError: a=3', {'3'}),
    ('work()', 'a=3', '', {'3', '8'}),
    ('work()', 'a=3', 'finally: a=6; a=5', {'5'}),
    ('raise other()', 'a=3', 'CATCH TypeError: a=5', {'3', '5'}),
    ('raise ValueError()', 'a=3', 'CATCH TypeError: a=5 # shadow', {'3', '5'}),
])
def test_python_exit_definitions(tmp_path, catch, body, handler, tail, want):
    params = 'work, ValueError' if 'shadow' in tail else 'work'
    source = (f'def pages({params}):\n    a=8\n    try: {body}\n    {catch} ValueError: {handler}\n'
              f'    {tail.replace("CATCH", catch)}\n    return a')
    g = build(tmp_path, 'python', 'py', source)
    ret = child(g, g.vs.select(label_eq='return')[0], 'value')
    actual = [child(g, v, 'rhs')['name'] for v in g.vs if v['type'] == 'assign'
              and ret in targets(g, child(g, v, 'lhs'), 'dfg')]
    assert sorted(actual) == sorted(want)


@pytest.mark.parametrize('catch', ['except', 'except*'])
@pytest.mark.parametrize('body,tail,lines', [
    ('first()\n        a=2', 'else: a=5', {2, 8}),
    ('a=1\n        first()\n        a=2', 'else: a=5', {4, 9}),
    ('first()\n        a=2', '', {2, 5}),
    ('first()\n        a=1\n        second()\n        a=2', '', {2, 5, 7}),
    ('first()\n        a=1\n        second()\n        a=2', 'else: a=5', {2, 5, 10}),
    ('a=first()\n        a=1\n        second()\n        a=2', 'finally: a=5', {10}),
])
def test_python_throw_order(tmp_path, catch, body, tail, lines):
    source = (f'def pages(first, second):\n    a=8\n    try:\n        {body}\n'
              f'    {catch} ValueError:\n        pass\n    {tail}\n    return a')
    g = build(tmp_path, 'python', 'py', source)
    ret = child(g, g.vs.select(label_eq='return')[0], 'value')
    incoming = [g.vs[e.source] for e in g.es.select(_target=ret.index) if e['label'] == 'dfg']
    assert sorted(int(v['lineno']) for v in incoming) == sorted(lines)

    def fail():
        raise ValueError()

    def ok():
        return 9

    import runpy
    pages = runpy.run_path(str(tmp_path / 'Book.py'))['pages']
    actual = {pages(fail, ok), pages(ok, fail), pages(ok, ok)}
    defs = {int(child(g, v, 'rhs')['name']) for v in g.vs if v['type'] == 'assign'
            and child(g, v, 'lhs') in incoming}
    assert defs == actual


# 各声明符独立保留维度
@pytest.mark.parametrize('base', ['int', 'int[]'])
def test_expand_j1(tmp_path, base):
    g = build(tmp_path, 'java', 'java', 'class Book {int f[],h; int pages(){'
              + base + ' x[],y; return 1;}}')
    assert {v['name']: v['java_type'] for v in g.vs if v['name'] in ('x', 'y', 'f', 'h')} == {
        'x': base + '[]', 'y': base, 'f': 'int[]', 'h': 'int'}


# 数值字面量与类型转换按语法选重载
def _expanded_pick(tmp_path, code):
    g = build(tmp_path, 'java', 'java', code)
    call = child(g, g.vs.select(label_eq='return')[-1], 'value')
    return g, call, [v['signature'] for v in targets(g, call, 'use')]


@pytest.mark.parametrize('arg,types,selected', [
    ('0xff', 'int long', 'int'), ('0x1d', 'long int', 'int'), ('-7L', 'int long', 'long'),
    ('(long)7', 'int long', 'long'), ('1.25F', 'double float', 'float'),
    ('"art"', 'String java.lang.String', 'java.lang.String'), ('unknown()', 'int long', None),
])
def test_expand_j2(tmp_path, arg, types, selected):
    code = 'class String {} class Book {' + ''.join(
        f'int pick({s} x){{return 1;}}' for s in types.split()) + 'int pages(){return pick(' + arg + ');}}'
    _, _, actual = _expanded_pick(tmp_path, code)
    assert actual == ([f'int pick({selected} x)'] if selected else [])


# 泛型约束与可变形参选择
@pytest.mark.parametrize('methods,arg,expected', [
    ('<T extends Number> int pick(T a){return 3;}', 'x', 'T a'),
    ('<T extends Number> int pick(T a){return 3;}', '"x"', None),
    ('<T extends Number> int pick(T a){return 3;}', 'other()', None),
    ('int pick(int... a){return 3;}', '3,4', 'int... a'),
    ('int pick(int... a){return 3;}', '3', 'int b'),
])
def test_expand_j3(tmp_path, methods, arg, expected):
    alt = 'int' if '...' in methods else 'boolean'
    _, _, actual = _expanded_pick(tmp_path, 'class Book {' + methods + ' int pick(' + alt +
                                  ' b){return 5;} int pages(){Integer x=1;return pick(' + arg + ');}}')
    assert actual == ([f'int pick({expected})'] if expected else [])


# 实参只连接确定的声明并展开尾参
@pytest.mark.parametrize('args', ['3,4', 'unknown()', '3'])
def test_expand_j4(tmp_path, args):
    g, call, _ = _expanded_pick(tmp_path, 'class Book {int pick(int... many){return 3;}'
                                'int pick(int one){return 8;} int pages(){return pick(' + args + ');}}')
    actual = [[v['name'] for v in targets(g, g.vs[e.target], 'dfg') if v['label'] == 'parameter']
              for e in g.es.select(_source=call.index) if e['label'] == 'ast' and e['role'] == 'arg']
    assert actual == {'3,4': [['many'], ['many']], 'unknown()': [[]], '3': [['one']]}[args]


# 内建异常消息、元组与局部注解
def _check_exit_lines(tmp_path, source, expected):
    g = build(tmp_path, 'python', 'py', source)
    ret = child(g, g.vs.select(label_eq='return')[-1], 'value')
    assert sorted(int(g.vs[e.source]['lineno']) for e in g.es.select(_target=ret.index)
                  if e['label'] == 'dfg') == expected


@pytest.mark.parametrize('catch', ['except', 'except*'])
@pytest.mark.parametrize('body,expected', [
    ('raise ValueError("book")', [5]), ('a:int=2', [7]), ('a:int', [7]),
    ('raise ValueError(work())', [5, 6]), ('obj.x=3', [5, 6, 7]),
])
def test_expand_p1(tmp_path, catch, body, expected):
    _check_exit_lines(tmp_path, f'def pages(work,obj):\n    a=8\n    try:\n        {body}\n'
                      f'    {catch} (KeyError,ValueError): a=3\n    {catch} TypeError: a=4\n'
                      '    else: a=5\n    return a', expected)


# 嵌套异常、条件与中途终止的直接来源
@pytest.mark.parametrize('body,expected', [
    ('try:\n        work()\n        a=2\n    except ValueError: a=3; raise', [5]),
    ('try:\n        work()\n        a=2\n    except ValueError: a=3; return a', [5]),
    ('try:\n        work()\n    except ValueError:\n        if flag: a=3\n        else: a=4\n    else: a=5', [6, 7, 8]),
    ('try:\n        try:\n            work()\n            a=2\n        except ValueError: a=3\n'
     '    except TypeError: pass', [2, 6, 7]),
])
def test_expand_p2(tmp_path, body, expected):
    source = 'def pages(work,flag):\n    a=8\n    ' + body + '\n    return a'
    _check_exit_lines(tmp_path, source, expected)
    if 'return a' in body:
        g = build(tmp_path, 'python', 'py', source)
        early = child(g, g.vs.select(label_eq='return')[0], 'value')
        assert [g.vs[e.source]['lineno'] for e in g.es.select(_target=early.index)
                if e['label'] == 'dfg'] == [6]


# 已知异常组按处理顺序消费并传递未处理成员
@pytest.mark.parametrize('first,second,expected', [
    ('TypeError', 'ValueError: a=4', [6]), ('Exception', 'ValueError: a=4', [5]),
    ('TypeError', 'ValueError: pass', [5]),
])
def test_expand_p3(tmp_path, first, second, expected):
    _check_exit_lines(tmp_path, 'def pages():\n    a=8\n    try:\n'
                      '        raise ExceptionGroup("book",[TypeError(),ValueError()])\n'
                      f'    except* {first}: a=3\n    except* {second}\n    return a', expected)


def test_expand_p3_outer(tmp_path):
    _check_exit_lines(tmp_path, 'def pages():\n    a=8\n    try:\n        try:\n'
                      '            raise ExceptionGroup("book",[TypeError(),ValueError()])\n'
                      '        except* TypeError: a=3\n        a=4\n'
                      '    except ExceptionGroup: pass\n    return a', [6])


# 未处理的组不产生正常读取，赋值右值同样读取出口
def test_expand_p4_unhandled(tmp_path):
    _check_exit_lines(tmp_path, 'def pages():\n    a=8\n    try:\n'
                      '        raise ExceptionGroup("book",[TypeError(),ValueError()])\n'
                      '    except* TypeError: a=3\n    return a', [])


def test_expand_p4_read(tmp_path):
    g = build(tmp_path, 'python', 'py', 'def pages(work):\n    a=8\n    try:\n        work()\n'
              '        a=2\n    except ValueError:\n        a=3\n        raise\n    b=a\n    return b')
    read, = [v for v in g.vs if v['name'] == 'a' and v['lineno'] == 9]
    assert [g.vs[e.source]['lineno'] for e in g.es.select(_target=read.index) if e['label'] == 'dfg'] == [5]


@pytest.mark.parametrize('arg,want', [('7', ['7']), ('"book"', []), ('null', [])])
def test_repair_R1(tmp_path, arg, want):
    alt = 'Book(Long other){}' if arg == 'null' else ''
    g = build(tmp_path, 'java', 'java', 'class Book {Book(){this(' + arg + ');} Book('
              + ('Integer' if alt else 'int') + ' count){}' + alt + '}')
    for v in g.vs.select(label_eq='parameter'):
        incoming = [g.vs[e.source]['name'] for e in g.es.select(_target=v.index) if e['label'] == 'dfg']
        assert incoming == want


@pytest.mark.parametrize('action,caught', [('raise', 'ExceptionGroup'), ('raise KeyError()', 'KeyError')])
def test_repair_R2_group(tmp_path, action, caught):
    source = ('def pages():\n    a=8\n    try:\n        try:\n'
              '            raise ExceptionGroup("book",[TypeError(),ValueError()])\n'
              '        except* TypeError:\n            a=2\n            ' + action +
              '\n        except* ValueError: a=3\n        except* KeyError: a=4\n'
              '    except ' + caught + ': pass\n    return a')
    _check_exit_lines(tmp_path, source, [9])


@pytest.mark.parametrize('body,caught', [('pass', 'RuntimeError'), ('raise ValueError()', 'ValueError')])
def test_repair_R2_finally(tmp_path, body, caught):
    _check_exit_lines(tmp_path, 'def pages():\n    a=8\n    try:\n        try: ' + body +
                      '\n        finally: raise\n    except ' + caught + ': a=3\n    return a', [6])


@pytest.mark.parametrize('actual,first,second,want', [
    ('int', 'long', 'Integer', 'long'), ('float', 'Float', 'double', 'double'),
    ('int', 'int...', 'long', 'long'), ('int', 'int...', 'Integer', 'Integer'),
    ('Integer', 'Object', 'Number', 'Number'), ('Integer', 'long', 'int', 'int'),
    ('char', 'short', 'int', 'int'), ('short', 'byte', 'char', None),
    ('byte', 'short', 'int', 'short'), ('long', 'float', 'double', 'float'),
])
def test_repair_R3(tmp_path, actual, first, second, want):
    g, call, selected = _expanded_pick(tmp_path, 'class Book {'
        f'int pick({first} a){{return 3;}} int pick({second} b){{return 8;}}'
        f'int pages({actual} x){{return pick(x);}}}}')
    name = 'a' if want == first else 'b'
    assert selected == ([f'int pick({want} {name})'] if want else [])
    assert [v['name'] for v in targets(g, child(g, call, 'arg'), 'dfg')
            if v['label'] == 'parameter'] == ([name] if want else [])


@pytest.mark.parametrize('condition,lines', [('True', [4]), ('False', [5]), ('flag', [4, 5])])
def test_repair_R4(tmp_path, condition, lines):
    g = build(tmp_path, 'python', 'py', 'def pages(flag):\n    a=8\n    try:\n'
              f'        if {condition}: a=3\n        else: a=5\n        b=a\n'
              '    except ValueError: pass\n    return a')
    for line in (6, 8):
        read, = [v for v in g.vs if v['lineno'] == line and v['name'] == 'a']
        assert sorted(g.vs[e.source]['lineno'] for e in g.es.select(_target=read.index)
                      if e['label'] == 'dfg') == lines


def test_repair_R5(tmp_path):
    from core.graph.edge_builders.dfg import DataFlowBuilder

    g, call, _ = _expanded_pick(tmp_path, 'class Book {int pick(int n){return n;}'
                                'int pages(){return pick(7);}}')
    edge, = [e for e in g.es.select(_source=call.index) if e['label'] == 'use']
    without = g.subgraph_edges([e.index for e in g.es if e.index != edge.index], delete_vertices=False)
    for graph, expected in [(g, edge.target), (without, None)]:
        helper = DataFlowBuilder()
        helper.build(graph.copy(), language='java', phase=1)
        assert helper._get_cg_target(call.index) == expected
        assert helper._get_cg_targets(call.index) == ([] if expected is None else [expected])

@pytest.mark.parametrize('reverse', [False, True])
@pytest.mark.parametrize('prefix,arg', [('', ''), ('int id, ', '7')])
@pytest.mark.parametrize('left,right,want', [
    ('int', 'long', 'int'), ('Object', 'String', 'String'), ('Integer', 'String', None),
])
def test_java_empty_tail(tmp_path, reverse, prefix, arg, left, right, want):
    types = (right, left) if reverse else (left, right)
    methods = ''.join(f'int pick({prefix}{kind}... x){{return 3;}}' for kind in types)
    g, call, selected = _expanded_pick(tmp_path, 'class Book {' + methods +
                                       'int pages(){return pick(' + arg + ');}}')
    expected = [f'int pick({prefix}{want}... x)'] if want else []
    assert selected == expected
    pages, = g.vs.select(name_eq='pages')
    assert [v['signature'] for v in targets(g, pages, 'cg')] == expected
    args = [g.vs[e.target] for e in g.es.select(_source=call.index)
            if e['label'] == 'ast' and e['role'] == 'arg']
    assert [v['name'] for v in args] == ([arg] if arg else [])
    linked = [v for a in args for v in targets(g, a, 'dfg') if v['label'] == 'parameter']
    assert [v['name'] for v in linked] == (['id'] if arg and want else [])
    if linked:
        method, = targets(g, call, 'use')
        assert linked[0] in targets(g, method, 'own')
