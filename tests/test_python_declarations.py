"""只用普通书目函数核对 Python 的声明、参数关系和定义时默认项。"""
import ast
import inspect
import json
import os
from pathlib import Path
from unittest.mock import patch

import django
import pytest

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings_ci')
django.setup()

from core.graph import graph_pipeline as pipeline, workspace
from core.graph.graph_io import AstGraphIO


BOOKS = json.loads(Path(__file__).with_name('graph_books.json').read_text(encoding='utf8'))


def build(root, source):
    path = root / 'book.py'
    path.write_text(source, encoding='utf8')
    graph = pipeline.build_ast_graph(files=[('.py', {'list': [str(path)]})],
                                     language=['python'], target_directory=str(root))
    assert pipeline.graph_build_issue(graph) is None
    return graph


def relations(g):
    return sorted((g.vs[e.source]['name'], g.vs[e.target]['name']) for e in g.es
                  if e['label'] == 'dfg' and g.vs[e.target]['label'] == 'parameter')


def params(g, fn):
    return sorted((int(e['index']), g.vs[e.target]) for e in fn.out_edges()
                  if e['label'] == 'own' and g.vs[e.target]['label'] == 'parameter')


def check(g, fn, reference):
    expected = list(inspect.signature(reference).parameters.values())
    assert [(i, v['name']) for i, v in params(g, fn)] == list(enumerate(p.name for p in expected))
    assert fn['signature'] == fn['name'].split('(')[0] + str(inspect.signature(reference))
    from core.graph.normalizers.python.declarations import read_parameters

    actual = read_parameters(g, fn.index)
    assert [(p.index, p.name, p.kind) for p in actual] == [
        (i, p.name, p.kind.name) for i, p in enumerate(expected)]
    return actual


@pytest.mark.parametrize('key', ['声明0', '声明1'])
def test_books(tmp_path, key):
    def positional(first, /, second):
        return first, second

    def ordinary(first, second):
        return first, second

    ref = positional if key == '声明0' else ordinary
    assert ref(10, 20) == (10, 20)
    bound = inspect.signature(ref).bind(10, 20)
    assert bound.arguments == {'first': 10, 'second': 20}
    bound.apply_defaults()
    assert bound.arguments == {'first': 10, 'second': 20}
    g = build(tmp_path, BOOKS[key]['source'])
    assert relations(g) == [('10', 'first'), ('20', 'second')]
    fn = g.vs.find(name='book')
    assert fn['signature'] == 'book' + str(inspect.signature(ref))
    check(g, fn, ref)


@pytest.mark.parametrize('value', [1, 2])
def test_price(tmp_path, value):
    def price(x=value):
        return x

    source = BOOKS[f'0-{value - 1}']['source']
    g = build(tmp_path, source)
    fn = g.vs.find(name='price')
    assert params(g, fn)[0][1]['default_value'] == str(value)
    p, = check(g, fn, price)
    assert p.default_state == 'expression' and g.vs[p.default_id]['name'] == str(value)
    assert not relations(g)
    for args in ((), (9,)):
        bound = inspect.signature(price).bind(*args)
        assert bound.arguments == ({'x': 9} if args else {})
        bound.apply_defaults()
        assert bound.arguments == {'x': price(*args)} == {'x': 9 if args else value}
    from core.graph.normalizers.python.declarations import bind_call

    combined = build(tmp_path, source + '\nprice(9)')
    assert relations(combined) == [('9', 'x')]
    definition = combined.vs.find(name='price', label='function')
    parameter = params(combined, definition)[0][1]
    omitted, explicit = sorted(combined.vs.select(label='operator', name='price'), key=lambda v: v['lineno'])
    assert bind_call(combined, omitted.index, [parameter.index]) == ('bound', {})
    assert bind_call(combined, explicit.index, [parameter.index]) == ('bound', {0: parameter.index})


def mixed(a, /, b, *rest, c, **kw):
    return a, b, rest, c, kw


@pytest.mark.parametrize('prefix', ['def f', 'async def f', 'lambda'])
def test_kinds(tmp_path, prefix):
    args = 'a, /, b, *rest, c, **kw'
    source = f'f = lambda {args}: a' if prefix == 'lambda' else f'{prefix}({args}): return a'
    g = build(tmp_path, source)
    fn, = g.vs.select(label='function')
    check(g, fn, mixed)


def test_method(tmp_path):
    class Shelf:
        def book(self, first, /, second):
            return first, second

    obj = Shelf()
    assert obj.book(10, 20) == (10, 20)
    bound = inspect.signature(obj.book).bind(10, 20)
    assert bound.arguments == {'first': 10, 'second': 20}
    bound.apply_defaults()
    assert tuple(bound.arguments.values()) == obj.book(10, 20)
    g = build(tmp_path, 'class Shelf:\n def book(self, first, /, second): return first, second\n'
              'Shelf().book(10,20)')
    assert relations(g) == [('10', 'first'), ('20', 'second')]
    check(g, g.vs.find(name='book'), Shelf.book)


@pytest.mark.parametrize('args,expected', [
    ('10,c=30,b=20', [('10', 'a'), ('20', 'b'), ('30', 'c')]),
    ('10,20,40,50,c=30,x=60', [('10', 'a'), ('20', 'b'), ('30', 'c'),
                               ('40', 'rest'), ('50', 'rest'), ('60', 'kw')]),
    ('a=10,b=20,c=30', []), ('*items,c=30', []), ('10,**options', []),
])
def test_calls(tmp_path, args, expected):
    g = build(tmp_path, f'def f(a,/,b,*rest,c,**kw): return a\nf({args})')
    assert relations(g) == expected
    from core.graph.normalizers.python.declarations import bind_call

    fn = g.vs.find(name='f', label='function')
    call, = g.vs.select(name='f', label='operator')
    status, pairs = bind_call(g, call.index, [p.index for _, p in params(g, fn)])
    if '*' in args:
        assert status == 'unknown' and not pairs
    elif not expected:
        with pytest.raises(TypeError):
            inspect.signature(mixed).bind(a=10, b=20, c=30)
        assert status == 'invalid' and not pairs
    else:
        assert status == 'bound'
        values, keywords = ((10,), dict(c=30, b=20)) if len(expected) == 3 else (
            (10, 20, 40, 50), dict(c=30, x=60))
        result = inspect.signature(mixed).bind(*values, **keywords)
        assert result.arguments == (dict(a=10, b=20, c=30) if len(expected) == 3 else
                                    dict(a=10, b=20, rest=(40, 50), c=30, kw={'x': 60}))
        result.apply_defaults()
        assert tuple(result.arguments.values()) == mixed(*values, **keywords)


def test_defaults(tmp_path):
    def f(a, b=2, /, c=3, *, d, e=None):
        return a, b, c, d, e

    source = 'def f(a,b=2,/,c=3,*,d,e=None): return a,b,c,d,e\nf(1,d=4)'
    g = build(tmp_path, source)
    fn = g.vs.find(name='f')
    assert [v['default_value'] for _, v in params(g, fn)] == ['', '2', '3', '', 'None']
    fields = check(g, fn, f)
    assert [p.default_state for p in fields] == ['missing', 'expression', 'expression', 'missing', 'none']
    args = ast.parse(source).body[0].args
    for p, expr in zip(fields, [None, *args.defaults, *args.kw_defaults]):
        if expr is None:
            assert p.default_id is None
        else:
            node = g.vs[p.default_id]
            assert node['expression_ast'] == ast.dump(expr)
            assert (node['lineno'], int(node['col_offset']), node['end_lineno'],
                    int(node['end_col_offset'])) == (expr.lineno, expr.col_offset,
                                                     expr.end_lineno, expr.end_col_offset)
    bound = inspect.signature(f).bind(1, d=4)
    assert bound.arguments == {'a': 1, 'd': 4}
    bound.apply_defaults()
    assert tuple(bound.arguments.values()) == f(1, d=4) == (1, 2, 3, 4, None)
    assert relations(g) == [('1', 'a'), ('4', 'd')]


def test_definition(tmp_path):
    ticks = []

    def count():
        ticks.append(1)
        return len(ticks)

    def price(x=count()):
        return x

    assert len(ticks) == price() == price() == len(ticks) == 1
    source = ('def count():\n    print("定义求值")\n    return 1\n'
              'def price(x=count()): return x\nprice()\nprice()')
    with patch('builtins.print') as output:
        g = build(tmp_path, source)
        assert not any(c.args == ('定义求值',) for c in output.call_args_list)
    edges = [e for e in g.es if e.attributes().get('role') == 'default']
    assert len(edges) == 1
    edge, = edges
    assert g.vs[edge.source]['name'] == 'x'
    node = g.vs[edge.target]
    assert node['name'] == 'count()' and node['lineno'] == 4 and node['raw_type'] == 'Call'
    assert not relations(g)
    calls = g.vs.select(name='price', label='operator')
    assert len(calls) == 2
    assert not any(e.attributes().get('role') == 'arg' for v in calls for e in v.out_edges())


def test_versions(tmp_path, monkeypatch):
    monkeypatch.setattr(workspace, 'WORKSPACE_ROOT', str(tmp_path / 'graphs'))
    target = str(tmp_path)
    g = build(tmp_path, 'def book(a,/,b=2): return a,b\nbook(10)')
    files = [('.py', {'list': [str(tmp_path / 'book.py')]})]
    digest = pipeline.scan_input_digest(target, files)
    assert g['build_versions']['python'] > 1
    unversioned = g.copy()
    del unversioned['build_versions']
    pipeline.save_scan_graph(unversioned, 1, target, ['python'], digest, 1)
    assert pipeline.load_cached_graph(target, 'python', digest)[1]['reason'] == 'build_version_changed'
    old = g.copy()
    old['build_versions'] = {'python': 1}
    pipeline.save_scan_graph(old, 2, target, ['python'], digest, 1)
    assert AstGraphIO(workspace.get_scan_dir(2)).load()['build_versions'] == {'python': 1}
    assert pipeline.load_cached_graph(target, 'python', digest)[1]['reason'] == 'build_version_changed'
    pipeline.save_scan_graph(g, 3, target, ['python'], digest, 1)

    def book(a, /, b=2):
        return a, b

    with patch.object(pipeline, '_parse_source', side_effect=AssertionError('热载不得解析')):
        for _ in range(2):
            cached, info = pipeline.load_cached_graph(target, 'python', digest)
            assert info['scan_id'] == 3 and info['reason'] is None
            a, b = check(cached, cached.vs.find(name='book'), book)
            assert a.default_id is None and cached.vs[b.default_id]['name'] == '2'
            assert relations(cached) == [('10', 'a')]


def test_receiver_is_not_a_name_convention(tmp_path):
    class Shelf:
        def book(shelf, first, /, second):
            return first, second

    ref = Shelf().book
    assert inspect.signature(ref).bind(10, second=20).arguments == {'first': 10, 'second': 20}
    g = build(tmp_path, 'class Shelf:\n def book(shelf, first, /, second): return first, second\n'
              'Shelf().book(10,second=20)')
    assert relations(g) == [('10', 'first'), ('20', 'second')]
    check(g, g.vs.find(name='book'), Shelf.book)


def test_static_method(tmp_path):
    g = build(tmp_path, 'class Shelf:\n @staticmethod\n def book(self, second): return self, second\n'
              'Shelf.book(10,20)')
    assert relations(g) == [('10', 'self'), ('20', 'second')]


RACK = 'class Rack:\n def label(rack, code, /, qty=4): return code, qty\nr = Rack()\n'


@pytest.mark.parametrize('source,status,expected', [
    (RACK + 'Rack.label(r,81)', 'bound', [('81', 'code'), ('r', 'rack')]),
    (RACK + 'Rack.label(81)', 'invalid', []),
    (RACK + 'Rack.label(r,81,32)', 'bound', [('32', 'qty'), ('81', 'code'), ('r', 'rack')]),
    (RACK + 'Rack().label(81,32)', 'bound', [('32', 'qty'), ('81', 'code')]),
    (RACK + 'r.label(81)', 'bound', [('81', 'code')]),
    ((RACK + 'Rack.label(r,81)').replace('Rack', 'shelf'), 'bound', [('81', 'code'), ('r', 'rack')]),
    (RACK + 'def show(Rack): return Rack.label(81)', 'unknown', []),
    (RACK + 'if flag: r = Rack\nr.label(81)', 'unknown', []),
    (RACK.replace(' def label', ' @classmethod\n def label') + 'Rack.label(81)', 'bound', [('81', 'code')]),
    (RACK.replace(' def label', ' @classmethod\n def label') + 'r.label(81)', 'bound', [('81', 'code')]),
    (RACK.replace(' def label', ' @staticmethod\n def label') + 'r.label(81,32)', 'bound',
     [('32', 'code'), ('81', 'rack')]),
    ('def label(code=17,/,**extras): return code,extras\nlabel(code=81)', 'bound', [('81', 'extras')]),
    ('def label(code=17,/,**extras): return code,extras\nlabel(32,code=81)', 'bound',
     [('32', 'code'), ('81', 'extras')]),
    ('def label(code,/,**extras): return code,extras\nlabel(code=81)', 'invalid', []),
    ('def label(code=17,/): return code\nlabel(code=81)', 'invalid', []),
    ('def label(code): return code\nlabel(32,code=81)', 'invalid', []),
    ('def label(code): return code\nlabel(**options)', 'unknown', []),
])
def test_binding_cache(tmp_path, monkeypatch, source, status, expected):
    from core.graph.normalizers.python.declarations import bind_call

    monkeypatch.setattr(workspace, 'WORKSPACE_ROOT', str(tmp_path / 'graphs'))
    target = str(tmp_path)
    cold = build(tmp_path, source)
    digest = pipeline.scan_input_digest(target, [('.py', {'list': [str(tmp_path / 'book.py')]})])
    pipeline.save_scan_graph(cold, 4, target, ['python'], digest, 1)

    def verify(g, stage):
        call, = g.vs.select(name='label', label='operator')
        fn, = g.vs.select(name='label', label='function')
        ids = [v.index for _, v in params(g, fn)]
        actual, pairs = bind_call(g, call.index, ids)
        print(stage, source.splitlines()[-1], actual, relations(g))
        assert relations(g) == expected
        assert actual == status
        names = {int(e['arg_index']): g.vs[e.target]['name'] for e in call.out_edges()
                 if e['label'] == 'ast' and e['role'] == 'arg'}
        assert sorted((names[i], g.vs[v]['name']) for i, v in pairs.items()) == expected
        if 'code=17' in source:
            assert g.vs[ids[0]]['default_value'] == '17'

    verify(cold, '冷建')
    with patch.object(pipeline, '_parse_source', side_effect=AssertionError('热载不得解析')):
        for i in (1, 2):
            cached, info = pipeline.load_cached_graph(target, 'python', digest)
            assert info['reason'] is None and info['scan_id'] == 4
            verify(cached, f'热载{i}')


def test_native_binding():
    class Rack:
        def label(rack, code, /, qty=4):
            return code, qty

    r = Rack()
    assert Rack.label(r, 81) == (81, 4)
    with pytest.raises(TypeError):
        Rack.label(81)
    assert Rack.label(r, 81, 32) == Rack().label(81, 32) == (81, 32)

    def label(code=17, /, **extras):
        return code, extras

    assert label(code=81) == (17, {'code': 81})
    assert label(32, code=81) == (32, {'code': 81})


@pytest.mark.parametrize('version', [2, 3])
def test_old_binding_cache(tmp_path, monkeypatch, version):
    monkeypatch.setattr(workspace, 'WORKSPACE_ROOT', str(tmp_path / 'graphs'))
    target = str(tmp_path)
    graph = build(tmp_path, RACK + 'Rack.label(r,81)')
    digest = pipeline.scan_input_digest(target, [('.py', {'list': [str(tmp_path / 'book.py')]})])
    graph['build_versions'] = {'python': version}
    pipeline.save_scan_graph(graph, 5, target, ['python'], digest, 1)
    assert AstGraphIO(workspace.get_scan_dir(5)).load()['build_versions'] == {'python': version}
    cached, info = pipeline.load_cached_graph(target, 'python', digest)
    assert cached is None and info['reason'] == 'build_version_changed'


def test_constructor_receiver(tmp_path):
    source = ('class Rack:\n def __init__(rack, code, /, qty=4): rack.code = code\n'
              'Rack(81, qty=32)')
    graph = build(tmp_path, source)
    assert relations(graph) == [('32', 'qty'), ('81', 'code')]


SHELF = 'class Shelf:\n def page(container, number=3,/,size=5):return number,size\n'


@pytest.mark.parametrize('body,kind,value', [
    ('def show(flag):\n ref=Shelf()\n if flag:\n  ref=Shelf\n else:\n  return ref.page(11,22)\n'
     'value=show(False)', 'instance', (11, 22)),
    ('def show(flag):\n ref=Shelf\n r=Shelf()\n if flag:\n  ref=r\n else:\n  return ref.page(r,11)\n'
     'value=show(False)', 'class', (11, 5)),
    ('ref=Shelf\ndef show():\n return ref.page(11,22)\nref=Shelf()\nvalue=show()', 'unknown', (11, 22)),
    ('class Group:\n ref=Shelf\n def show(): return ref.page(11,22)\nref=Shelf()\nvalue=Group.show()',
     'instance', (11, 22)),
    ('ref=Shelf()\nif True:\n value=ref.page(11,22)\nelse:\n ref=Shelf', 'instance', (11, 22)),
    ('ref=Shelf\nr=Shelf()\nif True:\n if False:\n  ref=r\n else:\n  value=ref.page(r,11)\n'
     'else:\n ref=r', 'class', (11, 5)),
    ('ref=Shelf()\ndef show(): return ref.page(11,22)\nvalue=show()', 'instance', (11, 22)),
    ('ref=Shelf\nclass Group:\n def show(ref): return ref.page(11,22)\nvalue=Group.show(Shelf())',
     'unknown', (11, 22)),
    ('def show(flag):\n ref=Shelf()\n if flag:\n  ref=Shelf\n  return None\n'
     ' return ref.page(11,22)\nvalue=show(False)', 'instance', (11, 22)),
    ('def show(flag):\n if flag:\n  ref=Shelf()\n else:\n  ref=Shelf()\n'
     ' return ref.page(11,22)\nvalue=show(False)', 'instance', (11, 22)),
    ('def outer():\n ref=Shelf\n def show(): return ref.page(11,22)\n ref=Shelf()\n'
     ' return show()\nvalue=outer()', 'unknown', (11, 22)),
    ('ref=Shelf()\nclass Group:\n ref=Shelf\n def show(): return ref.page(11,22)\nvalue=Group.show()',
     'instance', (11, 22)),
    ('ref=Shelf()\nfor flag in [False]:\n if flag:\n  ref=Shelf\n else:\n  value=ref.page(11,22)',
     'unknown', (11, 22)),
    ('ref=Shelf()\ntry:\n value=ref.page(11,22)\nexcept ValueError:\n pass', 'instance', (11, 22)),
    ('ref=Shelf()\ntry:\n raise ValueError\n ref=Shelf\nexcept ValueError:\n value=ref.page(11,22)',
     'unknown', (11, 22)),
], ids=['分支2', '分支3', '重绑4', '类体9', '互换', '嵌套', '稳定外层', '形参遮蔽',
        '提前返回', '出口一致', '闭包重绑', '类体遮蔽', '循环不确定', '稳定异常域', '异常路径'])
def test_receiver_scope(tmp_path, monkeypatch, body, kind, value):
    from core.graph.normalizers.python.declarations import bind_call

    source = SHELF + body
    # 仅运行本测试内手写的纯函数，图构建不执行输入。
    namespace = {}
    exec(source, namespace)
    assert namespace['value'] == value
    expected = {'instance': [('11', 'number'), ('22', 'size')],
                'class': [('11', 'number'), ('r', 'container')], 'unknown': []}[kind]
    monkeypatch.setattr(workspace, 'WORKSPACE_ROOT', str(tmp_path / 'graphs'))
    target = str(tmp_path)
    cold = build(tmp_path, source)
    digest = pipeline.scan_input_digest(target, [('.py', {'list': [str(tmp_path / 'book.py')]})])
    pipeline.save_scan_graph(cold, 31, target, ['python'], digest, 1)

    def verify(g, stage):
        call, = g.vs.select(name='page', label='operator')
        fn, = g.vs.select(name='page', label='function')
        ids = [v.index for _, v in params(g, fn)]
        status, mapping = bind_call(g, call.index, ids)
        edges = sorted((g.vs[e.source]['name'], g.vs[e.target]['name']) for e in g.es
                       if e['label'] == 'dfg' and e.target in ids)
        print(stage, value, call['receiver_kind'], status, edges)
        assert edges == expected
        assert call['receiver_kind'] == kind
        assert status == ('unknown' if kind == 'unknown' else 'bound')
        names = {int(e['arg_index']): g.vs[e.target]['name'] for e in call.out_edges()
                 if e['label'] == 'ast' and e['role'] == 'arg'}
        assert sorted((names[i], g.vs[v]['name']) for i, v in mapping.items()) == expected

    verify(cold, '冷建')
    with patch.object(pipeline, '_parse_source', side_effect=AssertionError('热载不得解析')):
        for i in (1, 2):
            cached, info = pipeline.load_cached_graph(target, 'python', digest)
            assert info['reason'] is None and info['scan_id'] == 31
            verify(cached, f'热载{i}')
