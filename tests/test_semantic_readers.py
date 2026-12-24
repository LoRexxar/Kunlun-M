"""普通书目语法的精确读取、兼容投影及跨层对照。"""
import ast
import json
import os
from collections import Counter
from unittest.mock import patch

import django
import pytest

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings_ci')
django.setup()
from core.graph import graph_pipeline as pipeline, semantic_view as view, workspace
from core.graph.normalizers.python.declarations import bind_call, read_parameters


def build(root, text, lang='python'):
    path = root / ('book.py' if lang == 'python' else 'book.php')
    path.write_bytes(text.encode())
    files = [(path.suffix, {'list': [str(path)]})]
    return pipeline.build_ast_graph(files=files, language=[lang], target_directory=str(root))


@pytest.mark.parametrize('fault', ['clean', 'order', 'default', 'duplicate', 'unpacked', 'kind'])
def test_readers(tmp_path, fault):
    g = build(tmp_path, 'def book(code, /, qty=None): pass\nbook(11, 23)')
    fn = g.vs.find(label='function')
    call = g.vs.find(raw_type='Call')
    ids = [g.vs.find(name=n, label='parameter').index for n in ('code', 'qty')]
    args = sorted((e for e in call.out_edges() if e['role'] == 'arg'), key=lambda e: int(e['arg_index']))
    if fault == 'default':
        next(e for e in g.es if e['role'] == 'default')['role'] = ''
    elif fault == 'duplicate':
        args[1]['syntax_index'] = '0'
    elif fault == 'unpacked':
        args[0]['arg_kind'] = 'star'
    elif fault == 'kind':
        args[0]['arg_kind'] = ''
    params = read_parameters(g, fn.index)
    result = bind_call(g, call.index, ids[::-1] if fault == 'order' else ids)
    print(fault, params, result)
    if fault in ('clean', 'order'):
        assert [(p.index, p.name) for p in params] == [(0, 'code'), (1, 'qty')]
        assert result == ('bound', dict(enumerate(ids)))
    else:
        assert result == ('unknown', {})
        if fault == 'default':
            assert params[1].default_state == 'unknown'


@pytest.mark.parametrize('what', ['array', 'sequence', 'call', 'declaration', 'comparison'])
def test_missing_order(tmp_path, what):
    if what == 'array':
        g = build(tmp_path, "<?php $book=['a'=>1,2];", 'php')
        root = g.vs.find(array_data='items')
        next(e for e in root.out_edges() if e['role'] == 'item')['index'] = ''
        result = view.php_array(g, root.index)
    else:
        g = build(tmp_path, 'def book(a,b): pass\nbook([1,2],3)\n1 < a <= 5')
        if what == 'declaration':
            fn = g.vs.find(label='function')
            next(e for e in fn.out_edges() if g.vs[e.target]['label'] == 'parameter')['index'] = ''
            assert read_parameters(g, fn.index) == ()
            return
        raw, key, role, reader = {
            'sequence': ('List', 'index', 'value', view.python_items),
            'call': ('Call', 'arg_index', 'arg', view.python_arguments),
            'comparison': ('Compare', 'operand_index', 'left', view.python_comparisons),
        }[what]
        root = g.vs.find(raw_type=raw)
        next(e for e in root.out_edges() if e['role'] == role)[key] = ''
        result = reader(g, root.index)
    print(what, result)
    assert not result.exact and result.reason
    if what == 'sequence':
        assert not result.items

# 冻结事实只来自下列人工表，不使用被测读者或归一化器生成期望。
CASES = [
    ('decl', 'def book(code, /, *, qty=None): pass',
     [('code', 'POSITIONAL_ONLY', 'missing'), ('qty', 'KEYWORD_ONLY', 'none')]),
    ('decl', 'def shelf(ref=None, /, *, count): pass',
     [('ref', 'POSITIONAL_ONLY', 'none'), ('count', 'KEYWORD_ONLY', 'missing')]),
    ('args', 'book(1, qty=2)', [('positional', None, '1', 0), ('keyword', 'qty', '2', 1)]),
    ('args', 'shelf(*rows, **opts)', [('star', None, 'rows', 0), ('double_star', None, 'opts', 1)]),
    ('args', 'book(qty=2, *rows)', [('keyword', 'qty', '2', 1), ('star', None, 'rows', 0)]),
    ('args', 'book(1, *rows, qty=2, *more, **opts)',
     [('positional', None, '1', 0), ('star', None, 'rows', 1), ('keyword', 'qty', '2', 3),
      ('star', None, 'more', 2), ('double_star', None, 'opts', 4)]),
    ('args', 'book(\n qty=2,\n *rows,\n code=3,\n **opts\n)',
     [('keyword', 'qty', '2', 1), ('star', None, 'rows', 0), ('keyword', 'code', '3', 2),
      ('double_star', None, 'opts', 3)]),
    ('args', 'book(1, qty=2, **opts)',
     [('positional', None, '1', 0), ('keyword', 'qty', '2', 1), ('double_star', None, 'opts', 2)]),
    ('array', "<?php $book=['a'=>1,2,'a'=>3];", [('a', 1), (None, 2), ('a', 3)]),
    ('array', "<?php $shelf=[4,'z'=>9,'z'=>7];", [(None, 4), ('z', 9), ('z', 7)]),
    ('seq', 'book([(),(3,3)])', ('list', [('tuple', []), ('tuple', ['3', '3'])])),
    ('seq', 'shelf(([],[8,8]))', ('tuple', [('list', []), ('list', ['8', '8'])])),
    ('cmp', '0 < n <= 5', ([0, 'n', 5], ['Lt', 'LtE'])),
    ('cmp', '11 >= price > 2', ([11, 'price', 2], ['GtE', 'Gt'])),
]


def native(kind, tree):
    if kind == 'array':
        return [(item.key, item.value) for item in tree[0].expr.nodes]
    n = tree.body[0]
    if kind == 'decl':
        a = n.args
        return [(a.posonlyargs[0].arg, 'POSITIONAL_ONLY', 'none' if a.defaults else 'missing'),
                (a.kwonlyargs[0].arg, 'KEYWORD_ONLY', 'missing' if a.kw_defaults[0] is None else 'none')]
    n = n.value

    def literal(x):
        return x.id if isinstance(x, ast.Name) else x.value

    def seq(x):
        if isinstance(x, (ast.List, ast.Tuple)):
            return type(x).__name__.lower(), [seq(y) for y in x.elts]
        return str(literal(x))

    if kind == 'seq':
        return seq(n.args[0])
    if kind == 'args':
        # 原生 AST 分栏存放，绑定编号先位置后关键字，书写次序取自各项起点。
        rows = {}
        for index, node in enumerate([*n.args, *n.keywords]):
            pos = getattr(node, 'lineno', None), getattr(node, 'col_offset', None)
            if None in pos or pos in rows:
                raise ValueError('无法证明实参书写顺序')
            if isinstance(node, ast.keyword):
                row = ('keyword' if node.arg else 'double_star', node.arg, seq(node.value))
            elif isinstance(node, ast.Starred):
                row = ('star', None, seq(node.value))
            else:
                row = ('positional', None, seq(node))
            rows[pos] = (*row, index)
        return [rows[pos] for pos in sorted(rows)]
    return [literal(x) for x in [n.left, *n.comparators]], [type(x).__name__ for x in n.ops]


def raw(kind, vertices, edges, path=None):
    # 仅用方向和显式序号定位。图编号只用于关联，不进入事实。
    def children(v, role, key=None):
        links = [e for e in edges if e['source'] == v and e['label'] == 'ast' and e['role'] == role]
        return sorted(links, key=lambda e: int(e[key])) if key else links

    candidates = [i for i, v in enumerate(vertices) if not path or v.get('file_path') == path]
    lookup = dict(decl='FunctionDef', args='Call', seq='Call', cmp='Compare', array='Array')
    root, = [i for i in candidates if vertices[i].get('raw_type') == lookup[kind]]
    if kind == 'decl':
        links = [e for e in edges if e['source'] == root and e['label'] == 'own'
                 and vertices[e['target']]['label'] == 'parameter']
        out = []
        for i, e in enumerate(sorted(links, key=lambda e: int(e['index']))):
            assert int(e['index']) == i
            v = vertices[e['target']]
            assert len(children(e['target'], 'default')) == int(v['default_state'] != 'missing')
            out.append((v['name'], v['parameter_kind'], v['default_state']))
    elif kind == 'array':
        out = []
        for i, e in enumerate(children(root, 'item', 'index')):
            item = e['target']
            data = json.loads(vertices[item]['array_data'])
            assert int(e['index']) == i and len(children(item, 'key')) == int(data[1] != 'implicit')
            assert len(children(item, 'value')) == 1
            out.append((data[2], data[4]))
    elif kind == 'cmp':
        links = children(root, 'left') + children(root, 'right', 'operand_index')
        ops = json.loads(vertices[root]['comparison_ops'])
        assert [int(e['operand_index']) for e in links] == [0, 1, 2]
        assert len({e['target'] for e in links}) == 3
        assert [op['op_index'] for op in ops] == [0, 1]
        assert [op['guard'] for op in ops] == [None, {'previous_true': 0}]
        out = ([json.loads(e['operand_data'])[1] for e in links], [op['op_kind'] for op in ops])
    else:
        def seq(v):
            data = vertices[v]
            if not data.get('container_kind'):
                return data['name']
            links = children(v, 'value', 'index')
            assert [int(e['index']) for e in links] == list(range(int(data['item_count'])))
            return data['container_kind'], [seq(e['target']) for e in links]

        args = children(root, 'arg', 'syntax_index')
        assert [int(e['syntax_index']) for e in args] == list(range(len(args)))
        assert sorted(int(e['arg_index']) for e in args) == list(range(len(args)))
        out = seq(args[0]['target']) if kind == 'seq' else [
            (e['arg_kind'], e.get('keyword') or None, seq(e['target']), int(e['arg_index'])) for e in args]
    return root, out


def graph_rows(g, kind, path):
    return raw(kind, [v.attributes() for v in g.vs],
               [dict(e.attributes(), source=e.source, target=e.target) for e in g.es], path)


def readers(g, kind, root):
    if kind == 'decl':
        decl = view.python_parameters(g, root)
        assert decl.exact
        def fields(rows):
            return [(x.name, x.kind, x.default_state) for x in rows]
        # 独立按默认关系存在性核对本组仅含 None 或无默认项的声明。
        assert fields(read_parameters(g, root)) == fields(decl.items)
        compat = []
        for i, vid in enumerate(decl.ids):
            v = g.vs[vid]
            default = [e for e in v.out_edges() if e['label'] == 'ast' and e['role'] == 'default']
            compat.append((v['name'], v['parameter_kind'], 'none' if default else 'missing'))
        return fields(decl.items), compat
    if kind == 'array':
        a = view.php_array(g, root)
        assert a.exact and a.final[a.items[-1].key] == a.items[-1].value_id
        return [(i.key, i.value) for i in a.items], [g.vs[x]['name'] for x in view.php_values(g, root)]
    if kind == 'cmp':
        c = view.python_comparisons(g, root)
        assert c.exact and c.operators[0].right_id == c.operators[1].left_id
        assert [x.guard for x in c.operators] == [None, 0]
        # 没有第二个精确生产消费者。独立校验路径直接检查实际端点及操作符。
        from core.graph.semantic_contract import stored_errors
        assert not stored_errors(g)
        return ([x.value for x in c.operands], [x.kind for x in c.operators]), graph_rows(
            g, kind, g.vs[root]['file_path'])[1]

    def seq(v):
        if not g.vs[v]['container_kind']:
            return g.vs[v]['name']
        data = view.python_items(g, v)
        assert data.exact
        return data.kind, [seq(i.root_id) for i in data.items]

    call = view.python_arguments(g, root)
    assert call.exact
    if kind == 'args':
        assert (call.runtime_count is None) == any(i.kind in ('star', 'double_star') for i in call.items)
        assert [i.index for i in call.items] == list(range(len(call.items)))
        full = [(i.kind, i.keyword, g.vs[i.root_id]['name'], i.arg_index) for i in call.items]
    else:
        full = seq(call.items[0].root_id)
    return full, [g.vs[x]['name'] for x in view.python_values(g, root)]


def projection(kind, expected):
    if kind == 'array':
        return [str(value) for _, value in expected]
    if kind == 'args':
        return [item[2] for item in expected]
    if kind == 'seq':
        return expected[1][1][1]
    return expected


def records(kind, data):
    """将有序事实展开为相对结构路径及有向关系，重复值保留各自位置。"""
    rows = []

    def emit(parent, role, i, value):
        child = f'{parent}/{role}[{i}]'
        rows.append([parent, role, i, child, type(value).__name__, value])
        return child

    def sequence(parent, seq):
        emit(parent, 'container', 0, seq[0])
        for i, item in enumerate(seq[1]):
            target = emit(parent, 'value', i, item if isinstance(item, str) else item[0])
            if not isinstance(item, str):
                sequence(target, item)

    if kind == 'seq':
        sequence('call/arg[0]', data)
    elif kind == 'cmp':
        for i, val in enumerate(data[0]):
            emit('compare', 'right' if i else 'left', i, val)
        for i, op in enumerate(data[1]):
            step = emit('compare', 'op', i, op)
            # 实际中间节点身份、条件及方向由 raw 和 readers 分别断言。
            emit(step, 'left_ref', 0, 'compare/left[0]' if not i else f'compare/right[{i}]')
            emit(step, 'right_ref', 0, f'compare/right[{i + 1}]')
            emit(step, 'guard', 0, i - 1 if i else None)
    else:
        for i, item in enumerate(data):
            if kind == 'projection':
                emit('root', 'leaf', i, item)
                continue
            fields = dict(decl=['name', 'kind', 'default'], args=['kind', 'keyword', 'operand', 'arg_index'],
                          array=['key', 'value'])[kind]
            child = emit('root', dict(decl='own', args='arg', array='item')[kind], i, kind)
            for key, value in zip(fields, item, strict=True):
                if kind == 'array' and key == 'key' and value is None:
                    emit(child, 'key_kind', 0, 'implicit')
                else:
                    emit(child, key, 0, value)
    return rows


def delta(expected, actual):
    def indexed(rows):
        seen = Counter()
        result = {}
        for row in rows:
            path = row[3]
            seen[path] += 1
            result[(path, seen[path])] = row
        return result
    a, b = indexed(expected), indexed(actual)
    return {'缺失': [a[k] for k in a.keys() - b.keys()], '多余': [b[k] for k in b.keys() - a.keys()],
            '错配': [[a[k], b[k]] for k in a.keys() & b.keys() if a[k] != b[k]]}


@pytest.mark.parametrize('kind,text,expected', CASES)
def test_layers(tmp_path, monkeypatch, kind, text, expected):
    from core.parse_context import ParseContext
    monkeypatch.setattr(workspace, 'WORKSPACE_ROOT', str(tmp_path / 'cache'))
    lang = 'php' if kind == 'array' else 'python'
    suffix = '.php' if lang == 'php' else '.py'
    path = tmp_path / ('volume' + suffix)
    path.write_bytes(text.encode())
    extra = tmp_path / ('extra' + suffix)
    extra.write_bytes(b'<?php $extra=[7];' if lang == 'php' else b'extra=[7]')
    frozen = records(kind, expected)
    short = records('projection', projection(kind, expected)) if kind in ('array', 'args', 'seq') else frozen

    def check(layer, actual, projected=False):
        wanted = short if projected else frozen
        got = records('projection' if projected and short is not frozen else kind, actual)
        diff = delta(wanted, got)
        print('事实', json.dumps([path.name, text, kind, layer, wanted, got, diff], ensure_ascii=False))
        assert not any(diff.values()), (layer, diff)

    with ParseContext(tmp_path) as ctx:
        tree = ctx.parse(str(path), lang).tree()
        check('原生', native(kind, tree))
        file, nodes, edges = pipeline._try_get_normalizer(lang)().normalize(tree, str(path), text)
        rows = [dict(n, **n.get('attrs', {})) for n in [file, *nodes]]
        links = [dict(e, **e.get('attrs', {})) for e in edges]
        check('归一化', raw(kind, rows, links)[1])

    for task, paths in enumerate(([path, extra], [extra, path]), 931):
        if task == 932:
            renamed = text.replace('book', 'journal').replace('shelf', 'archive')
            path.write_bytes(renamed.encode())
        files = [(suffix, {'list': list(map(str, paths))})]
        target = str(tmp_path)
        digest = pipeline.scan_input_digest(target, files)
        with patch.object(pipeline, '_parse_source', wraps=pipeline._parse_source) as parse:
            graph = pipeline.build_ast_graph(files=files, language=[lang], target_directory=target,
                                             scan_id=task, input_digest=digest)
            assert pipeline.graph_build_issue(graph) is None and parse.call_count == 2
            for stage in ('冷建', '热载1', '热载2'):
                if stage != '冷建':
                    graph, info = pipeline.load_cached_graph(target, lang, digest)
                    assert info['scan_id'] == task and not info['reason'] and parse.call_count == 2
                print('来源', task, stage, parse.call_count, digest)
                root, source = graph_rows(graph, kind, str(path))
                check(stage, source)
                masked = graph.copy()
                for field in ('signature', 'expr_text', 'operator', 'default_value'):
                    if field in masked.vs.attributes():
                        masked.vs[field] = ''
                for vertex in masked.vs:
                    if vertex['label'] in ('operator', 'function', 'file') or vertex.attributes().get('container_kind'):
                        vertex['name'] = ''
                links = [(e.source, e.target, e.attributes()) for e in masked.es]
                masked.delete_edges(list(range(masked.ecount())))
                for a, b, attrs in reversed(links):
                    masked.add_edge(a, b, **attrs)
                full, summary = readers(masked, kind, root)
                check(stage + '/精确', full)
                check(stage + '/对照', summary, True)


def test_first_difference(tmp_path):
    kind, text, expected = CASES[-1]
    path = tmp_path / 'volume.py'
    tree = ast.parse(text)
    file, nodes, edges = pipeline._try_get_normalizer('python')().normalize(tree, str(path), text)
    root = next(n for n in nodes if n['attrs'].get('raw_type') == 'Compare')
    ops = json.loads(root['attrs']['comparison_ops'])
    ops[1]['op_kind'] = 'Lt'
    root['attrs']['comparison_ops'] = json.dumps(ops)
    altered = raw(kind, [dict(n, **n.get('attrs', {})) for n in [file, *nodes]],
                  [dict(e, **e.get('attrs', {})) for e in edges])[1]
    wanted = records(kind, expected)
    stages = [('原生', native(kind, tree)), ('归一化', altered)]
    failure = next((stage, d) for stage, data in stages if any((d := delta(wanted, records(kind, data))).values()))
    print('首次差异', failure)
    assert failure[0] == '归一化' and failure[1]['错配'][0][0][3] == 'compare/op[1]'
    assert len(delta(wanted, wanted[:-1])['缺失']) == len(delta(wanted, wanted + wanted[:1])['多余']) == 1


@pytest.mark.parametrize('kind,text,expected', CASES[::2])
def test_legacy(tmp_path, kind, text, expected):
    from core.graph.graph_io import AstGraphIO
    g = build(tmp_path, text, 'php' if kind == 'array' else 'python')
    if kind == 'decl':
        root = g.vs.find(label='function').index
        del g.vs['default_state']
        reader = view.python_parameters
    elif kind == 'array':
        root = g.vs.find(array_data='items').index
        del g.vs['array_data']
        reader = view.php_array
    elif kind == 'args':
        root = g.vs.find(raw_type='Call').index
        del g.vs['argument_format']
        reader = view.python_arguments
    elif kind == 'seq':
        root = g.vs.find(container_kind='list').index
        del g.vs['container_kind']
        reader = view.python_items
    else:
        root = g.vs.find(raw_type='Compare').index
        del g.vs['comparison_ops']
        reader = view.python_comparisons
    io = AstGraphIO(str(tmp_path / 'history'))
    io.save(g)
    historical = io.load()
    result = reader(historical, root)
    print('历史缺证', kind, result.reason)
    assert not result.exact and result.reason and result.precision != 'exact'


def test_precisions(tmp_path):
    g = build(tmp_path, 'book([1, 1], *rows)')
    call = g.vs.find(raw_type='Call').index
    args = view.python_arguments(g, call)
    assert args.precision == 'exact' and args.runtime_reason == 'expansion_unknown'
    flat = view.python_projection(g, call)
    assert flat.precision == 'summary' and flat.reason
    assert [g.vs[i]['name'] for i in flat.values] == ['1', '1', 'rows']
    g = build(tmp_path, '<?php $book=[$key=>1,2];', 'php')
    root = g.vs.find(array_data='items').index
    exact = view.php_array(g, root)
    assert exact.precision == 'exact' and exact.final is None and exact.reason == 'dynamic_key'
    summary = view.php_projection(g, root)
    assert summary.precision == 'summary' and summary.reason
    assert [g.vs[i]['name'] for i in summary.values] == ['1', '2']


@pytest.mark.parametrize('fault', ['count', 'duplicate', 'container', 'owner', 'clean'])
def test_history_ownership(tmp_path, fault):
    from core.graph.graph_io import AstGraphIO
    from core.graph.semantic_contract import stored_errors
    php = fault in ('count', 'duplicate')
    if php:
        g = build(tmp_path, "<?php $book=['red'=>12,'blue'=>31];", 'php')
        root = g.vs.find(array_data='items')
        a, b = sorted((e for e in root.out_edges() if e['role'] == 'item'), key=lambda e: int(e['index']))
        attrs, dest = b.attributes(), a.target
        g.delete_edges([b.index])
        if fault == 'count':
            del g.vs['item_count']
        else:
            g.add_edge(root.index, dest, **attrs)
    else:
        second = tmp_path / 'other.py'
        second.write_text('def other(p): pass')
        first = tmp_path / 'book.py'
        first.write_text('def card(p,/,*,count=None): pass\ndef zero(): pass\ndef valid(x): pass\n'
                         'card([11,[22]],count=5)\nvalid([[],(11,11),[*rows],()])\n0<n<5')
        g = pipeline.build_ast_graph(files=[('.py', {'list': [str(first), str(second)]})],
                                     language=['python'], target_directory=str(tmp_path))
        if fault == 'owner':
            g.delete_edges([next(e.index for e in g.vs.find(label='parameter', name='count').in_edges()
                                 if e['label'] == 'own')])
        if fault == 'container':
            inner = next(e.source for e in g.vs.find(name='22').in_edges() if e['role'] == 'value')
            g.vs[inner]['container_kind'] = ''
    io = AstGraphIO(str(tmp_path / 'history'))
    io.save(g)
    g = io.load()
    errors = stored_errors(g)
    print('历史', fault, errors)
    assert bool(errors) == (fault != 'clean')
    if php:
        array = view.php_array(g, root.index)
        assert not array.exact and array.reason and array.final is None
        assert view.php_projection(g, root.index).precision == 'unknown'
        assert view.php_values(g, root.index) == ()
        return
    for name in ('zero', 'valid', 'other'):
        assert view.python_parameters(g, g.vs.find(label='function', name=name).index).exact
    calls = sorted(g.vs.select(raw_type='Call'), key=lambda v: int(v['lineno']))
    assert [g.vs[i]['name'] for i in view.python_values(g, calls[1].index)] == ['11', '11', 'rows']
    params = view.python_parameters(g, g.vs.find(label='function', name='card').index)
    flat = view.python_projection(g, calls[0].index)
    if fault == 'owner':
        assert not params.exact and params.reason
        assert bind_call(g, calls[0].index, list(params.ids)) == ('unknown', {})
    elif fault == 'container':
        assert not view.python_items(g, inner).exact
        assert flat.precision == 'unknown' and flat.reason and not flat.values
    else:
        assert params.exact and bind_call(g, calls[0].index, list(params.ids))[0] == 'bound'
        assert [g.vs[i]['name'] for i in flat.values] == ['11', '22', '5']
        c = view.python_comparisons(g, g.vs.find(raw_type='Compare').index)
        assert c.exact and c.operators[0].right_id == c.operators[1].left_id



def test_argument_difference(tmp_path):
    kind, text, expected = next(row for row in CASES if row[1] == 'book(qty=2, *rows)')
    tree = ast.parse(text)
    wanted = records(kind, expected)
    path = tmp_path / 'volume.py'
    file, nodes, edges = pipeline._try_get_normalizer('python')().normalize(tree, str(path), text)
    vertices = [dict(n, **n.get('attrs', {})) for n in [file, *nodes]]
    links = [dict(e, **e.get('attrs', {})) for e in edges]
    for edge in links:
        if edge.get('role') == 'arg':
            edge['arg_index'] = edge['syntax_index']
    stages = [('原生', native(kind, tree)), ('归一化', raw(kind, vertices, links)[1])]
    stage, diff = next((name, d) for name, rows in stages if any((d := delta(wanted, records(kind, rows))).values()))
    print('异序首次差异', stage, diff)
    assert stage == '归一化'
    assert sorted(pair[0][3] for pair in diff['错配']) == ['root/arg[0]/arg_index[0]', 'root/arg[1]/arg_index[0]']
    del tree.body[0].value.args[0].col_offset
    with pytest.raises(ValueError, match='无法证明'):
        native(kind, tree)
