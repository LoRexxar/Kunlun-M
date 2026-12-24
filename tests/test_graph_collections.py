"""普通数组和调用的结构对照，只使用临时文件和独立缓存。"""
import json
import os
from pathlib import Path
from unittest.mock import patch

import django
import pytest

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings_ci')
django.setup()

from core.graph import graph_pipeline as pipeline, workspace

BOOKS = json.loads(Path(__file__).with_name('graph_books.json').read_text(encoding='utf8'))


def build(root, source, lang='php'):
    path = root / ('book.php' if lang == 'php' else 'book.py')
    path.write_bytes(source.encode())
    files = [(path.suffix, {'list': [str(path)]})]
    graph = pipeline.build_ast_graph(files=files, language=[lang], target_directory=str(root))
    assert pipeline.graph_build_issue(graph) is None and graph['applicable_files'] == 1
    return graph, files


def stages(root, monkeypatch, source, lang):
    monkeypatch.setattr(workspace, 'WORKSPACE_ROOT', str(root / 'graphs'))
    cold, files = build(root, source, lang)
    target = str(root)
    digest = pipeline.scan_input_digest(target, files)
    yield cold.copy()
    assert cold['build_versions'][lang] > {'php': 12, 'python': 4}[lang]
    pipeline.save_scan_graph(cold, 51, target, [lang], digest, 1)
    with patch.object(pipeline, '_parse_source', side_effect=AssertionError('热载不得解析')):
        for index in (1, 2):
            g, info = pipeline.load_cached_graph(target, lang, digest)
            assert g is not None and info['reason'] is None and info['scan_id'] == 51
            print(lang, '热载', index, info['scan_id'], g['build_versions'])
            yield g


def children(g, parent, role):
    return [e for e in g.vs[parent].out_edges() if e['label'] == 'ast' and e['role'] == role]


def array(g, count, root=None):
    if root is None:
        root = g.vs.find(raw_type='Array').index
    edges = children(g, root, 'item')
    assert sorted(int(e['index']) for e in edges) == list(range(count))
    for edge in edges:
        assert len(children(g, edge.target, 'value')) == 1
    from core.graph.semantic_view import php_array, php_values

    view = php_array(g, root)
    assert view.exact and [item.index for item in view.items] == list(range(count))
    assert php_values(g, root) == tuple(item.value_id for item in view.items)
    return view


@pytest.mark.parametrize('side,key', [(0, 'a'), (1, 'b')])
def test_php_key(tmp_path, monkeypatch, side, key):
    for g in stages(tmp_path, monkeypatch, BOOKS[f'10-{side}']['source'], 'php'):
        root = g.vs.find(raw_type='Array').index
        assert len(children(g, root, 'item')) == 1
        g.vs['name'] = [''] * g.vcount()
        view = array(g, 1)
        item, = view.items
        assert item.key_kind == 'string' and item.key == key
        assert [e.target for e in children(g, item.node_id, 'key')] == [item.key_id]
        assert item.value == 5 and view.final == {key: item.value_id}


@pytest.mark.parametrize('expr,kind,reason', [
    ('5', 'implicit', None), ('0=>5', 'integer', None), ('null=>5', 'null', 'key_conversion'),
    ('$k=>5', 'dynamic', 'dynamic_key'), ('"7"=>5', 'string', 'key_conversion'),
    ('true=>5', 'conversion', 'key_conversion'), ('"a"=>$v', 'string', 'dynamic_value'),
])
def test_php_key_states(tmp_path, expr, kind, reason):
    g, _ = build(tmp_path, '<?php $x=[' + expr + '];')
    view = array(g, 1)
    item, = view.items
    assert item.key_kind == kind and view.reason == reason
    assert len(children(g, item.node_id, 'key')) == (kind != 'implicit')
    if reason:
        assert view.final is None
    else:
        assert view.final == {0: item.value_id}


def test_php_writes(tmp_path, monkeypatch):
    for g in stages(tmp_path, monkeypatch, '<?php $x=[\n"a"=>1,\n"a"=>2,\n];', 'php'):
        view = array(g, 2)
        assert [(i.key, i.value, g.vs[i.node_id]['lineno']) for i in view.items] == [('a', 1, 2), ('a', 2, 3)]
        assert view.final == {'a': view.items[1].value_id}


def test_php_nested(tmp_path):
    g, _ = build(tmp_path, '<?php $x=[["a"=>7],&$v,...$items,[8,9]];')
    outer = array(g, 4)
    first, ref, spread, last = outer.items
    assert array(g, 1, first.value_id).items[0].key == 'a'
    assert ref.reference is True and spread.reference is False
    assert spread.form == 'spread' and outer.reason == 'unsupported_spread'
    assert outer.final is None
    inner = array(g, 2, last.value_id)
    assert inner.final == {0: inner.items[0].value_id, 1: inner.items[1].value_id}
    assert [item.value for item in inner.items] == [8, 9]


@pytest.mark.parametrize('group,indices,values', [(7, ['0', '1'], [2, 5]), (8, ['x', 'y'], [3, 5])])
def test_php_offsets(tmp_path, group, indices, values):
    for side, key in enumerate(indices):
        g, _ = build(tmp_path, BOOKS[f'{group}-{side}']['source'])
        offsets = [g.vs[e.target]['name'] for e in g.es if e['label'] == 'member']
        assert offsets == [key]
        view = array(g, 2)
        assert [item.value for item in view.items] == values
        assert view.final[int(key) if group == 7 else key] == view.items[side].value_id


def call_root(g, name):
    call, = g.vs.select(label='operator', name=name)
    return call.index


@pytest.mark.parametrize('key,kind,names', [
    ('2-0', None, ['a']), ('2-1', 'list', ['a']),
    ('3-0', 'tuple', ['a', 'b']), ('3-1', 'list', ['a', 'b']),
])
def test_python_books(tmp_path, monkeypatch, key, kind, names):
    for g in stages(tmp_path, monkeypatch, BOOKS[key]['source'], 'python'):
        call = call_root(g, 'kind')
        edges = children(g, call, 'arg')
        assert len(edges) == 1
        root = edges[0].target
        assert (g.vs[root].attributes().get('container_kind') or None) == kind
        assert [(e.source, g.vs[e.target]['name']) for e in g.es
                if e['label'] == 'dfg' and g.vs[e.target]['label'] == 'parameter'] == [(root, 'x')]
        assert edges[0].attributes().get('arg_kind') == 'positional'
        from core.graph.semantic_view import python_arguments, python_items, python_values

        args = python_arguments(g, call)
        assert args.exact and args.runtime_count == len(args.items) == 1
        assert [g.vs[v]['name'] for v in python_values(g, call)] == names
        g.vs['name'] = [''] * g.vcount()
        assert args.items[0].root_id == root
        if kind:
            view = python_items(g, root)
            assert view.kind == kind and view.exact
            assert [item.index for item in view.items] == list(range(len(names)))


@pytest.mark.parametrize('expr,shape', [
    ('[]', ('list', [])), ('()', ('tuple', [])), ('(a,)', ('tuple', ['a'])),
    ('[a,(b,[a,a]),[],()]', ('list', ['a', ('tuple', ['b', ('list', ['a', 'a'])]),
                                    ('list', []), ('tuple', [])])),
])
def test_python_shape(tmp_path, expr, shape):
    g, _ = build(tmp_path, f'kind({expr})', 'python')
    call = call_root(g, 'kind')
    roots = children(g, call, 'arg')
    assert len(roots) == 1 and g.vs[roots[0].target].attributes().get('container_kind') == shape[0]
    from core.graph.semantic_view import python_items, python_values

    def read(root):
        if not g.vs[root].attributes().get('container_kind'):
            return g.vs[root]['name']
        view = python_items(g, root)
        assert view.runtime_count == len(view.items) == int(g.vs[root]['item_count'])
        assert [x.index for x in view.items] == list(range(len(view.items)))
        return view.kind, [read(x.root_id) for x in view.items]

    assert read(roots[0].target) == shape
    values = python_values(g, call)
    assert [g.vs[v]['name'] for v in values] == (['a', 'b', 'a', 'a'] if 'b' in expr else
                                                ['a'] if 'a' in expr else [])
    assert len(set(values)) == len(values)


@pytest.mark.parametrize('expr,forms,count', [
    ('pair(a,b)', [('positional', None), ('positional', None)], 2),
    ('pair(*xs)', [('star', None)], None),
    ('kind(x=(a,))', [('keyword', 'x')], 1),
    ('f(**opts)', [('double_star', None)], None),
    ('f(x=1, *xs, y=2, **opts)', [('keyword', 'x'), ('star', None),
                                  ('keyword', 'y'), ('double_star', None)], None),
])
def test_python_passing(tmp_path, monkeypatch, expr, forms, count):
    import ast

    native = ast.parse(expr).body[0].value
    ordered = sorted(native.args + native.keywords, key=lambda n: (n.lineno, n.col_offset))
    for g in stages(tmp_path, monkeypatch, expr, 'python'):
        call = call_root(g, native.func.id)
        edges = children(g, call, 'arg')
        assert all('syntax_index' in e.attributes() for e in edges)
        from core.graph.semantic_view import python_arguments, python_items

        view = python_arguments(g, call)
        assert view.exact and view.runtime_count == count
        assert [(x.kind, x.keyword) for x in view.items] == forms
        assert [x.index for x in view.items] == list(range(len(forms)))
        assert [x.span for x in view.items] == [(n.lineno, n.col_offset, n.end_lineno, n.end_col_offset)
                                               for n in ordered]
        if count is None:
            assert all(x.runtime_index is None for x in view.items)
        if expr.startswith('kind'):
            nested = python_items(g, view.items[0].root_id)
            assert nested.kind == 'tuple' and len(nested.items) == 1


def test_python_member_expansion(tmp_path):
    g, _ = build(tmp_path, 'pair([a,*xs,a],b)', 'python')
    call = call_root(g, 'pair')
    assert len(children(g, call, 'arg')) == 2
    from core.graph.semantic_view import python_arguments, python_items, python_values

    args = python_arguments(g, call)
    assert args.runtime_count == 2
    members = python_items(g, args.items[0].root_id)
    assert members.runtime_count is None and [m.kind for m in members.items] == ['value', 'star', 'value']
    assert [g.vs[i]['name'] for i in python_values(g, call)] == ['a', 'xs', 'a', 'b']


def php_output(source):
    import subprocess

    return json.loads(subprocess.check_output(['php', '-n'], input=source.encode(), timeout=10))


@pytest.mark.parametrize('prefix', ['function keep($t=[9]){} ', 'function keep($t=[9]){}\n', '',
                                    'function keep($t=array([9])){} '])
@pytest.mark.parametrize('reverse', [False, True])
def test_array_identity(tmp_path, monkeypatch, prefix, reverse):
    first, second = ('...$ls', '&$v') if reverse else ('&$v', '...$ls')
    w = f'array({first})' if 'array(' in prefix else f'[{first}]'
    source = ('<?php $v=7; $ls=array(31,32); ' + prefix + f'$w={w}; $z=[{second}]; '
              '$v=8; echo json_encode([$w,$z]);')
    expected = [[31, 32], [8]] if reverse else [[8], [31, 32]]
    assert php_output(source) == expected
    for g in stages(tmp_path, monkeypatch, source, 'php'):
        views = [array(g, 1, v.index) for v in g.vs.select(raw_type='Array')
                 if len(children(g, v.index, 'item')) == 1]
        assert len(views) == 2
        for view, token in zip(views, (first, second)):
            item, = view.items
            ref = token == '&$v'
            print(expected, token, item.form, view.exact, view.reason)
            assert view.exact and item.form == ('reference' if ref else 'spread')
            assert item.reference is ref and view.final is None
            assert view.reason == ('dynamic_value' if ref else 'unsupported_spread')
            assert g.vs[item.value_id]['name'] == ('$v' if ref else '$ls')
            assert g.vs[item.node_id]['lineno'] == source[:source.index(token)].count('\n') + 1
            assert int(g.vs[item.node_id]['source_offset']) == source.index(token)


@pytest.mark.parametrize('setup,argument,values,fixed', [
    ('', '["red","blue"]', ["'red'", "'blue'"], True),
    ('$list=["red","blue"];', '$list', ["'red'", "'blue'"], True),
    ('', '["red",$other]', ["'red'", '$other'], False),
    ('', '[]', [], False),
    ('', '["r"=>"red","b"=>"blue"]', ["'red'", "'blue'"], True),
    ('', '["red",&$other]', ["'red'", '$other'], False),
    ('', '["red",...["blue"]]', ["'red'", 'array'], False),
])
def test_fixed_array_reader(tmp_path, monkeypatch, setup, argument, values, fixed):
    from core.graph.graph_analyzer import GraphAnalyzer
    from core.graph.semantic_view import php_values

    source = ('<?php $title="red"; $other="blue"; ' + setup +
              f'$ok=in_array($title,{argument}); echo json_encode($ok);')
    assert php_output(source) is bool(values)
    for g in stages(tmp_path, monkeypatch, source, 'php'):
        root = g.vs.find(raw_type='Array').index
        call = call_root(g, 'in_array')
        view = array(g, len(values), root)
        assert not children(g, root, 'arg')
        assert [g.vs[i]['name'] for i in php_values(g, root)] == values
        assert [i.index for i in view.items] == list(range(len(values)))
        before = g.ecount()
        result = GraphAnalyzer(g, language='php')._array_literal_is_const_whitelist(call)
        print(argument, values, result)
        assert result is fixed and before == g.ecount()


def test_nested_array_ranges(tmp_path, monkeypatch):
    source = ('<?php $v=7; $ls=[31,32]; function keep($t=array([9])){} '
              '$w=array([&$v],array(...$ls)); $v=8; echo json_encode($w);')
    assert php_output(source) == [[8], [31, 32]]
    for g in stages(tmp_path, monkeypatch, source, 'php'):
        roots = g.vs.select(raw_type='Array')
        outer = array(g, 2, roots[1].index)
        for item, token, form in zip(outer.items, ('&$v', '...$ls'), ('reference', 'spread')):
            nested = array(g, 1, item.value_id)
            member, = nested.items
            assert member.form == form and int(g.vs[member.node_id]['source_offset']) == source.index(token)
