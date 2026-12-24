"""Python 普通比较表达式的原生语法、短路计数与图缓存对照。"""
import ast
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


def build(root, source):
    path = root / 'book.py'
    path.write_bytes(source.encode())
    files = [('.py', {'list': [str(path)]})]
    graph = pipeline.build_ast_graph(files=files, language=['python'], target_directory=str(root))
    assert pipeline.graph_build_issue(graph) is None and graph['applicable_files'] == 1
    return graph, files


def stages(root, monkeypatch, source):
    monkeypatch.setattr(workspace, 'WORKSPACE_ROOT', str(root / 'graphs'))
    cold, files = build(root, source)
    target = str(root)
    digest = pipeline.scan_input_digest(target, files)
    yield cold
    assert cold['build_versions']['python'] > 5
    pipeline.save_scan_graph(cold, 605, target, ['python'], digest, 1)
    with patch.object(pipeline, '_parse_source', side_effect=AssertionError('热载不得重新解析')):
        for i in (1, 2):
            graph, info = pipeline.load_cached_graph(target, 'python', digest)
            assert info['scan_id'] == 605 and info['reason'] is None
            print('热载', i, info['scan_id'], graph['build_versions'])
            yield graph


def check(graph, source, kinds, symbols):
    native, = [n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.Compare)]
    operands = [native.left, *native.comparators]
    assert [type(op).__name__ for op in native.ops] == kinds
    root, = graph.vs.select(raw_type='Compare')
    assert root['name'] == root['operator'] == symbols[0] and root['type'] == 'binary_op'
    edges = [e for e in root.out_edges() if e['label'] == 'ast']
    assert len(edges) == len(operands) and len({e.target for e in edges}) == len(operands)
    assert sorted(e['role'] for e in edges) == ['left'] + ['right'] * len(kinds)
    print(root['expr_text'], root['operator'], [(e['role'], e.attributes().get('operand_index'),
                                               graph.vs[e.target]['name']) for e in edges])
    assert root.attributes().get('comparison_ops'), '旧图仅保存首个符号，缺少结构化操作符与短路条件'
    edges.sort(key=lambda e: int(e['operand_index']))
    assert [int(e['operand_index']) for e in edges] == list(range(len(operands)))
    assert [e['role'] for e in edges] == ['left'] + ['right'] * len(kinds)
    from core.graph.semantic_view import python_comparisons

    masked = graph.copy()
    for field in ('name', 'operator', 'expr_text'):
        masked.vs[field] = [''] * graph.vcount()
    view = python_comparisons(masked, root.index)
    assert view.exact and view.reason is None and view == python_comparisons(graph, root.index)
    assert [op.kind for op in view.operators] == kinds
    assert len(view.operands) == len(operands)
    for i, (actual, original) in enumerate(zip(view.operands, operands)):
        assert (actual.index, actual.role, actual.root_id) == (i, edges[i]['role'], edges[i].target)
        assert actual.kind == type(original).__name__
        assert actual.span == (original.lineno, original.col_offset,
                               original.end_lineno, original.end_col_offset)
    lines = source.encode().splitlines()
    for i, op in enumerate(view.operators):
        assert (op.index, op.left_id, op.right_id) == (i, edges[i].target, edges[i + 1].target)
        assert op.guard == (i - 1 if i else None)
        line, start, end_line, end = op.span
        assert line == end_line and lines[line - 1][start:end].decode() == symbols[i]
    print(view)
    return view


@pytest.mark.parametrize('side,last', [(0, 'Lt'), (1, 'LtE')])
def test_books(tmp_path, monkeypatch, side, last):
    source = BOOKS[f'1-{side}']['source']
    for g in stages(tmp_path, monkeypatch, source):
        view = check(g, source, ['Lt', last], ['<', '<=' if side else '<'])
        assert [x.value for x in view.operands] == [0, 'n', 5]


@pytest.mark.parametrize('first,expected', [(0, (True, 1, 1)), (4, (False, 1, 0))])
def test_short_circuit(tmp_path, monkeypatch, first, expected):
    source = ('hits=[]\ndef middle():\n hits.append(1)\n return 3\n'
              'def last():\n hits.append(2)\n return 5\n'
              f'answer={first} < middle() < last()')
    ns = {}
    exec(source, ns)
    assert (ns['answer'], ns['hits'].count(1), ns['hits'].count(2)) == expected
    for g in stages(tmp_path, monkeypatch, source):
        middle, = g.vs.select(name='middle', label='operator')
        last, = g.vs.select(name='last', label='operator')
        view = check(g, source, ['Lt', 'Lt'], ['<', '<'])
        a, b = view.operators
        assert a.right_id == middle.index == b.left_id
        assert b.right_id == last.index and b.guard == a.index


@pytest.mark.parametrize('expr,kinds,symbols', [
    ('a == b', ['Eq'], ['==']),
    ('a < b <= c != d', ['Lt', 'LtE', 'NotEq'], ['<', '<=', '!=']),
    ('a is b is not c', ['Is', 'IsNot'], ['is', 'is not']),
    ('a in b not in c', ['In', 'NotIn'], ['in', 'not in']),
    ('名称 >= 名称 > 名称', ['GtE', 'Gt'], ['>=', '>']),
    ('(f() < f() < f())', ['Lt', 'Lt'], ['<', '<']),
    ('((a)  # <=\n < (b)\n <= c)', ['Lt', 'LtE'], ['<', '<=']),
])
def test_comparisons(tmp_path, monkeypatch, expr, kinds, symbols):
    for g in stages(tmp_path, monkeypatch, expr):
        check(g, expr, kinds, symbols)


def test_legacy_appearance(tmp_path):
    g, _ = build(tmp_path, 'a != b')
    root = g.vs.find(raw_type='Compare')
    assert root['name'] == root['operator'] == '!='
    assert sorted((e['role'], g.vs[e.target]['name']) for e in root.out_edges()
                  if e['label'] == 'ast') == [('left', 'a'), ('right', 'b')]


def test_incomplete(tmp_path):
    g, _ = build(tmp_path, 'a < b < c')
    root = g.vs.find(raw_type='Compare')
    edges = [e for e in root.out_edges() if e['label'] == 'ast']
    assert all(e.attributes().get('operand_index') for e in edges)
    from core.graph.semantic_view import python_comparisons

    for field, broken in [('operand_index', ''), ('operand_index', '0'), ('role', 'left'),
                          ('span', ''), ('span', 1), ('operand_data', ''),
                          ('operand_data', '["Name",null]'), ('operand_data', '{"a":1,"b":2}')]:
        copy = g.copy()
        target = next(e for e in copy.vs[root.index].out_edges() if e['label'] == 'ast'
                      and e['operand_index'] == '1')
        target[field] = broken
        view = python_comparisons(copy, root.index)
        assert not view.exact and view.reason
    for field, broken in [('op_index', 0), ('guard', None), ('op_kind', 'Other'), ('span', [])]:
        copy = g.copy()
        ops = json.loads(root['comparison_ops'])
        ops[1][field] = broken
        copy.vs[root.index]['comparison_ops'] = json.dumps(ops)
        assert not python_comparisons(copy, root.index).exact
    copy = g.copy()
    copy.vs[root.index]['comparison_ops'] = ''
    assert python_comparisons(copy, root.index).reason == 'legacy_comparison_unknown'
