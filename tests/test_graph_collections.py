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
    yield cold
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
