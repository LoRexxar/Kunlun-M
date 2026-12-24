"""单文件图的提交、隔离、复位和缓存凭据。"""
from copy import deepcopy
import os
from pathlib import Path
from types import SimpleNamespace

import django
import pytest

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings_ci')
django.setup()

from core.graph import graph_pipeline as pipeline, workspace
from core.graph.graph_builder import AstGraphBuilder
from core.graph.graph_io import AstGraphIO


def records(name):
    return (dict(label='file', name=name, attrs=dict(location=name)),
            [dict(label='const', name=name, attrs=dict(value='1'))],
            [dict(source=0, target=1, label='own', attrs=dict(index='0')),
             dict(source=1, target=0, label='return')])


def contents(graph):
    return ([v.attributes() for v in graph.vs],
            [(e.source, e.target, e.attributes()) for e in graph.es])


def build(order):
    builder = AstGraphBuilder()
    for name in order:
        builder.add_file(*records(name))
    return contents(builder.build())


@pytest.mark.parametrize('order', ['A', 'AB', 'BA', 'BAC'])
def test_atomic(order):
    builder = AstGraphBuilder()
    for name in order:
        data = records(name)
        if name != 'A':
            builder.add_file(*data)
            continue
        data[2][-1]['target'] = 2
        before = builder.node_count, builder.edge_count, builder._node_offset
        with pytest.raises(ValueError, match='A.*1.*target.*2'):
            builder.add_file(*data)
        assert before == (builder.node_count, builder.edge_count, builder._node_offset)
    assert contents(builder.build()) == build(order.replace('A', ''))


@pytest.mark.parametrize('field', ['source', 'target'])
@pytest.mark.parametrize('bad', [None, -1, True, False, '1', 1.0, 2])
def test_endpoint(field, bad):
    data = records('A')
    edge = data[2][0]
    if bad is None:
        del edge[field]
    else:
        edge[field] = bad
    with pytest.raises(ValueError, match=field):
        AstGraphBuilder().add_file(*data)


def test_boundaries():
    assert [(a, b) for a, b, _ in build('BC')[1]] == [(0, 1), (1, 0), (2, 3), (3, 2)]


def test_final_range():
    builder = AstGraphBuilder()
    builder.add_file(*records('A'))
    builder._edges[-1]['target'] = 2
    with pytest.raises(ValueError, match='target'):
        builder.build()


def test_reuse():
    inputs = {name: records(name) for name in 'AB'}
    original = deepcopy(inputs)
    for order in ('AB', 'BA'):
        builder = AstGraphBuilder()
        for name in order:
            builder.add_file(*inputs[name])
        assert inputs == original
        assert contents(builder.build()) == build(order)


@pytest.mark.parametrize('initial', ['', 'A'])
def test_reset(initial):
    builder = AstGraphBuilder()
    if initial:
        builder.add_file(*records(initial))
    old = builder.build()
    for _ in range(2):
        builder.clear()
        assert builder.node_count == builder.edge_count == builder._node_offset == 0
    builder.add_file(*records('B'))
    assert contents(builder.build()) == build('B')
    assert contents(old) == build(initial)


@pytest.mark.parametrize('legacy', [False, True])
def test_failure_cache(tmp_path, monkeypatch, legacy):
    monkeypatch.setattr(workspace, 'WORKSPACE_ROOT', str(tmp_path / 'graphs'))
    target = str(tmp_path)
    paths = [tmp_path / f'{name}.py' for name in 'BAC']
    for path in paths:
        path.write_text('price = 1\n')
    files = [('.py', {'list': list(map(str, paths))})]
    digest = pipeline.scan_input_digest(target, files)
    normalizer = pipeline._try_get_normalizer('python')

    class Broken(normalizer):
        def normalize(self, ast, path, source):
            data = super().normalize(ast, path, source)
            if Path(path).stem == 'A':
                data[2].append(dict(source=1, target=len(data[1]) + 1))
            return data

    def request(scan_id):
        if legacy:
            pre = {str(p): dict(language='python', ast_nodes=pipeline._parse_source(str(p), 'python'))
                   for p in paths}
            args = dict(pretreatment=SimpleNamespace(lan=['python'], pre_result=pre, target_directory=target))
        else:
            args = dict(files=files, language=['python'])
        return pipeline.build_ast_graph(**args, target_directory=target, scan_id=scan_id,
                                        input_digest=digest)

    with monkeypatch.context() as patch:
        patch.setattr(pipeline, '_try_get_normalizer', lambda lang: Broken)
        request(1)
    stored = AstGraphIO(workspace.get_scan_dir(1)).load()
    cached, info = pipeline.load_cached_graph(target, 'python', digest)
    assert cached is None and info['reason'] == 'structure_invalid'
    assert stored['incomplete_files'] == 1
    assert stored['applicable_files'] == 3
    error, = stored['structure_errors']
    assert error['file'] == str(paths[1]) and error['edge_index'] > 0
    assert error['field'] == 'target' and error['reason'] == 'out_of_range'
    assert error['source'] == 1 and error['target'] > 1
    assert [v['name'] for v in stored.vs if v['label'] == 'file'] == ['B.py', 'C.py']
    request(2)
    cached, info = pipeline.load_cached_graph(target, 'python', digest)
    assert cached is not None and info['scan_id'] == 2 and info['reason'] is None

