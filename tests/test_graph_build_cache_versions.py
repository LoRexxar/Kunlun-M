"""图构建兼容版本：合成旧产物可读、不兼容拒绝、冷热一致、其他语言不受影响。"""
import os

import django
import igraph as ig
import pytest

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings_ci')
django.setup()

from core.graph import graph_pipeline as pipeline, workspace
from core.graph.graph_io import AstGraphIO


def _complete_graph():
    graph = ig.Graph(directed=True)
    graph['applicable_files'] = 1
    graph['incomplete_files'] = 0
    graph['edges_complete'] = True
    return graph


def _workspace(tmp_path, monkeypatch):
    monkeypatch.setattr(workspace, 'WORKSPACE_ROOT', str(tmp_path / 'graphs'))
    return tmp_path


@pytest.mark.parametrize('reason', [None, 'structure_unverified', 'structure_invalid'])
def test_empty_graph_cache(tmp_path, monkeypatch, reason):
    target = str(_workspace(tmp_path, monkeypatch))
    sample = tmp_path / 'book.inc'
    sample.write_text('普通书目', encoding='utf-8')
    files = [('.inc', {'list': [str(sample)]})]
    digest = pipeline.scan_input_digest(target, files)
    graph = pipeline.build_ast_graph(files=files, language=['php'], target_directory=target)
    assert graph.vcount() == graph.ecount() == graph['applicable_files'] == 0
    if reason == 'structure_unverified':
        del graph['structure_version'], graph['structure_errors']
    elif reason == 'structure_invalid':
        graph['structure_errors'] = [dict(field='target', reason='out_of_range')]

    pipeline.save_scan_graph(graph, 1, target, ['php'], digest, 0)
    stored = AstGraphIO(workspace.get_scan_dir(1)).load()
    assert stored is not None and stored.vcount() == 0
    assert pipeline.graph_build_issue(stored) == reason
    cached, info = pipeline.load_cached_graph(target, 'php', digest)
    assert info['reason'] == reason
    if reason is None:
        assert cached is not None and cached.vcount() == 0 and info['scan_id'] == 1
    else:
        assert cached is None


def test_old_php_cache_is_readable_but_not_reused(tmp_path, monkeypatch):
    root = _workspace(tmp_path, monkeypatch)
    target = str(root)
    sample = root / 'sample.php'
    sample.write_text('<?php echo 42;', encoding='utf-8')
    files = [('.php', {'list': [str(sample)]})]
    digest = pipeline.scan_input_digest(target, files)

    old = _complete_graph()
    old['php_output_version'] = 11
    old['php_incomplete_files'] = 0
    pipeline.save_scan_graph(old, 1, target, ['php'], digest, 1)

    # 历史任务仍可直接读取，但新版本拒绝复用旧版本的 PHP 图。
    stored = AstGraphIO(workspace.get_scan_dir(1)).load()
    assert stored is not None and stored['php_output_version'] == 11
    cached, info = pipeline.load_cached_graph(target, 'php', digest)
    assert cached is None and info['reason'] == 'php_output_version_changed'
    assert pipeline.load_cached_graph(target)[1]['reason'] == 'php_output_version_changed'

    # 当前版本冷建并连续热读，版本和结果保持一致。
    cold = pipeline.build_ast_graph(files=files, language=['php'])
    assert pipeline._GRAPH_BUILD_VERSIONS['php'] > 11
    assert cold['php_output_version'] == pipeline._GRAPH_BUILD_VERSIONS['php']
    assert cold['build_versions'] == {'php': pipeline._GRAPH_BUILD_VERSIONS['php']}
    for scan_id in (2, 3, 4):
        pipeline.save_scan_graph(cold, scan_id, target, ['php'], digest, 1)
        cached, info = pipeline.load_cached_graph(target, 'php', digest)
        assert cached is not None and info['reason'] is None and info['scan_id'] == scan_id
        assert (cached.vcount(), cached.ecount()) == (cold.vcount(), cold.ecount())
        assert cached['build_versions'] == cold['build_versions']


def test_other_language_cache_is_unaffected(tmp_path, monkeypatch):
    root = _workspace(tmp_path, monkeypatch)
    target = str(root)
    sample = root / 'sample.py'
    sample.write_text('value = 1\n', encoding='utf-8')
    files = [('.py', {'list': [str(sample)]})]
    digest = pipeline.scan_input_digest(target, files)

    cold = pipeline.build_ast_graph(files=files, language=['python'])
    assert cold['build_versions'] == {'python': pipeline._GRAPH_BUILD_VERSIONS['python']}

    # 旧图可查看，但即使解析完整也缺少局部结构凭据。
    legacy = _complete_graph()
    pipeline.save_scan_graph(legacy, 1, target, ['python'], digest, 1)
    cached, info = pipeline.load_cached_graph(target, 'python', digest)
    assert AstGraphIO(workspace.get_scan_dir(1)).load() is not None
    assert cached is None and info['reason'] == 'structure_unverified'
    pipeline.save_scan_graph(cold, 2, target, ['python'], digest, 1)
    assert pipeline.load_cached_graph(target, 'python', digest)[0] is not None

    # 显式持久化了不兼容构建版本的产物仍会被拒绝。
    incompatible = _complete_graph()
    incompatible['build_versions'] = {'python': pipeline._GRAPH_BUILD_VERSIONS['python'] - 1}
    pipeline.save_scan_graph(incompatible, 3, target, ['python'], digest, 1)
    cached, info = pipeline.load_cached_graph(target, 'python', digest)
    assert cached is None and info['reason'] == 'build_version_changed'
