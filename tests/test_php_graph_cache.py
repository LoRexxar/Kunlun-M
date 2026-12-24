"""仅用临时文件和独立图目录验证 PHP 缓存与采用日志。"""

import os

import django
import igraph as ig
import pytest

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings_ci')
django.setup()

from core.graph import graph_pipeline as pipeline, workspace
from core.graph.graph_io import AstGraphIO
from core.pretreatment import Pretreatment
from core.scanner import _select_cached_graph


@pytest.fixture
def build(tmp_path, monkeypatch):
    monkeypatch.setattr(workspace, 'WORKSPACE_ROOT', str(tmp_path / 'graphs'))
    for name, code in [('good', '<?php echo 42;'), ('bad', '<?php }'), ('empty', '')]:
        (tmp_path / (name + '.php')).write_text(code, encoding='utf-8')

    def cold(scan_id, *names):
        files = [('.php', {'list': [n + '.php' for n in names]})]
        digest = pipeline.scan_input_digest(str(tmp_path), files)
        graph = pipeline.build_ast_graph(files=files, language=['php'], scan_id=scan_id,
                                         target_directory=str(tmp_path), input_digest=digest)
        return graph, digest

    return cold


def test_partial_graph_is_readable_but_not_reusable(build, tmp_path, caplog):
    caplog.set_level('INFO', logger='KunlunLog')
    target = str(tmp_path)
    partial, digest = build(1, 'good', 'bad')
    assert 'good.php' in partial.vs['name']
    assert '1/2 files parsed OK' in caplog.text
    assert '100%' not in caplog.text
    graph, info = pipeline.load_cached_graph(target, 'php', digest)
    assert graph is None and info['reason'] == 'php_incomplete'
    assert info['php_incomplete_files'] == info['file_count'] == 1
    assert _select_cached_graph(graph, info, True) is None
    assert '原因=php_incomplete，PHP 未完成文件数=1' in caplog.text
    assert '已采用图缓存' not in caplog.text
    assert pipeline.load_cached_graph(target)[1]['reason'] == 'php_incomplete'
    assert AstGraphIO(workspace.get_scan_dir(1)).load().vcount() == partial.vcount()
    pipeline.save_scan_graph(ig.Graph(2), 1, target, ['python'], digest, 1)
    assert pipeline.load_cached_graph(target, 'py', digest)[1]['reason'] == 'graph_coverage_unknown'
    assert pipeline.load_cached_graph(target, 'php', digest)[0] is None
    caplog.clear()
    failed, bad_digest = build(2, 'bad')
    assert failed.vcount() == 0 and failed['php_incomplete_files'] == 1
    assert '0/1 files parsed OK' in caplog.text
    assert pipeline.load_cached_graph(target, 'php', bad_digest)[0] is None
    empty, empty_digest = build(3, 'empty')
    assert empty.vcount() == 1 and empty['php_incomplete_files'] == 0
    assert pipeline.load_cached_graph(target, 'php', empty_digest)[0] is not None


def test_cache_selection_receipt(build, tmp_path, monkeypatch, caplog):
    caplog.set_level('INFO', logger='KunlunLog')
    target = str(tmp_path)
    cold, digest = build(1, 'good')
    caplog.clear()
    graph, info = pipeline.load_cached_graph(target, ['PHP'], digest)
    assert graph.vcount() == cold.vcount()
    assert '已采用图缓存' not in caplog.text
    monkeypatch.setattr('builtins.input', lambda _: 'n')
    assert _select_cached_graph(graph, info, False) is None
    assert '原因=user_declined' in caplog.text and '来源任务' not in caplog.text
    monkeypatch.setattr('builtins.input', lambda _: 'y')
    for source, automatic in [(1, True), (2, False)]:
        assert _select_cached_graph(graph, info, automatic) is graph
        assert f'来源任务={source}，语言=php' in caplog.text
        pipeline.save_scan_graph(graph, source + 1, target, ['php'], digest, info['file_count'])
        graph, info = pipeline.load_cached_graph(target, 'php', digest)
        assert graph['php_incomplete_files'] == 0 and info['scan_id'] == source + 1
    assert caplog.text.count('已采用图缓存') == 2
    assert target not in caplog.text and 'echo 42' not in caplog.text


def test_nested_build_does_not_consume_outer_failures(build, tmp_path, monkeypatch, caplog):
    parse = pipeline._parse_source

    def parse_with_nested_build(path, language, *args):
        if path.endswith('good.php'):
            inner, digest = build(1, 'empty')
            assert inner['php_incomplete_files'] == 0
            assert pipeline.load_cached_graph(str(tmp_path), 'php', digest)[0] is not None
            assert 'parse failures' not in caplog.text
        return parse(path, language, *args)

    monkeypatch.setattr(pipeline, '_parse_source', parse_with_nested_build)
    outer, digest = build(2, 'bad', 'good')
    assert 'good.php' in outer.vs['name']
    assert outer['php_incomplete_files'] == 1
    assert '1/2 files parsed OK' in caplog.text
    assert pipeline.load_cached_graph(str(tmp_path), 'php', digest)[0] is None


def test_old_graph_requires_both_checks(build, tmp_path):
    target = str(tmp_path)
    graph, digest = build(1, 'good')
    del graph['php_incomplete_files']
    pipeline.save_scan_graph(graph, 2, target, ['php'], digest, 1)
    assert pipeline.load_cached_graph(target, 'php', digest)[1]['reason'] == 'php_coverage_unknown'
    assert pipeline.load_cached_graph(target)[1]['reason'] == 'php_coverage_unknown'
    assert AstGraphIO(workspace.get_scan_dir(2)).load().vcount() == graph.vcount()
    graph['php_output_version'] -= 1
    pipeline.save_scan_graph(graph, 3, target, ['php'], digest, 1)
    assert pipeline.load_cached_graph(target, 'php', digest)[1]['reason'] == 'php_output_version_changed'


@pytest.mark.parametrize('names, coverage, incomplete', [
    (['bad'], '0/1', 1),
    (['good', 'bad'], '1/2', 1),
    (['good', 'empty'], '2/2', 0),
])
def test_preprocessed_coverage(build, tmp_path, caplog, names, coverage, incomplete):
    caplog.set_level('INFO', logger='KunlunLog')
    files = [('.php', {'list': [n + '.php' for n in names]})]
    digest = pipeline.scan_input_digest(str(tmp_path), files)
    batch = Pretreatment()
    batch.init_pre(str(tmp_path), files)
    batch.pre_ast_all(['php'])
    pipeline.build_ast_graph(batch, scan_id=1, input_digest=digest)
    assert f'Parse coverage: {coverage} files parsed OK' in caplog.text
    cached, info = pipeline.load_cached_graph(str(tmp_path), 'php', digest)
    assert (cached is None) == bool(incomplete)
    if 'good' in names:
        assert info['php_incomplete_files'] == incomplete


def test_edge_failure_and_old_graph(build, tmp_path, monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError('建边中断')

    monkeypatch.setattr('core.graph.edge_builders.run_all', fail)
    graph, digest = build(1, 'good')
    assert graph.vcount() and graph['php_incomplete_files'] == 0
    assert graph['edges_complete'] is False
    assert AstGraphIO(workspace.get_scan_dir(1)).load().vcount() == graph.vcount()
    for scan_id in (1, 2):
        cached, info = pipeline.load_cached_graph(str(tmp_path), 'php', digest)
        assert cached is None and info['reason'] == 'edges_incomplete'
        if scan_id == 1:
            del graph['edges_complete']
            pipeline.save_scan_graph(graph, 2, str(tmp_path), ['php'], digest, 1)
