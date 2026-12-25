"""仅用手写 PHP 样本和分析替身核对回执，不保存图或访问数据库。"""
import json
import os
from types import SimpleNamespace
from unittest.mock import Mock

import django
import igraph
import pytest

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings_ci')
django.setup()

from core import scanner
from core.scan_receipts import aggregate_receipts
from core.graph import graph_pipeline as pipeline


@pytest.fixture
def run_scan(tmp_path, monkeypatch, caplog):
    caplog.set_level('INFO', logger='KunlunLog')
    for name, code in [('empty', ''), ('bad', '<?php }'), ('good', '<?php echo 42;')]:
        (tmp_path / (name + '.php')).write_text(code, encoding='utf-8')
    build = pipeline.build_ast_graph
    monkeypatch.setattr(pipeline, 'build_ast_graph',
                        lambda **kw: build(**dict(kw, db_path=None)))
    monkeypatch.setattr('rules.tamper._loader.detect_frameworks', lambda *_: [])
    rule = SimpleNamespace(status=True, language='php', svid=1)
    monkeypatch.setattr(scanner, 'Rule', Mock(return_value=Mock(
        rules=Mock(return_value={'Sample': SimpleNamespace(Sample=lambda: rule)}))))
    monkeypatch.setattr(scanner, '_get_rule_sink_names', lambda _: ['sample'])
    monkeypatch.setattr(scanner, 'ChainWriter', Mock())
    running = Mock()
    monkeypatch.setattr(scanner, 'Running', running)

    def run(*names, cached=None, trip=None, sid='sample', graph_required=True, policy=None):
        rule.match_mode = '' if graph_required else 'file-pattern'
        caplog.clear()
        running.reset_mock()
        files = [('.php', {'list': [name + '.php' for name in names]})]
        monkeypatch.setattr(pipeline, 'load_cached_graph', Mock(return_value=cached))

        class Analyzer:
            def __init__(self, *args, **kwargs):
                pass

            def find_sinks(self, **kwargs):
                if trip == 'start':
                    raise RuntimeError('分析中断')

                def read(index, key, default=None):
                    if index == trip:
                        self._pb_budget_tripped = True
                    if trip == 'error':
                        raise ValueError('private.php')
                    return 'identifier' if key == 'type' else default

                return [SimpleNamespace(get=lambda *a: read(1, *a)),
                        SimpleNamespace(get=lambda *a: read(2, *a))]

        monkeypatch.setattr('core.graph.graph_analyzer.GraphAnalyzer', Analyzer)
        ok = scanner.scan(str(tmp_path), s_sid=sid, files=files, file_count=len(names),
                            language=['php'], auto_yes=True, no_cache=cached is None,
                            input_digest='sample')
        lines = [r.getMessage() for r in caplog.records if '[COVERAGE]' in r.getMessage()]
        assert len(lines) == 1
        summary = json.loads(lines[0].split('[COVERAGE] ')[1])
        if policy is not None:
            receipt = running.return_value.data.call_args.args[0]
            assert ok and receipt['code'] == 1001
            assert summary == receipt['result']['coverage']
            assert summary['scope']['state'] == policy
            limited = policy in ('partial', 'skipped')
            assert summary['complete'] is not limited
            task = aggregate_receipts([('php', receipt, None)], len(names), 1, str(tmp_path))
            top = task['result']['coverage']
            assert task['code'] == 1001 and top['execution_complete']
            assert top['coverage_state'] == ('partial' if limited else 'complete')
            return summary
        assert ok is summary['complete']
        assert str(tmp_path) not in lines[0] and '.php' not in lines[0]
        if sid is None:
            running.assert_not_called()
        else:
            running.return_value.data.assert_called_once()
            receipt = running.return_value.data.call_args.args[0]
            task = aggregate_receipts([('php', receipt, None if ok else '失败')], len(names), 0, str(tmp_path))
            assert task['result']['coverage']['complete'] is ok
            assert task['result']['coverage']['shards'][0]['complete'] is ok
            assert task['code'] == receipt['code']
            assert receipt['result'].pop('coverage') == summary
            if 'scope_files' in receipt['result']:
                evidence = receipt['result'].pop('scope_files')
                assert len(evidence) == summary['scope']['candidate']
            assert receipt == {
                'code': 1001 if ok else 1002,
                'msg': 'scan finished' if ok else (summary['graph_issue'] or 'analysis_incomplete'),
                'result': {'vulnerabilities': [], 'decisions': [], 'language': 'php', 'framework': None,
                           'extension': 0, 'file': len(names), 'push_rules': 1,
                           'trigger_rules': 0, 'target_directory': str(tmp_path)}}
        if 'scope' in summary:
            scope = summary.pop('scope')
            if summary['analysis_state'] == 'skipped' and summary['graph'] == 'nonempty' and ok:
                assert scope.get('file_only') is True
            assert scope['selected'] == summary['applicable_files']
            assert scope['success'] + scope['failed'] == scope['selected']
        return summary
    return run


def test_graph_evidence(run_scan, monkeypatch):
    clean = run_scan('good')
    assert clean == dict(graph='nonempty', graph_source='build', cache_scan_id=None,
                         complete=True, analysis_state='finished', graph_required=True, graph_issue=None,
                         applicable_files=1, incomplete_files=0, edges_complete=True,
                         php_incomplete_files=0, pb_budget_tripped=False, analysis_warnings=[])
    assert run_scan() == dict(clean, graph='empty', analysis_state='skipped', applicable_files=0)
    assert run_scan('bad') == dict(clean, graph='empty', analysis_state='skipped', php_incomplete_files=1,
                                  incomplete_files=1, complete=False, graph_issue='parse_incomplete')
    assert run_scan('good', 'bad') == dict(clean, php_incomplete_files=1, applicable_files=2,
                                          incomplete_files=1, complete=False, graph_issue='parse_incomplete')
    rejected = (None, dict(reason='php_incomplete', php_incomplete_files=9, scan_id=5))
    assert run_scan('good', cached=rejected) == clean
    blank = run_scan('empty')
    assert blank['graph'] == 'nonempty' and blank['php_incomplete_files'] == 0
    # 替身绕过实际加载器，覆盖汇总仍须独立检查结构凭据。
    graph = igraph.Graph(directed=True)
    graph['applicable_files'] = graph['incomplete_files'] = 0
    graph['edges_complete'] = True
    graph['structure_version'] = pipeline._STRUCTURE_VERSION
    graph['structure_errors'] = []
    info = dict(scan_id=7, language='php')
    expected = dict(clean, graph='empty', analysis_state='skipped', graph_source='cache',
                    cache_scan_id=7, php_incomplete_files=None, applicable_files=0)
    assert run_scan(cached=(graph, info)) == expected

    legacy = graph.copy()
    del legacy['structure_version'], legacy['structure_errors']
    assert run_scan(cached=(legacy, info)) == dict(expected, complete=False, graph_issue='structure_unverified')
    graph['structure_errors'] = [dict(field='target', reason='out_of_range')]
    assert run_scan(cached=(graph, info)) == dict(expected, complete=False, graph_issue='structure_invalid')
    monkeypatch.setattr(pipeline, 'build_ast_graph', Mock(side_effect=ValueError('private.php')))
    failed = run_scan('good')
    assert failed['graph'] == 'unavailable' and failed['graph_issue'] == 'build_failed'
    assert failed['complete'] is False
    assert run_scan('good', graph_required=False)['complete'] is True


def test_local_analysis_evidence(run_scan):
    for index in (1, 2):
        budget = run_scan('good', trip=index)
        assert budget['pb_budget_tripped'] and budget['analysis_state'] == 'limited'
        assert not budget['complete'] and budget['graph_issue'] is None
    failed = run_scan('good', trip='start')
    assert failed['analysis_state'] == 'failed' and failed['analysis_warnings'] == ['analysis_start']
    assert not failed['complete'] and failed['graph_issue'] is None
    limited = run_scan('good', trip='error')
    assert limited['analysis_warnings'] == ['sink_analysis']
    assert not limited['complete'] and limited['graph_issue'] is None
    clean = run_scan('good', sid=None)
    assert clean['pb_budget_tripped'] is False and clean['analysis_warnings'] == []


def test_edge_failure_receipt(run_scan, monkeypatch):
    monkeypatch.setattr('core.graph.edge_builders.run_all', Mock(side_effect=RuntimeError('建边中断')))
    failed = run_scan('good')
    assert failed['graph_issue'] == 'edges_incomplete' and not failed['edges_complete']
    assert failed['incomplete_files'] == 0 and not failed['complete']


@pytest.mark.parametrize('coverage', [None, [], '损坏', {'complete': False}])
def test_partial_receipt_keeps_other_shards(coverage):
    good = dict(code=1001, result=dict(vulnerabilities=[{'id': 1}]))
    partial = dict(code=1001, result=dict(vulnerabilities=[], coverage=coverage))
    task = aggregate_receipts([('php', good, None), ('python', partial, None)], 2, 1, '示例')
    assert task['code'] == 1002 and task['result']['vulnerabilities'] == [{'id': 1}]
    assert not task['result']['coverage']['complete']
    assert [s['complete'] for s in task['result']['coverage']['shards']] == [True, False]


def test_shard_decision_order():
    old = dict(code=1001, result=dict(vulnerabilities=[{'id': '旧'}]))
    php = dict(code=1001, result=dict(vulnerabilities=[{'id': 1}, {'id': 2}],
                                      decisions=[{'code': 1}, {'code': 3}]))
    shards = [('python', old, None), ('php', php, None)]
    for order in (shards, reversed(shards)):
        result = aggregate_receipts(order, 1, 1, '示例')['result']
        assert [row['id'] for row in result['vulnerabilities']] == [1, 2, '旧']
        assert result['decisions'] == [{'code': 1}, {'code': 3}, None]
        assert 'decisions' not in result['coverage']


def test_cache_roles_in_summary(run_scan, tmp_path):
    path = tmp_path / 'books.php'
    path.write_bytes(b'<?php $book = [$key => 1, 2];')
    graph = pipeline.build_ast_graph(files=[('.php', {'list': [str(path)]})], language=['php'])
    info = dict(scan_id=73, language='php')
    summary = run_scan('good', cached=(graph, info))
    assert summary['complete'] and summary.get('semantic_unknowns') == {'dynamic_key': 1}
    next(e for e in graph.es if e['label'] == 'ast' and e['role'] == 'key')['role'] = ''
    result = run_scan('good', cached=(graph, info))
    assert not result['complete'] and result['graph_issue'] == 'structure_invalid'

def test_damaged_edge_never_reports_analysis_finished(run_scan):
    graph = igraph.Graph(2, [(0, 1)], directed=True)
    graph['applicable_files'] = 1
    graph['incomplete_files'] = graph['php_incomplete_files'] = 0
    graph['edges_complete'] = True
    summary = run_scan('good', cached=(graph, dict(scan_id=619, language='php', reason=None)))
    assert not summary['complete'] and summary['graph_issue'] == 'structure_invalid'
    assert summary['analysis_state'] == 'failed'


@pytest.mark.parametrize('required', [True, False])
@pytest.mark.parametrize('policy', ['full', 'partial', 'skipped', 'empty'])
def test_policy_scope(run_scan, tmp_path, required, policy):
    header = tmp_path / 'header.inc'
    header.write_bytes(b'<h1>Library</h1>')
    files = [('.py', {'list': [str(tmp_path / 'shelf.py')]})]
    (tmp_path / 'shelf.py').write_bytes(b'books = 2')
    if policy in ('partial', 'full'):
        files.append(('.php', {'list': [str(tmp_path / 'good.php')]}))
    if policy in ('partial', 'skipped'):
        files.append(('.inc', {'list': [str(header)]}))
    graph = pipeline.build_ast_graph(files=files, language=['php'], target_directory=str(tmp_path))
    result = run_scan('good', cached=(graph, dict(scan_id=71, language='php')),
                      graph_required=required, policy=policy)
    assert result['graph_required'] is required
