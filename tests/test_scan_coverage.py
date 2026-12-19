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

    def run(*names, cached=None, trip=None, sid='sample'):
        caplog.clear()
        running.reset_mock()
        files = [('.php', {'list': [name + '.php' for name in names]})]
        monkeypatch.setattr(pipeline, 'load_cached_graph', Mock(return_value=cached))

        class Analyzer:
            def __init__(self, *args, **kwargs):
                pass

            def find_sinks(self, **kwargs):
                def read(index, key, default=None):
                    if index == trip:
                        self._pb_budget_tripped = True
                    if trip == 'error':
                        raise ValueError('private.php')
                    return 'identifier' if key == 'type' else default

                return [SimpleNamespace(get=lambda *a: read(1, *a)),
                        SimpleNamespace(get=lambda *a: read(2, *a))]

        monkeypatch.setattr('core.graph.graph_analyzer.GraphAnalyzer', Analyzer)
        assert scanner.scan(str(tmp_path), s_sid=sid, files=files, file_count=len(names),
                            language=['php'], auto_yes=True, no_cache=cached is None,
                            input_digest='sample') is True
        lines = [r.getMessage() for r in caplog.records if '[COVERAGE]' in r.getMessage()]
        assert len(lines) == 1
        summary = json.loads(lines[0].split('[COVERAGE] ')[1])
        assert str(tmp_path) not in lines[0] and '.php' not in lines[0]
        if sid is None:
            running.assert_not_called()
        else:
            running.return_value.data.assert_called_once()
            receipt = running.return_value.data.call_args.args[0]
            assert receipt['result'].pop('coverage') == summary
            assert receipt == {
                'code': 1001, 'msg': 'scan finished',
                'result': {'vulnerabilities': [], 'language': 'php', 'framework': None,
                           'extension': 0, 'file': len(names), 'push_rules': 1,
                           'trigger_rules': 0, 'target_directory': str(tmp_path)}}
        return summary
    return run


def test_graph_evidence(run_scan, monkeypatch):
    clean = run_scan('good')
    assert clean == dict(graph='nonempty', graph_source='build', cache_scan_id=None,
                         php_incomplete_files=0, pb_budget_tripped=False, analysis_warnings=[])
    assert run_scan() == dict(clean, graph='empty')
    assert run_scan('bad') == dict(clean, graph='empty', php_incomplete_files=1)
    assert run_scan('good', 'bad') == dict(clean, php_incomplete_files=1)
    rejected = (None, dict(reason='php_incomplete', php_incomplete_files=9, scan_id=5))
    assert run_scan('good', cached=rejected) == clean
    blank = run_scan('empty')
    assert blank['graph'] == 'nonempty' and blank['php_incomplete_files'] == 0
    cached = (igraph.Graph(), dict(scan_id=7, language='php'))
    assert run_scan(cached=cached) == dict(clean, graph='empty', graph_source='cache',
                                           cache_scan_id=7, php_incomplete_files=None)
    monkeypatch.setattr(pipeline, 'build_ast_graph', Mock(side_effect=ValueError('private.php')))
    assert run_scan() == dict(clean, graph='unavailable', php_incomplete_files=None)


def test_local_analysis_evidence(run_scan):
    for index in (1, 2):
        assert run_scan('good', trip=index)['pb_budget_tripped'] is True
    assert run_scan('good', trip='error')['analysis_warnings'] == ['sink_analysis']
    clean = run_scan('good', sid=None)
    assert clean['pb_budget_tripped'] is False and clean['analysis_warnings'] == []
