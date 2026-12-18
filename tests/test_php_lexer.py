"""仅用临时 PHP 片段验证解析状态隔离。"""

import os

import django
import pytest
from phply.phplex import lexer
from phply.phpparse import make_parser

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings')
django.setup()

from core import pretreatment
from core.core_engine.php.summary_generator import generate_file_summaries
from core.graph import graph_pipeline


def _parse(directory, sources, skip=False):
    paths = []
    for name, code in sources.items():
        path = directory / (name + '.php')
        path.write_text(code, encoding='utf-8')
        paths.append(str(path))
    batch = pretreatment.Pretreatment()
    batch.init_pre(str(directory), [('.php', {'list': paths})])
    batch.pre_ast_all(['php'], is_unprecom=skip)
    assert list(batch.pre_result) == paths
    return {
        name: (result['parse_status'], [n.generic(with_lineno=True) for n in result['ast_nodes']])
        for name, result in zip(sources, batch.pre_result.values())
    }


def test_php_batch_matches_individual_parses(tmp_path):
    sources = {
        'before': '<?php\nfunction hello() {\n return 1;\n}',
        'close': '<?php }',
        'paren': '<?php )',
        'open': '<?php function unfinished() {',
        'string': '<?php echo "hello',
        'repair': '<?php echo ; }',
        'retry': '<?php ($f)(); if (true) {',
        'empty': '',
        'after': '<?php\n\nif (true) { echo 2; }',
    }
    expected = {k: _parse(tmp_path, {k: v})[k] for k, v in sources.items()}
    for name in ('before', 'after'):
        nodes = make_parser().parse(sources[name], lexer=lexer.clone(), tracking=True)
        assert expected[name] == ('ok', [n.generic(with_lineno=True) for n in nodes])
    assert expected['after'][1][0][1]['lineno'] == 3
    assert expected['empty'] == ('ok', [])
    assert expected['close'] == ('lexer_underflow', [])
    assert expected['paren'] == expected['open'] == expected['string'] == ('repair_noop', [])
    assert expected['repair'] == ('repair_failed', [])
    assert expected['retry'] == ('syntax_error_after_repair', [])
    assert _parse(tmp_path, sources) == expected
    assert _parse(tmp_path, dict(reversed(sources.items()))) == expected
    assert _parse(tmp_path, {'close': '<?php }'}, skip=True) == {'close': ('unprecom', [])}


def test_php_parse_stacks_are_private(tmp_path, monkeypatch):
    original = lexer.lexer.lexstatestack
    snapshot = original.copy()
    stacks = []
    factory = pretreatment.new_php_lexer

    def record_stack():
        stream = factory()
        stacks.append(stream.lexer.lexstatestack)
        return stream

    monkeypatch.setattr(pretreatment, 'new_php_lexer', record_stack)
    _parse(tmp_path, {'retry': '<?php ($f)(); if (true) {'})
    assert len(stacks) == len({id(s) for s in stacks}) == 3
    assert all(s is not original for s in stacks)
    monkeypatch.setattr(graph_pipeline, '_PARSE_FAILURE_COUNTS', {})
    path = str(tmp_path / 'retry.php')
    assert graph_pipeline._parse_source(path, 'php') is None
    assert graph_pipeline._PARSE_FAILURE_COUNTS == {'php': 1}
    assert original == snapshot
    generate_file_summaries(path, '<?php function unfinished() {')
    assert original == snapshot


def test_unrelated_index_error_propagates(tmp_path, monkeypatch):
    def broken_parser():
        raise IndexError('pop from empty list')

    monkeypatch.setattr(pretreatment, 'make_parser', broken_parser)
    with pytest.raises(IndexError, match='pop from empty list'):
        _parse(tmp_path, {'normal': '<?php echo 1;'})
