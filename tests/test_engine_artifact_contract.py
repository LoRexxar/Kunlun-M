"""S01 用独立书目程序核对读取、原生解析与任务边界。"""
import ast
import builtins
import gc
import hashlib
import inspect
import json
import os
import weakref
from collections import Counter

import django
import pytest
from ply.yacc import LRParser

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings_ci')
django.setup()

from core.graph import graph_pipeline as pipeline, workspace
from core.pretreatment import Pretreatment


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(workspace, 'WORKSPACE_ROOT', str(tmp_path / 'graphs'))


def book(root, lang, code=None):
    path = root / ('book.py' if lang == 'python' else 'book.php')
    if code is None:
        code = 'title = 17\n' if lang == 'python' else '<?php $title = 17;'
    path.write_bytes(code.encode())
    return path, [(path.suffix, {'list': [str(path)]})]


def observe(monkeypatch, path):
    calls = []
    reads = []
    original, python, php = builtins.open, ast.parse, LRParser.parse

    def opened(file, *args, **kwargs):
        if str(file) == str(path):
            reads.append(args[0] if args else 'r')
        return original(file, *args, **kwargs)

    def parse(source, *args, **kwargs):
        if isinstance(source, str) and 'title' in source:
            calls.append(source)
        return python(source, *args, **kwargs)

    def parse_php(self, source, *args, **kwargs):
        calls.append(source)
        return php(self, source, *args, **kwargs)

    monkeypatch.setattr(builtins, 'open', opened)
    monkeypatch.setattr(ast, 'parse', parse)
    monkeypatch.setattr(LRParser, 'parse', parse_php)
    return reads, calls


def prepare(root, files, lang, skip=False):
    batch = Pretreatment()
    batch.init_pre(str(root), files)
    batch.pre_ast_all([lang], is_unprecom=skip)
    return batch


def facts(g):
    return ([v.attributes() for v in g.vs],
            Counter((e.source, e.target, json.dumps(e.attributes(), sort_keys=True)) for e in g.es))


def options(root, batch):
    # 同一断言可在旧入口重放，直接核对原图、实际读取与解析次数。
    if 'parse_context' not in inspect.signature(pipeline.build_ast_graph).parameters:
        return {}
    from core.parse_context import ParseContext
    return {'parse_context': batch.parse_context if batch else ParseContext(str(root))}


@pytest.mark.parametrize('lang', ['python', 'php'])
@pytest.mark.parametrize('pre', [False, True])
def test_entry(tmp_path, monkeypatch, lang, pre):
    path, files = book(tmp_path, lang)
    reads, calls = observe(monkeypatch, path)
    batch = prepare(tmp_path, files, lang) if pre else None
    opts = options(tmp_path, batch)
    target = str(tmp_path)
    digest = pipeline.scan_input_digest(target, files, **opts)
    cold = pipeline.build_ast_graph(files=files, language=[lang], target_directory=target,
                                    scan_id=81, input_digest=digest, **opts)
    assert '17' in cold.vs['name'] and pipeline.graph_build_issue(cold) is None
    before = len(calls)
    for _ in range(2):
        hot, info = pipeline.load_cached_graph(target, lang, digest)
        assert info['scan_id'] == 81 and info['reason'] is None and len(calls) == before
        assert facts(cold) == facts(hot)
    print(lang, pre, reads, calls, '热载来源', info['scan_id'])
    assert len(calls) == 1 and len(reads) == 1
    assert facts(cold) == facts(pipeline.build_ast_graph(files=files, language=[lang],
                                                         target_directory=target))


@pytest.mark.parametrize('lang', ['python', 'php'])
def test_replace(tmp_path, lang):
    path, files = book(tmp_path, lang)
    target = str(tmp_path)
    batch = prepare(tmp_path, files, lang)
    opts = options(tmp_path, batch)
    digest = pipeline.scan_input_digest(target, files, **opts)
    path.write_bytes(path.read_bytes().replace(b'17', b'32'))
    other = pipeline.scan_input_digest(target, files)
    assert digest != other
    g = pipeline.build_ast_graph(files=files, language=[lang], target_directory=target,
                                 scan_id=82, input_digest=digest, **opts)
    cached, info = pipeline.load_cached_graph(target, lang, digest)
    print(lang, digest, other, g.vs['name'], info)
    assert '17' in g.vs['name'] and '32' not in g.vs['name']
    assert info['scan_id'] == 82 and facts(cached) == facts(g)
    assert pipeline.load_cached_graph(target, lang, other)[0] is None
    rebuilt = pipeline.build_ast_graph(files=files, language=[lang], target_directory=target,
                                       scan_id=83, input_digest=other)
    assert '32' in rebuilt.vs['name'] and '17' not in rebuilt.vs['name']


@pytest.mark.parametrize('code,skip,status,count', [
    ('<?php $title = 17;', False, 'ok', 1),
    ('<?php $title = new ($kind)(42);', False, 'ok_repaired', 2),
    ('<?php $title = ;', False, 'repair_noop', 1),
    ('<?php $title = 17;', True, 'unprecom', 0),
])
def test_policy(tmp_path, monkeypatch, code, skip, status, count):
    path, files = book(tmp_path, 'php', code)
    reads, calls = observe(monkeypatch, path)
    batch = prepare(tmp_path, files, 'php', skip)
    data = batch.pre_result[str(path)]
    print(data['parse_status'], reads, calls)
    assert data['parse_status'] == status and len(calls) == count
    if status == 'ok_repaired':
        assert calls == [code, code.replace('($kind)', '$kind')]
    g = pipeline.build_ast_graph(files=files, language=['php'], **options(tmp_path, batch))
    assert g['php_incomplete_files'] == int(status in ('ok_repaired', 'repair_noop'))
    print('组图后', reads, calls)
    assert len(calls) == (1 if skip else count)


def test_reinit(tmp_path):
    path, files = book(tmp_path, 'python')
    batch = prepare(tmp_path, files, 'python')
    tree = weakref.ref(batch.pre_result[str(path)]['ast_nodes'])
    batch.init_pre(str(tmp_path), [])
    assert not batch.pre_result
    gc.collect()
    assert tree() is None
