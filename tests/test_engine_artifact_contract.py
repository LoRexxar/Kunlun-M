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
        observed = source.decode('utf8') if isinstance(source, bytes) and b'title' in source else source
        if isinstance(observed, str) and 'title' in observed:
            calls.append(observed)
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
    original = batch.parse_context.artifact(path, 'pre')
    assert original.status == status
    actual = batch.parse_context.artifact(path, 'graph')
    if status == 'ok_repaired':
        assert actual.status == 'pre_only_repair' and actual.tree() is None
    elif skip:
        assert original.tree() is None and actual.status == 'ok'
    else:
        assert original is actual
    assert len(calls) == (1 if skip else count)


def test_reinit(tmp_path):
    path, files = book(tmp_path, 'python')
    batch = prepare(tmp_path, files, 'python')
    tree = weakref.ref(batch.pre_result[str(path)]['ast_nodes'])
    batch.init_pre(str(tmp_path), [])
    assert not batch.pre_result
    gc.collect()
    assert tree() is None


def test_states(tmp_path, monkeypatch):
    cases = [
        ('plain.php', '<?php $title = 17;', 'ok', 'original'),
        ('retry.php', '<?php $title = new ($kind)(42);', 'ok_repaired', 'repaired'),
        ('bad.php', '<?php $title = ;', 'repair_noop', 'failed'),
        ('skip.php', '<?php $title = 18;', 'unprecom', 'skipped'),
    ]
    from core.parse_context import ParseContext
    with ParseContext(tmp_path) as ctx:
        for name, code, status, state in cases:
            path = tmp_path / name
            path.write_bytes(code.encode())
            art = ctx.parse(str(path), 'php', stage='pre', skip=state == 'skipped')
            print(name, art)
            assert (art.file_id, art.status) == (name, status)
            assert art.raw_digest == hashlib.sha256(code.encode()).hexdigest()
            if state == 'skipped':
                assert art.text_digest is None and art.tree() is None
            else:
                actual = code.replace('($kind)', '$kind')
                assert art.text_digest == hashlib.sha256(actual.encode()).hexdigest()
            if state == 'repaired':
                assert art.mapping == 'unknown' and art.diagnostics and art.tree()
                assert pipeline._parse_source(str(path), 'php', ctx) is None
                assert ('failed', 'pre_only_repair') in ctx.events.values()
            if state == 'failed':
                assert art.diagnostics and art.tree() is None
        assert ctx.counts('pre') == Counter(original=1, repaired=1, failed=1, skipped=1)
        path = tmp_path / 'template.inc'
        path.write_bytes(b'<p>book</p>')
        _, calls = observe(monkeypatch, path)
        g = pipeline.build_ast_graph(files=[('.inc', {'list': [str(path)]})],
                                     language=['php'], parse_context=ctx)
        assert not calls and not g['applicable_files']
        assert ctx.counts('graph') == Counter(failed=1, skipped=1)


@pytest.mark.parametrize('lang', ['python', 'php'])
def test_isolation(tmp_path, lang):
    from core.pretreatment import ast_object, pretreatment_scope
    path, files = book(tmp_path, lang)
    with pretreatment_scope() as outer:
        ast_object.init_pre(str(tmp_path), files)
        ast_object.pre_ast_all([lang])
        first = outer.parse_context
        held = weakref.ref(first.parse(str(path), lang))
        nodes = outer.pre_result[str(path)]['ast_nodes']
        if lang == 'php':
            nodes.clear()
        else:
            nodes.body.clear()
        with pytest.raises(RuntimeError, match='中止'):
            with pretreatment_scope() as inner:
                path.write_bytes(b'title =' if lang == 'python' else b'<?php }')
                ast_object.init_pre(str(tmp_path), files)
                ast_object.pre_ast_all([lang])
                failed = inner.parse_context
                assert failed.counts('pre') == {'failed': 1}
                failed_ref = weakref.ref(failed.parse(str(path), lang))
                raise RuntimeError('中止')
        gc.collect()
        assert failed.closed and failed_ref() is None and not inner.pre_result
        assert ast_object.parse_context is first and held() is not None
        with pretreatment_scope() as retry:
            path.write_bytes(b'title = 32' if lang == 'python' else b'<?php $title = 32;')
            retry.init_pre(str(tmp_path), files)
            retry.pre_ast_all([lang])
            assert retry.parse_context.counts('pre') == {'original': 1}
            ref = weakref.ref(retry.parse_context.parse(str(path), lang))
            graph = pipeline.build_ast_graph(retry)
            assert '32' in graph.vs['name'] and '17' not in graph.vs['name']
        assert ref() is None
        original = pipeline.build_ast_graph(outer)
        assert '17' in original.vs['name'] and '32' not in original.vs['name']
    gc.collect()
    assert first.closed and held() is None and not outer.pre_result


def test_config(tmp_path, monkeypatch):
    from dataclasses import replace
    from core.parse_context import ParseContext, default_config
    path, _ = book(tmp_path, 'python', 'title = (n := 17)')
    reads, calls = observe(monkeypatch, path)
    current = default_config('python')
    older = replace(current, feature_version=7)
    with ParseContext(tmp_path) as ctx:
        first = ctx.parse(str(path), 'python')
        assert first.status == 'ok'
        other = ctx.parse(str(path), 'python', config=older)
        assert other.status == 'syntax_error'
        assert ('failed', 'configuration_changed') in ctx.events.values()
        assert ctx.parse(str(path), 'python') is first
        assert ctx.parse(str(path), 'python', config=older) is other
        for field in ('dialect', 'parser', 'options'):
            with pytest.raises(ValueError, match='不兼容'):
                ctx.parse(str(path), 'python', config=replace(current, **{field: 'other'}))
        assert len(reads) == 1 and len(calls) == 2
        with ParseContext(tmp_path) as parallel:
            path.write_bytes(b'title = 32')
            newer = parallel.parse(str(path), 'python', config=older)
            assert newer.status == 'ok' and newer.raw_digest != other.raw_digest
            assert newer.tree().body[0].value.value == 32
            assert ctx.parse(str(path), 'python', config=older) is other
            assert ctx.parse(str(path), 'python') is first
            assert len(reads) == 2 and len(calls) == 3
        print(first.config, other.config, other.diagnostics)


@pytest.mark.parametrize('lang', ['python', 'php'])
def test_external_stale_digest(tmp_path, lang, caplog):
    path, files = book(tmp_path, lang)
    target = str(tmp_path)
    old = pipeline.scan_input_digest(target, files)
    path.write_bytes(path.read_bytes().replace(b'17', b'32'))
    g = pipeline.build_ast_graph(files=files, language=[lang], target_directory=target,
                                 scan_id=84, input_digest=old)
    assert '32' in g.vs['name']
    assert '拒绝发布' in caplog.text
    assert pipeline.load_cached_graph(target, lang, old)[0] is None


@pytest.mark.parametrize('lang', ['python', 'php'])
def test_new_digest_cannot_publish_old_graph(tmp_path, lang, caplog):
    path, files = book(tmp_path, lang)
    batch = prepare(tmp_path, files, lang)
    path.write_bytes(path.read_bytes().replace(b'17', b'32'))
    target = str(tmp_path)
    new = pipeline.scan_input_digest(target, files)
    g = pipeline.build_ast_graph(batch, scan_id=85, input_digest=new)
    assert '17' in g.vs['name'] and '32' not in g.vs['name']
    assert '拒绝发布' in caplog.text
    assert pipeline.load_cached_graph(target, lang, new)[0] is None


def test_abort_during_pre(tmp_path, monkeypatch):
    from core import pretreatment
    path, files = book(tmp_path, 'php')
    batch = Pretreatment()
    batch.init_pre(str(tmp_path), files)
    ctx = batch.parse_context
    source = weakref.ref(ctx.snapshot(str(path)))

    def interrupt():
        raise RuntimeError('中止')

    with monkeypatch.context() as patch:
        patch.setattr(pretreatment, 'make_parser', interrupt)
        with pytest.raises(RuntimeError, match='中止'):
            batch.pre_ast_all(['php'])
    gc.collect()
    assert ctx.closed and source() is None and not batch.pre_result
    batch.init_pre(str(tmp_path), files)
    batch.pre_ast_all(['php'])
    assert batch.parse_context.counts('pre') == {'original': 1}


@pytest.mark.parametrize('lang', ['python', 'php'])
def test_relative_identity(tmp_path, monkeypatch, lang):
    root = tmp_path / 'shelf'
    root.mkdir()
    path, _ = book(root, lang)
    monkeypatch.chdir(tmp_path)
    files = [(path.suffix, {'list': [path.name]})]
    batch = prepare(root, files, lang)
    assert os.getcwd() == str(tmp_path)
    assert list(batch.pre_result) == [str(path)]
    path.write_bytes(path.read_bytes().replace(b'17', b'32'))
    ctx = batch.parse_context
    before = pipeline.scan_input_digest(str(root), files, ctx)
    assert before != pipeline.scan_input_digest(str(root), files)
    g = pipeline.build_ast_graph(files=files, language=[lang], target_directory=str(root),
                                 parse_context=ctx, scan_id=86, input_digest=before)
    assert '17' in g.vs['name'] and '32' not in g.vs['name']
    assert ctx.artifact(path, 'graph') is ctx.artifact(path, 'pre')


def hot_twice(target, lang, digest, task, graph):
    for _ in range(2):
        cached, info = pipeline.load_cached_graph(target, lang, digest)
        assert info['reason'] is None and info['scan_id'] == task
        assert facts(cached) == facts(graph)
    print('热载两次', lang, task, digest)


@pytest.mark.parametrize('lang', ['python', 'php'])
@pytest.mark.parametrize('length', [640, 780, 950])
@pytest.mark.parametrize('pre', [False, True])
def test_deep_delivery(tmp_path, monkeypatch, lang, length, pre):
    from core.parse_context import ParseContext
    prefix = 'title = ' if lang == 'python' else '<?php $title = '
    code = prefix + '+'.join(['1'] * length) + ';'
    other = prefix + '47;'
    path, files = book(tmp_path, lang, code)
    second = path.with_name('second' + path.suffix)
    second.write_bytes(other.encode())
    files[0][1]['list'].append(str(second))
    target = str(tmp_path)
    reads, calls = observe(monkeypatch, path)
    batch = prepare(tmp_path, files, lang) if pre else None
    with batch.parse_context if batch else ParseContext(target) as ctx:
        if pre:
            assert list(batch.pre_result) == [str(path), str(second)]
            nodes = batch.pre_result[str(path)]['ast_nodes']
            (nodes.body if lang == 'python' else nodes).clear()
        g = pipeline.build_ast_graph(files=files, language=[lang], target_directory=target,
                                     parse_context=ctx, scan_id=901)
        expected = 2 * length + 2 if lang == 'python' else 1003
        print(lang, length, pre, g.vcount(), pipeline.graph_build_issue(g), ctx.counts('graph'))
        assert g.vcount() == expected + 4 and '47' in g.vs['name']
        assert g['applicable_files'] == 2 and not g['structure_errors']
        assert pipeline.graph_build_issue(g) is None
        art = ctx.artifact(path, 'graph')
        a, b = art.tree(), art.tree()
        left, right = (a.body, b.body) if lang == 'python' else (a, b)
        assert left is not right and left[0] is not right[0]
        assert left[0].lineno == right[0].lineno == 1
        left[0].lineno = 9
        assert right[0].lineno == 1
        if lang == 'python':
            assert right[0].value.op is right[0].value.left.op
            assert left[0].value.op is not right[0].value.op
        hot_twice(target, lang, pipeline.scan_input_digest(target, files, ctx), 901, g)
        assert calls == [code, other] and reads == ['rb']


@pytest.mark.parametrize('lang', ['python', 'php'])
@pytest.mark.parametrize('supplied', [False, True])
@pytest.mark.parametrize('large', [True, False])
def test_admission_snapshot(tmp_path, monkeypatch, lang, supplied, large):
    from core.parse_context import ParseContext
    prefix = 'title = ' if lang == 'python' else '<?php $title = '
    small = prefix + '31;'
    path, files = book(tmp_path, lang, small + (' ' * (512 * 1024) if large else ''))
    second = path.with_name('second' + path.suffix)
    second.write_bytes((prefix + '47;').encode())
    files[0][1]['list'].append(str(second))
    target = str(tmp_path)
    before = pipeline.scan_input_digest(target, files)
    with ParseContext(target) as ctx, monkeypatch.context() as patch:
        reads, _ = observe(patch, path)
        record = ctx.record

        def shrink(stage, name, state, reason=None, artifact=None):
            result = record(stage, name, state, reason, artifact)
            if reason == 'oversize' and str(path) == name:
                path.write_bytes(small.encode())
            return result

        patch.setattr(ctx, 'record', shrink)
        digest = pipeline.scan_input_digest(target, files, ctx) if supplied else None
        g = pipeline.build_ast_graph(files=files, language=[lang], target_directory=target,
                                     parse_context=ctx, scan_id=902, input_digest=digest)
        assert '47' in g.vs['name'] and ('31' in g.vs['name']) != large
        assert ctx.counts('graph')['skipped'] == int(large)
        fixed = pipeline.scan_input_digest(target, files, ctx)
    after = pipeline.scan_input_digest(target, files)
    assert (before != after) == large
    hit, info = pipeline.load_cached_graph(target, lang, after)
    print(lang, supplied, large, reads, before, fixed, after, info, g.vs['name'])
    if large:
        assert hit is None and info['reason'] == 'scope_or_inputs_changed'
    assert fixed == before and len(reads) == int(not large)
    hot_twice(target, lang, before, 902, g)
    fresh = pipeline.build_ast_graph(files=files, language=[lang], target_directory=target, scan_id=903)
    assert '31' in fresh.vs['name'] and '47' in fresh.vs['name']
    hot_twice(target, lang, after, 903, fresh)


@pytest.mark.parametrize('lang', ['python', 'php'])
def test_relative_retarget(tmp_path, lang, monkeypatch):
    from core import parse_context
    from tools.input_manifest import freeze

    prefix = 'title = ' if lang == 'python' else '<?php $title = '
    parent, _ = book(tmp_path, lang, prefix + '67;')
    root = tmp_path / 'shelf'
    root.mkdir()
    local = root / parent.name
    assert not local.exists()
    good = root / ('other' + parent.suffix)
    good.write_text(prefix + '41;')
    target = str(root)
    files = [(parent.suffix, {'list': [parent.name, good.name]})]
    reads = Counter()

    def trace(path, *args, **kwargs):
        reads[str(path)] += 1
        return open(path, *args, **kwargs)

    monkeypatch.setattr(parse_context, 'open', trace, raising=False)
    old = prepare(root, files, lang)
    assert old.pre_result[str(local)]['parse_status'] == 'read_error'
    assert old.pre_result[str(local)]['ast_nodes'] == []
    local.write_text(prefix + '91;')
    after = pipeline.scan_input_digest(target, files)
    assert after
    for task in (904, 905):
        batch = old if task == 904 else prepare(root, files, lang)
        with batch.parse_context as ctx:
            doc = freeze(ctx, files, 1, task, '当次', [lang])
            actual = pipeline.scan_input_digest(target, files, ctx)
            g = pipeline.build_ast_graph(files=files, language=[lang], target_directory=target,
                                         parse_context=ctx, scan_id=task, input_digest=actual)
            reasons = {r['path']:r['reason'] for r in doc['files'].values()}
            assert reasons == {local.name:'unreadable' if task == 904 else None, good.name:None}
            assert ctx.artifact(good, 'pre') is ctx.artifact(good, 'graph') is not None
            values = sorted(v['name'] for v in g.vs if v['label']=='const')
            assert reads[str(parent)] == 0
            if task == 904:
                assert reads[str(local)] == 2  # 旧任务一次，独立计算恢复后的摘要一次
                assert actual is None and pipeline.graph_build_issue(g) == 'parse_incomplete'
                assert values == ['41']
                assert pipeline.load_cached_graph(target, lang, after)[0] is None
            else:
                assert actual == after and not pipeline.graph_build_issue(g)
                assert values == ['41', '91']
                assert ctx.artifact(local, 'pre') is ctx.artifact(local, 'graph') is not None
                hot_twice(target, lang, after, task, g)


@pytest.mark.parametrize('lang', ['python', 'php'])
def test_relative_in_root_replace(tmp_path, lang):
    prefix = 'title = ' if lang == 'python' else '<?php $title = '
    root = tmp_path / 'shelf'
    root.mkdir()
    local, _ = book(root, lang, prefix + '67;')
    target = str(root)
    files = [(local.suffix, {'list': [local.name]})]
    before = pipeline.scan_input_digest(target, files)
    old = prepare(root, files, lang)
    assert list(old.pre_result) == [str(local)]
    local.write_bytes((prefix + '91;').encode())
    after = pipeline.scan_input_digest(target, files)
    assert before != after
    for batch, path, value, expected, task in [(old, local, '67', before, 904),
                                               (prepare(root, files, lang), local, '91', after, 905)]:
        with batch.parse_context as ctx:
            actual = pipeline.scan_input_digest(target, files, ctx)
            g = pipeline.build_ast_graph(files=files, language=[lang], target_directory=target,
                                         parse_context=ctx, scan_id=task, input_digest=actual)
            print(lang, task, actual, list(batch.pre_result), g.vs['name'], ctx.events)
            assert actual == expected and list(batch.pre_result) == [str(path)]
            assert value in g.vs['name'] and ({'67', '91'} - {value}).isdisjoint(g.vs['name'])
            assert ctx.artifact(path, 'pre') is ctx.artifact(path, 'graph')
            hot_twice(target, lang, expected, task, g)
            if task == 904:
                assert pipeline.load_cached_graph(target, lang, after)[0] is None


@pytest.mark.parametrize('lang', ['python', 'php'])
def test_delivery_error(tmp_path, monkeypatch, lang):
    from core.parse_context import ParseArtifact, ParseContext
    path, files = book(tmp_path, lang)

    def broken(self):
        raise TypeError('交付失败')

    monkeypatch.setattr(ParseArtifact, 'tree', broken)
    batch = prepare(tmp_path, files, lang)
    assert batch.pre_result[str(path)]['parse_status'] == 'delivery_failed'
    assert batch.parse_context.artifact(path, 'pre').status == 'ok'
    with ParseContext(tmp_path) as ctx:
        g = pipeline.build_ast_graph(files=files, language=[lang], parse_context=ctx)
        assert ctx.artifact(path, 'graph').status == 'ok'
        assert ctx.counts('graph') == {'delivery_failed': 1}
        assert pipeline.graph_build_issue(g) == 'delivery_failed'


@pytest.mark.parametrize('lang', ['python', 'php'])
def test_growth_during_admission(tmp_path, monkeypatch, lang):
    from core.parse_context import ParseContext
    path, files = book(tmp_path, lang)
    original = os.path.getsize

    def grow(name):
        size = original(name)
        if str(name) == str(path) and size < 512 * 1024:
            path.write_bytes(path.read_bytes() + b' ' * (512 * 1024))
        return size

    with ParseContext(tmp_path) as ctx:
        monkeypatch.setattr(os.path, 'getsize', grow)
        g = pipeline.build_ast_graph(files=files, language=[lang], parse_context=ctx)
        assert original(path) > 512 * 1024
        assert g['applicable_files'] == 0 and ctx.counts('graph') == {'skipped': 1}
        assert pipeline.scan_input_digest(str(tmp_path), files, ctx) == pipeline.scan_input_digest(str(tmp_path), files)


@pytest.mark.parametrize('single', [False, True, 'relative'])
def test_digest_path_work(tmp_path, monkeypatch, single):
    from core.parse_context import ParseContext
    path, files = book(tmp_path, 'python')
    if not single:
        for name in ('chapter.py', 'shelf.py'):
            other = tmp_path / name
            other.write_bytes(path.read_bytes())
            files[0][1]['list'].append(str(other))
    paths = files[0][1]['list']
    target = str(path if single else tmp_path)
    if single == 'relative':
        files = [('.py', {'list': [path.name]})]
    expected = pipeline.scan_input_digest(target, files)
    calls = Counter()
    def trace(fn, key):
        def count(*args, **kwargs):
            if str(args[0]) == target or str(args[0]) in paths:
                calls[key] += 1
            return fn(*args, **kwargs)
        return count
    monkeypatch.setattr(os.path, 'isfile', trace(os.path.isfile, 'target'))
    monkeypatch.setattr(os.path, 'relpath', trace(os.path.relpath, 'relative'))
    monkeypatch.setattr(os.path, 'getsize', trace(os.path.getsize, 'size'))
    monkeypatch.setattr(builtins, 'open', trace(builtins.open, 'open'))
    with ParseContext(target) as ctx:
        for _ in range(2):
            assert pipeline.scan_input_digest(target, files, ctx) == expected
        print('摘要路径', target, calls)
        assert calls['open'] == calls['size'] == len(paths)
        assert calls['target'] <= 1 and calls['relative'] == 0
        assert ctx.snapshot(path).file_id == ctx.parse(str(path), 'python').file_id == path.name
        assert calls['relative'] == 1


@pytest.mark.parametrize('batch', [False, True])
def test_reserved_boundary(tmp_path, batch):
    from core.parse_context import ParseContext

    root = tmp_path / 'books'
    root.mkdir()
    reserved = root / '.kunlun-derived'
    reserved.mkdir()
    with ParseContext(str(root)) as ctx:
        for directory in (root / '.kunlun-derived-copy', root / 'normal' / reserved.name):
            directory.mkdir(parents=True)
            names = [directory / name for name in ('a.py', 'b.py')]
            for name in names:
                name.write_bytes(b'pages=7')
            if batch:
                assert ctx.canonical_many(ctx.target, names) == set(map(str, names))
            for name in names:
                assert ctx.snapshot(name).raw == b'pages=7'
        for path in (reserved, reserved/'private.py', reserved/'inner'/'a.py',
                     tmp_path/'books-other'/'private.py'):
            reason = 'unregistered_derived' if reserved in (path, *path.parents) else 'outside_root'
            with pytest.raises(ValueError, match=reason):
                if batch:
                    ctx.canonical_many(ctx.target, [path, path.with_name('other.py')])
                else:
                    ctx.canonical(ctx.target, path)
        if os.name == 'nt':
            with pytest.raises(ValueError, match='unregistered_derived'):
                ctx.canonical(ctx.target, root/'.KUNLUN-DERIVED'/'private.py')
            drive = 'Z:' if root.drive.upper() != 'Z:' else 'Y:'
            with pytest.raises(ValueError, match='outside_root'):
                ctx._check('跨盘', drive + os.sep + 'private.py')
        source = root/'.kunlun-derived-copy'/'a.py'
        unit = ctx.derive(str(source), 'test', 'local', [], 'chapter.py', b'pages=9')
        assert ctx.snapshot(unit).raw == b'pages=9'


def test_relative_target_cwd(tmp_path, monkeypatch):
    from core.parse_context import ParseContext
    for name, number in [('one', 31), ('two', 47)]:
        folder = tmp_path / name / 'books'
        folder.mkdir(parents=True)
        book(folder, 'python', f'title = {number}')
    files = [('.py', {'list': ['book.py']})]
    monkeypatch.chdir(tmp_path / 'one')
    first = pipeline.scan_input_digest('books', files)
    with ParseContext('books') as ctx:
        name = ctx.resolve('books', 'book.py')
        monkeypatch.chdir(tmp_path / 'two')
        assert pipeline.scan_input_digest('books', files, ctx) == first
        assert ctx.snapshot(name).text == 'title = 31'
        assert ctx.parse(name, 'python').file_id == 'book.py'
    with ParseContext('books') as other:
        assert pipeline.scan_input_digest('books', files, other) != first
        assert other.snapshot(other.resolve('books', 'book.py')).text == 'title = 47'


@pytest.mark.parametrize('lang', ['python', 'php'])
def test_denied_source(tmp_path, monkeypatch, lang):
    from core import parse_context

    path, files = book(tmp_path, lang)
    good = tmp_path / ('other' + path.suffix)
    good.write_bytes(path.read_bytes())
    files[0][1]['list'].extend([str(path), str(good)])
    calls = []

    def denied(name, *args, **kwargs):
        if name == str(path):
            calls.append(name)
            raise PermissionError(13, '拒绝读取', name)
        return open(name, *args, **kwargs)

    monkeypatch.setattr(parse_context, 'open', denied, raising=False)
    batch = prepare(tmp_path, files, lang)
    with batch.parse_context as ctx:
        assert ctx.events['pre', os.path.normcase(str(path))] == ('failed', 'PermissionError')
        assert ctx.counts('pre') == {'failed':1, 'original':1}
        assert batch.pre_result[str(path)] == dict(language=lang, ast_nodes=[], parse_status='read_error')
        graph = pipeline.build_ast_graph(files=files, language=[lang], target_directory=str(tmp_path),
                                         parse_context=ctx)
        assert pipeline.graph_build_issue(graph) == 'parse_incomplete'
        assert graph['scope_evidence']['files'][str(path)]['reason'] == 'read_error'
        assert [v['name'] for v in graph.vs if v['label']=='const'] == ['17']
        assert calls == [str(path)]


@pytest.mark.parametrize('lang', ['python', 'php'])
def test_parser_io_propagates(tmp_path, monkeypatch, lang):
    from core.parse_context import ParseContext

    def fail(*args, **kwargs):
        raise OSError('解析器内部故障')

    _, files = book(tmp_path, lang)
    monkeypatch.setattr(ParseContext, '_attempt', fail)
    with pytest.raises(OSError, match='解析器内部故障'):
        prepare(tmp_path, files, lang)


def test_missing_snapshot_stays_failed(tmp_path):
    from core.parse_context import ParseContext
    path = tmp_path / 'book.py'
    files = [('.py', {'list': [str(path)]})]
    with ParseContext(tmp_path) as ctx:
        assert pipeline.scan_input_digest(str(tmp_path), files, ctx) is None
        book(tmp_path, 'python')
        assert pipeline.scan_input_digest(str(tmp_path), files, ctx) is None
    with ParseContext(tmp_path) as ctx:
        assert pipeline.scan_input_digest(str(tmp_path), files, ctx)
