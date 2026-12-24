"""合并后二审。仅使用独立临时目录与手写书目程序。"""
import ast
import hashlib
import json
import os
from collections import Counter
from unittest.mock import patch

import django
import pytest

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings_ci')
django.setup()

from core.graph import graph_pipeline as pipeline, semantic_view as view, workspace
from core.graph.graph_io import AstGraphIO
from core.graph.normalizers.python.declarations import bind_call
from core.parse_context import ParseContext
from core.pretreatment import Pretreatment


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(workspace, 'WORKSPACE_ROOT', str(tmp_path / 'cache'))


def facts(g):
    return ([v.attributes() for v in g.vs],
            Counter((e.source, e.target, json.dumps(e.attributes(), sort_keys=True)) for e in g.es))


def build(root, code, lang='python', pre=False, bad=False):
    file = root / ('book.py' if lang == 'python' else 'book.php')
    file.write_bytes(code if isinstance(code, bytes) else code.encode())
    paths = [str(file)]
    if bad:
        other = root / 'other.py'
        other.write_text('price=39')
        paths.append(str(other))
    files = [(file.suffix, {'list': paths})]
    target = str(root)
    if pre:
        batch = Pretreatment()
        batch.init_pre(target, files)
        batch.pre_ast_all([lang])
        ctx = batch.parse_context
    else:
        ctx = ParseContext(target)
    with ctx, patch.object(pipeline, '_parse_source', wraps=pipeline._parse_source) as parse:
        digest = pipeline.scan_input_digest(target, files, ctx)
        g = pipeline.build_ast_graph(files=files, language=[lang], target_directory=target,
                                     input_digest=digest, scan_id=1681, parse_context=ctx)
        artifact = ctx.artifact(file, 'graph')
        assert artifact is not None
        if pre:
            assert ctx.artifact(file, 'pre') is artifact
        assert parse.call_count == len(paths)
        for _ in range(2):
            hot, info = pipeline.load_cached_graph(target, lang, digest)
            print(lang, info.get('scan_id'), info.get('reason'), parse.call_count, artifact.status)
            assert parse.call_count == len(paths)
            if bad:
                assert hot is None and pipeline.graph_build_issue(g) == 'parse_incomplete'
                assert '39' in g.vs['name'] and g['incomplete_files'] == 1
            else:
                assert info['scan_id'] == 1681 and not info['reason']
                assert facts(hot) == facts(g)
    assert ctx.closed
    return g, artifact, digest


@pytest.mark.parametrize('pre', [True, False])
@pytest.mark.parametrize('data', [
    "title='café'".encode(), "title='café'".encode('utf-8-sig'),
    b"# coding: latin-1\ntitle='caf\xe9'", b"title='caf\xe9'", b"title='leaf'\r\n",
    b"# coding: latin-1\ntitle='caf\xc3\xa9'", b"\xef\xbb\xbf# coding: latin-1\ntitle=1",
    b"# coding: does-not-exist\ntitle=1", "# coding: cp1252\ntitle='€'".encode('cp1252')])
def test_bytes(tmp_path, data, pre):
    try:
        expected = ast.parse(data)
    except SyntaxError:
        expected = None
    g, art, _ = build(tmp_path, data, pre=pre, bad=expected is None)
    assert art.raw_digest == hashlib.sha256(data).hexdigest()
    if expected is None:
        assert art.status == 'decode_error' and art.mapping == 'unknown' and art.diagnostics
    else:
        assert ast.dump(art.tree(), include_attributes=True) == ast.dump(expected, include_attributes=True)
        assert repr(expected.body[0].value.value) in g.vs['name']
        assert art.mapping == ('exact' if art.raw_digest == art.text_digest else 'unknown')


def bindings(g):
    fn = g.vs.find(label='function', name='show')
    params = view.python_parameters(g, fn.index)
    calls = sorted(g.vs.select(label='operator', name='show'), key=lambda v: int(v['lineno']))
    rows = []
    for call in calls:
        status, mapping = bind_call(g, call.index, list(params.ids))
        rows.append((status, {i: g.vs[v]['name'] for i, v in mapping.items()}))
    edges = [(g.vs[e.source]['name'], g.vs[e.target]['name']) for e in g.es
             if e['label'] == 'dfg' and e.target in params.ids]
    print(fn['method_kind'], rows, edges)
    return fn['method_kind'], rows, edges


@pytest.mark.parametrize('access', ['Book', 'Book()'])
@pytest.mark.parametrize('imports,decorator,kind', [
    ('', 'staticmethod', 'staticmethod'), ('', 'classmethod', 'classmethod'),
    ('from builtins import staticmethod as fixed', 'fixed', 'staticmethod'),
    ('import builtins', 'builtins.staticmethod', 'staticmethod'),
    ('import builtins as b', 'b.classmethod', 'classmethod'),
    ('from builtins import classmethod as pick', 'pick', 'classmethod'),
    ('def staticmethod(f): return f', 'staticmethod', 'unknown'),
    ('from builtins import staticmethod as fixed\nfixed = wrap', 'fixed', 'unknown'),
    ('import builtins as b\nb = obj', 'b.classmethod', 'unknown'),
    ('', 'wrap\n @staticmethod', 'unknown'), ('', 'custom', 'unknown')])
def test_decorators(tmp_path, access, imports, decorator, kind):
    params = 'cls,title=4' if kind == 'classmethod' else 'title,qty=4'
    g, _, _ = build(tmp_path, f'{imports}\nclass Book:\n @{decorator}\n def show({params}): return title\n'
                              f'{access}.show(23)')
    actual, rows, edges = bindings(g)
    assert actual == kind
    if kind == 'unknown':
        assert rows == [('unknown', {})] and not edges
    else:
        assert rows == [('bound', {0: 'title'})] and edges == [('23', 'title')]


BOOK = 'class Book:\n def show(self,title=5): return title\nR=Book\n'


@pytest.mark.parametrize('expr', [
    '[R.show(31) for R in [Book()]]', '{R.show(31) for R in (Book(),)}',
    '{n:R.show(31) for n in [1] for R in [Book()]}',
    'tuple(R.show(31) for R in [Book()])',
    '[[R.show(31) for R in [Book()]] for R in [Book]]',
    '[R.show(31) for R in [R()] if R.show(32)]'])
def test_scope(tmp_path, expr):
    g, _, _ = build(tmp_path, BOOK + f'xs={expr}\nR.show(Book(),41)')
    kind, rows, edges = bindings(g)
    assert kind == 'instance' and rows[-1] == ('bound', {0: 'self', 1: 'title'})
    assert rows[:-1] and all(row == ('bound', {0: 'title'}) for row in rows[:-1])
    assert ('31', 'title') in edges and ('41', 'title') in edges and ('31', 'self') not in edges
    if '32' in expr:
        assert ('32', 'title') in edges


@pytest.mark.parametrize('body', [
    'def take():\n global R\n R=Book()\ntake()\nR.show(31)',
    'def outer():\n R=Book\n def take():\n  nonlocal R\n  R=Book()\n take()\n R.show(31)\nouter()',
    'flag and (R:=Book())\nR.show(31)'])
def test_rebound(tmp_path, body):
    g, _, _ = build(tmp_path, BOOK + body)
    _, rows, edges = bindings(g)
    assert rows == [('unknown', {})] and not edges
    assert g.vs.find(label='operator', name='show')['receiver_kind'] == 'unknown'


@pytest.mark.parametrize('first,second,keys', [
    (r'"r\u{65}d"', '"red"', ['red', 'red']), (r'"a\142"', '"ab"', ['ab', 'ab']),
    (r'"a\x62"', '"ab"', ['ab', 'ab']), (r"'a\142'", '"ab"', [r'a\142', 'ab']),
    (r'"a\\142"', '"ab"', [r'a\142', 'ab']), (r"'can\'t'", '"can\'t"', ["can't", "can't"]),
    (r'"\u{4e66}"', '"书"', ['书', '书']), ('"read"', '"red"', ['read', 'red'])])
def test_keys(tmp_path, first, second, keys):
    code = f'<?php $row=["shelf"=>[{first}=>3,{second}=>9]];'
    g, _, _ = build(tmp_path, code, 'php')
    outer = view.php_array(g, g.vs.find(raw_type='Array').index)
    arr = view.php_array(g, outer.items[0].value_id)
    print(first, [(v.key, v.value) for v in arr.items], arr.final)
    assert arr.exact and [(v.key, v.value) for v in arr.items] == list(zip(keys, [3, 9]))
    assert dict(arr.final) == dict(zip(keys, [i.value_id for i in arr.items]))
    assert g.vs[arr.final[keys[-1]]]['name'] == '9'


@pytest.mark.parametrize('lang', ['python', 'php'])
@pytest.mark.parametrize('reverse', [False, True])
def test_identity(tmp_path, lang, reverse):
    ext, text = ('.py', 'def page(n): return n\npage(12)') if lang == 'python' else (
        '.php', "<?php $names=['red'=>11,'blue'=>22];")
    a, b = [tmp_path / (name + ext) for name in ('book', 'shelf')]
    a.write_text(text)
    b.write_text(text)
    target = str(tmp_path)
    def groups(*rows):
        return [(ext, {'list': list(row)}) for row in rows]
    def check(sets, count):
        before = None
        for task, files in enumerate(reversed(sets) if reverse else sets, 1690):
            with ParseContext(target) as ctx:
                digest = pipeline.scan_input_digest(target, files, ctx)
                if before:
                    assert digest == before[0]
                    hot, info = pipeline.load_cached_graph(target, lang, digest)
                    assert info['scan_id'] == task - 1 and info['file_count'] == count
                    assert facts(hot) == before[1]
                g = pipeline.build_ast_graph(files=files, language=[lang], target_directory=target,
                                             parse_context=ctx, scan_id=task, input_digest=digest)
                print(lang, count, digest, g.vcount(), g.ecount(), g['applicable_files'])
                assert g['applicable_files'] == count and not pipeline.graph_build_issue(g)
                if before:
                    assert facts(g) == before[1]
                before = digest, facts(g)
        return digest
    one = check([groups([str(a)]), groups([str(a), str(a)]),
                 groups([a.name], [str(tmp_path / 'sub' / '..' / a.name)])], 1)
    two = check([groups([str(b), str(a)]), groups([str(a)], [str(b), a.name])], 2)
    assert one != two
