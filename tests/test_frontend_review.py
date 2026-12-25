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
    ('def staticmethod(f): return f', 'staticmethod', 'instance'),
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
    elif kind == 'instance' and access == 'Book()':
        assert rows == [('bound', {0: 'qty'})] and edges == [('23', 'qty')]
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


@pytest.mark.parametrize('body,definite', [
    ('def take():\n global R\n R=Book()\ntake()\nR.show(31)', True),
    ('def outer():\n R=Book\n def take():\n  nonlocal R\n  R=Book()\n take()\n R.show(31)\nouter()', True),
    ('flag and (R:=Book())\nR.show(31)', False)])
def test_rebound(tmp_path, body, definite):
    g, _, _ = build(tmp_path, BOOK + body)
    _, rows, edges = bindings(g)
    if definite:
        assert rows == [('bound', {0: 'title'})] and edges == [('31', 'title')]
        assert g.vs.select(label='operator', name='show')[0]['receiver_kind'] == 'instance'
        return
    assert rows == [('unknown', {})] and not edges
    assert g.vs.select(label='operator', name='show')[0]['receiver_kind'] == 'unknown'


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
        for task, files in enumerate(reversed(sets) if reverse else sets, 1690 + count * 10):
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


@pytest.mark.parametrize('fault', [
    'default_self', 'default_other', 'default_share', 'default_swap', 'default_ok',
    'value_share', 'value_swap', 'key_swap', 'meta_key', 'meta_value', 'value_ok'])
def test_ownership(tmp_path, fault):
    py = fault.startswith('default')
    lang = 'python' if py else 'php'
    code = ('def leaf(qty=7,other=7): return qty\nleaf()\n0<n<=5' if py else
            "<?php $k=['red'=>11,'blue'=>22,'red'=>11];")
    g, _, digest = build(tmp_path, code, lang)
    role = 'default' if py else 'key' if fault == 'key_swap' else 'value'
    links = [(e.index, e.source, e.target, e.attributes()) for e in g.es
             if e['label'] == 'ast' and e['role'] == role]
    a, b = links[:2]
    size = g.vcount(), g.ecount()
    if fault.startswith('meta'):
        item = g.vs[a[1]]
        data = json.loads(item['array_data'])
        data[2 if fault == 'meta_key' else 4] = 'green' if fault == 'meta_key' else 99
        item['array_data'] = json.dumps(data)
    elif not fault.endswith('ok'):
        target = a[1] if fault.endswith('self') else b[1] if fault.endswith('other') else b[2]
        swap = fault.endswith('swap')
        g.delete_edges([a[0], b[0]] if swap else [a[0]])
        g.add_edge(a[1], target, **a[3])
        if swap:
            g.add_edge(b[1], a[2], **b[3])
    assert (g.vcount(), g.ecount()) == size
    before = facts(g)
    pipeline.save_scan_graph(g, 1701, str(tmp_path), [lang], digest, 1)
    history = AstGraphIO(workspace.get_scan_dir(1701)).load()
    hot, info = pipeline.load_cached_graph(str(tmp_path), lang, digest)
    result = (view.python_parameters(history, history.vs.find(label='function').index) if py else
              view.php_array(history, history.vs.find(raw_type='Array').index))
    print(fault, info, result.precision, result.reason)
    assert facts(history) == before
    if fault.endswith('ok'):
        assert hot is not None and result.exact
    else:
        assert hot is None and info['reason'] == pipeline.graph_build_issue(g) == 'structure_invalid'
        assert info['structure_errors'][0]['file'] and info['structure_errors'][0]['field']
        assert not result.exact and result.reason


@pytest.mark.parametrize('body', [
    'def change():\n global R\n R=Book()\ndef wrapper(): change()\nwrapper()\nR.show(31)',
    'def outer():\n R=Book\n def change():\n  nonlocal R\n  R=Book()\n'
    ' def wrapper(): change()\n wrapper()\n R.show(31)\nouter()'])
def test_indirect_writes(tmp_path, body):
    g, _, _ = build(tmp_path, BOOK + body)
    _, rows, edges = bindings(g)
    assert rows == [('bound', {0: 'title'})] and edges == [('31', 'title')]


def test_unknown_key(tmp_path):
    g, _, _ = build(tmp_path, r'<?php $row=["a\xff"=>3,"ab"=>9];', 'php')
    result = view.php_array(g, g.vs.find(raw_type='Array').index)
    assert not result.exact and result.final is None and result.reason == 'key_encoding_unknown'
    assert result.items[0].key is None and result.items[1].key == 'ab'


def test_untyped_array(tmp_path):
    g, _, _ = build(tmp_path, "<?php $k=['red'=>11,'blue'=>22];", 'php')
    del g.vs['_semantic_types']
    result = view.php_array(g, g.vs.find(raw_type='Array').index)
    assert not result.exact and result.final is None and result.reason


@pytest.mark.parametrize('lang', ['python', 'php'])
def test_local_ownership(tmp_path, lang):
    py = lang == 'python'
    suffix = '.py' if py else '.php'
    text = 'def leaf(a=7,b=8): return a' if py else "<?php $k=['red'=>11,'blue'=>22];"
    paths = [tmp_path / (name + suffix) for name in ('book', 'other')]
    for file in paths:
        file.write_text(text)
    target = str(tmp_path)
    cls = pipeline._try_get_normalizer(lang)

    class Broken(cls):
        def normalize(self, tree, path, source=None):
            result = super().normalize(tree, path, source)
            if path == str(paths[0]):
                a, b = [e for e in result[2] if e['label'] == 'ast' and
                        e['attrs']['role'] == ('default' if py else 'value')]
                a['target'], b['target'] = b['target'], a['target']
            return result

    files = [(suffix, {'list': list(map(str, paths))})]
    digest = pipeline.scan_input_digest(target, files)
    with patch.object(pipeline, '_try_get_normalizer', return_value=Broken):
        g = pipeline.build_ast_graph(files=files, language=[lang], target_directory=target,
                                     scan_id=1711, input_digest=digest)
    assert g['applicable_files'] == 2 and g['incomplete_files'] == 1
    alone = pipeline.build_ast_graph(files=[(suffix, {'list': [str(paths[1])]})],
                                     language=[lang], target_directory=target)
    assert facts(g) == facts(alone)
    hot, info = pipeline.load_cached_graph(target, lang, digest)
    assert hot is None and info['reason'] == 'structure_invalid'
    assert info['structure_errors'][0]['file'] == str(paths[0])


@pytest.mark.parametrize('descriptor', ['staticmethod', 'classmethod'])
@pytest.mark.parametrize('write', ['fixed', 'other'])
def test_effect_descriptor(tmp_path, descriptor, write):
    shadow = write == 'fixed'
    args = 'self,title=4' if shadow or descriptor == 'classmethod' else 'title,qty=4'
    text = (f'from builtins import {descriptor} as fixed\n'
            f'def replace():\n global {write}\n {write}=lambda f:f\n'
            '[replace() for _ in (1,)]\nclass Book:\n @fixed\n'
            f' def show({args}):return title\nanswer=Book().show(23)')
    ns = {}
    exec(text, ns)
    assert ns['answer'] == 23
    g, _, _ = build(tmp_path, text)
    assert bindings(g) == ('instance' if shadow else descriptor,
                           [('bound', {0: 'title'})], [('23', 'title')])


@pytest.mark.parametrize('body,known', [
    ('[take() for i in [1]]\nanswer=R.show(31)', True),
    ('class Setup:\n x=take()\nanswer=R.show(31)', True),
    ('for i in [1]: take()\nanswer=R.show(31)', False),
    ('def runner(x=take()): pass\nanswer=R.show(31)', True),
    ('runner=lambda *,x=take():x\nanswer=R.show(31)', True),
    ('if True: take()\nanswer=R.show(31)', True),
    ('series=(R.show(31) for i in [1])\nR=Book()\nanswer=next(series)', False),
    ('series=(R.show(31) for i in [1])\ntake()\nanswer=next(series)', False),
    ('R=Book()\nclass Index:\n R=Book\n xs=[R.show(31) for i in [1]]\nanswer=Index.xs[0]', True),
    ('class Index:\n R=Book()\n xs=[i.show(31) for i in [R]]\nanswer=Index.xs[0]', True),
    ('S=Book()\nseries=(S.show(31) for i in [1])\ntake()\nanswer=next(series)', True),
    ('def outer():\n R=Book\n def change():\n  nonlocal R\n  R=Book()\n'
     ' [change() for _ in [1]]\n return R.show(31)\nanswer=outer()', True),
])
def test_effect_receiver(tmp_path, body, known):
    text = BOOK + 'def take():\n global R\n R=Book()\n' + body
    ns = {}
    exec(text, ns)
    assert ns['answer'] == 31
    g, _, _ = build(tmp_path, text)
    _, rows, edges = bindings(g)
    call, = g.vs.select(label='operator', name='show')
    if known:
        assert (call['receiver_kind'], rows, edges) == ('instance', [('bound', {0: 'title'})], [('31', 'title')])
    else:
        assert (call['receiver_kind'], rows, edges) == ('unknown', [('unknown', {})], [])


@pytest.mark.parametrize('lang,ext,src', [('python', '.py', 'price=31'), ('php', '.php', '<?php $price=31;')])
@pytest.mark.parametrize('reverse', [False, True])
def test_mixed_manifest(tmp_path, lang, ext, src, reverse):
    main = tmp_path / ('book' + ext)
    main.write_text(src)
    a, b = tmp_path / 'readme.txt', tmp_path / 'other.txt'
    for path in (a, b):
        path.write_text('shelf')
    target = str(tmp_path)
    tasks = iter(range(1710, 1720))
    digests = []
    for names in ([a], [a, b]):
        plain = [(ext, {'list': [str(main)]}), ('.txt', {'list': [str(p) for p in names]})]
        repeated = [('.txt', {'list': [p.name for p in reversed(names)]}), *plain, ('.txt', {'list': [str(a)]})]
        previous = None
        for files in ([repeated, plain] if reverse else [plain, repeated]):
            task = next(tasks)
            with ParseContext(target) as ctx, patch.object(pipeline, '_parse_source', wraps=pipeline._parse_source) as parse:
                digest = pipeline.scan_input_digest(target, files, ctx)
                if previous:
                    assert digest == previous[0]
                    for _ in range(2):
                        hot, info = pipeline.load_cached_graph(target, lang, digest)
                        print(lang, info, parse.call_count)
                        assert info['scan_id'] == task - 1 and info['file_count'] == 1
                        assert parse.call_count == 0 and facts(hot) == previous[1]
                g = pipeline.build_ast_graph(files=files, language=[lang], target_directory=target,
                                             parse_context=ctx, scan_id=task, input_digest=digest)
                print(task, digest, g.vcount(), g.ecount(), parse.call_count)
                assert parse.call_count == g['applicable_files'] == 1
                assert sum(v['label'].lower() == 'file' for v in g.vs) == len(names) + 1
                if previous:
                    assert previous[1] == facts(g)
                previous = digest, facts(g)
        digests.append(digest)
    assert digests[0] != digests[1]


def test_mixed_path_cost(tmp_path):
    paths = [tmp_path / f'row{i}.py' for i in range(10)]
    for file in paths:
        file.write_text('book=1')
    files = [('.py', {'list': list(map(str, paths))})]
    target = str(tmp_path)
    with ParseContext(target) as ctx, patch.object(os.path, 'realpath', wraps=os.path.realpath) as real:
        digest = pipeline.scan_input_digest(target, files, ctx)
        assert digest and pipeline.scan_input_digest(target, files, ctx) == digest
        assert real.call_count <= 1


@pytest.mark.parametrize('body,stable', [
    ('class Index:\n global R\n R=Book()\nanswer=R.show(31)', False),
    ('def outer():\n R=Book\n class Index:\n  nonlocal R\n  R=Book()\n'
     ' return R.show(31)\nanswer=outer()', False),
    ('def outer():\n R=Book()\n class Index:\n  global R\n  R=Book\n'
     ' return R.show(31)\nanswer=outer()', True),
    ('S=Book()\nclass Index:\n S=Book\nanswer=S.show(31)', True),
])
def test_class_writeback(tmp_path, body, stable):
    ns = {}
    exec(BOOK + body, ns)
    assert ns['answer'] == 31
    g, _, _ = build(tmp_path, BOOK + body)
    _, rows, edges = bindings(g)
    assert (rows, edges) == (([('bound', {0: 'title'})], [('31', 'title')]) if stable else
                             ([('unknown', {})], []))


WRITER = BOOK + 'def take():\n global R\n R=Book()\n'


@pytest.mark.parametrize('definition', ['def note(): pass', 'class Note: pass'])
@pytest.mark.parametrize('action', ['take()', 'pass', 'replace'])
def test_applied_decorator(tmp_path, definition, action):
    if action == 'replace':
        text = ('from builtins import staticmethod as fixed\ndef replace(obj):\n global fixed\n'
                ' fixed=lambda f:f\n return obj\n@replace\n' + definition +
                '\nclass Book:\n @fixed\n def show(self,title=4):return title\nanswer=Book().show(23)')
    else:
        text = WRITER + f'def wrap(obj):\n {action}\n return obj\n@wrap\n{definition}\n'
        text += 'answer=R.show(Book(),41)' if action == 'pass' else 'answer=R.show(31)'
    ns = {}
    exec(text, ns)
    assert ns['answer'] == {'take()': 31, 'pass': 41, 'replace': 23}[action]
    g, _, _ = build(tmp_path, text)
    method, rows, edges = bindings(g)
    if action == 'pass':
        assert rows == [('bound', {0: 'self', 1: 'title'})]
        assert sorted(edges) == [('41', 'title'), ('Book', 'self')]
    else:
        assert method == 'instance'
        assert rows == [('bound', {0: 'title'})] and edges == [(str(ns['answer']), 'title')]


@pytest.mark.parametrize('body,exact', [
    ('for i in [0,1]:\n if i:answer=R.show(31)\n take()', False),
    ('answer=[R.show(31) if i else take() for i in [0,1]][1]', False),
    ('answer=list(R.show(31) if i else take() for i in [0,1])[1]', False),
    ('i=0\nwhile i<2:\n if i:answer=R.show(31)\n take()\n i+=1', False),
    ('def run():\n R=Book\n def edit():\n  nonlocal R\n  R=Book()\n'
     ' return [R.show(31) if i else edit() for i in [0,1]][1]\nanswer=run()', False),
    ('for i in [0,1]:\n R=Book()\n answer=R.show(31)\n take()', True),
    ('answer=[R.show(31) for R in [Book(),Book()] if not take()][1]', True),
    ('S=Book()\nanswer=[S.show(31) if i else take() for i in [0,1]][1]', True),
    ('class Shelf:\n if True:take()\nanswer=R.show(31)', True),
    ('class Shelf:\n R=Book\n take()\n xs=[R.show(31) for i in [1]]\nanswer=Shelf.xs[0]', True),
])
def test_repeated_effects(tmp_path, body, exact):
    ns = {}
    exec(WRITER + body, ns)
    assert ns['answer'] == 31
    g, _, _ = build(tmp_path, WRITER + body)
    _, rows, edges = bindings(g)
    assert (rows, edges) == (([('bound', {0: 'title'})], [('31', 'title')]) if exact else
                             ([('unknown', {})], []))


@pytest.mark.parametrize('language', ['python', 'php', 'java'])
@pytest.mark.parametrize('reverse', [False, True])
def test_files_only(tmp_path, language, reverse):
    a, b = tmp_path / 'a.txt', tmp_path / 'b.txt'
    for path in (a, b):
        path.write_text('books')
    target = str(tmp_path)
    empty = [('.txt', {'list': []})]
    assert pipeline.scan_input_digest(target, empty) is None
    g = pipeline.build_ast_graph(files=empty, language=[language], target_directory=target)
    assert not g.vcount() and not g.ecount() and not pipeline.graph_build_issue(g)
    tasks = iter(range(1901, 1910))
    digests = []
    for paths in ([a], [a, b]):
        once = [('.txt', {'list': list(map(str, paths))})]
        repeated = [('.txt', {'list': [p.name for p in reversed(paths)]}), *once]
        previous = None
        for files in ([repeated, once] if reverse else [once, repeated]):
            task = next(tasks)
            with ParseContext(target) as ctx, patch.object(pipeline, '_parse_source', side_effect=AssertionError):
                digest = pipeline.scan_input_digest(target, files, ctx)
                if previous:
                    assert digest == previous[0]
                    for _ in range(2):
                        hot, info = pipeline.load_cached_graph(target, language, digest)
                        print(language, info)
                        assert info['scan_id'] == task - 1 and info['file_count'] == 0
                        assert facts(hot) == previous[1]
                g = pipeline.build_ast_graph(files=files, language=[language], target_directory=target,
                                             parse_context=ctx, input_digest=digest, scan_id=task)
                assert g['applicable_files'] == g['incomplete_files'] == 0 and not pipeline.graph_build_issue(g)
                assert g.vs['name'] == [p.name for p in paths] and g.ecount() == 0
                if previous:
                    assert facts(g) == previous[1]
                previous = digest, facts(g)
        digests.append(digest)
    assert digests[0] != digests[1]


def test_ordered_java(tmp_path):
    a, b = tmp_path / 'A.java', tmp_path / 'B.java'
    for file in (a, b):
        file.write_text('class Shelf { int price=12; }')
    target = str(tmp_path)
    digests = []
    for task, items in enumerate(([b, a], [a, b], [a, a, b]), 1951):
        files = [('.java', {'list': list(map(str, items))})]
        digest = pipeline.scan_input_digest(target, files)
        digests.append(digest)
        g = pipeline.build_ast_graph(files=files, language=['java'], target_directory=target,
                                     input_digest=digest, scan_id=task)
        assert [v['name'] for v in g.vs if v['label'].lower() == 'file'] == [p.name for p in dict.fromkeys(items)]
        for _ in range(2):
            hot, info = pipeline.load_cached_graph(target, 'java', digest)
            assert info['scan_id'] == task and info['file_count'] == 2
            assert facts(hot) == facts(g)
    assert digests[0] != digests[1] == digests[2]


@pytest.mark.parametrize('mode', ['java', 'mixed', 'shard', 'javascript', 'stable'])
def test_consumed_snapshot(tmp_path, mode):
    js = mode == 'javascript'
    lang = 'javascript' if js else 'java'
    f = tmp_path / ('title.js' if js else 'Price.java')
    data = b'var before=17;\n' * 6 if js else b'class Price { int before=17; }'
    f.write_bytes(data)
    files = [(f.suffix, {'list': [str(f)]})]
    langs = [lang]
    if mode in ('mixed', 'shard'):
        extra = tmp_path / 'title.py'
        extra.write_bytes(b'price=10')
        files.append(('.py', {'list': [str(extra)]}))
        if mode == 'mixed':
            langs.append('python')
    root = str(tmp_path)
    args = dict(files=files, language=langs, target_directory=root)
    clean = pipeline.build_ast_graph(**args)
    assert not pipeline.graph_build_issue(clean) and clean['applicable_files'] == len(langs)
    with ParseContext(root) as ctx:
        digest = pipeline.scan_input_digest(root, files, ctx)
        if mode == 'shard':
            pipeline.build_ast_graph(**dict(args, language=['python']), parse_context=ctx,
                                     scan_id=2850, input_digest=digest)
        if mode != 'stable':
            f.write_bytes(data.replace(b'before=17', b'after=39'))
        cold = pipeline.build_ast_graph(**args, parse_context=ctx, scan_id=2850, input_digest=digest)
        f.write_bytes(data)
    assert digest == pipeline.scan_input_digest(root, files)
    assert facts(cold) == facts(clean)
    with patch.object(pipeline, '_parse_source', side_effect=AssertionError):
        for _ in range(2):
            hot, info = pipeline.load_cached_graph(root, langs, digest)
            print(mode, info)
            assert info['scan_id'] == 2850 and info['file_count'] == len(langs)
            assert facts(hot) == facts(clean)


@pytest.mark.parametrize('first', [b'"a\r\nb"', b"'a\r\nb'", b'"a\rb"', b'"a\\r\\nb"',
                                   b'"a\xffb"', b"'a\x80b'", '"a�b"'.encode()])
def test_php_raw_keys(tmp_path, first):
    import subprocess
    invalid = b'\xff' in first or b'\x80' in first
    second = b'"ab"' if invalid else b'"a\\nb"'
    src = "<?php /*书*/\r\n$x=['one'=>1];\n$y=[[".encode() + first + b'=>3,' + second + b'=>9]];'
    native = subprocess.run(['php', '-n'], input=src + b"foreach($y[0] as $k=>$v)echo bin2hex($k).'='.$v.',';",
                            capture_output=True, check=True).stdout.decode()
    g, _, _ = build(tmp_path, src, 'php')
    result = view.php_array(g, g.vs.select(raw_type='Array')[-1].index)
    print(native, result)
    assert len(result.items) == 2
    if invalid:
        assert not result.exact and result.reason == 'key_encoding_unknown' and result.final is None
    else:
        assert result.exact and len(result.final) == 2
        assert ''.join(f"{k.encode().hex()}={g.vs[i]['name']}," for k, i in result.final.items()) == native


@pytest.mark.parametrize('mode', ['local', 'factory', 'object', 'unused', 'single', 'same'])
def test_decorated_identity(tmp_path, mode):
    changes = {
        'local': 'def apply():\n edit=reset\n edit()\napply()',
        'factory': 'def factory():\n def inner(f):\n  reset()\n  return f\n return inner\n@factory()\ndef note():pass',
        'object': 'class Tools:\n def clear(self):reset()\nt=Tools()\nt.clear()',
        'unused': 'def apply():\n edit=reset\n return 1\napply()'}
    if mode in changes:
        args = 'title,qty=4' if mode == 'unused' else 'self,title=4'
        text = ('from builtins import staticmethod as fixed\ndef reset():\n global fixed\n fixed=lambda f:f\n'
                + changes[mode] + f'\nclass Book:\n @fixed\n def show({args}):return title\nanswer=Book().show(23)')
    else:
        result = 'obj()' if mode == 'single' else 'obj'
        text = (f'def decorate(obj):return {result}\n@decorate\n' + BOOK
                + ('answer=Book.show(23)' if mode == 'single' else 'answer=Book().show(23)'))
    ns = {}
    exec(text, ns)
    assert ns['answer'] == 23
    method, rows, edges = bindings(build(tmp_path, text)[0])
    if mode in ('local', 'factory', 'object'):
        assert (method, rows, edges) == ('instance', [('bound', {0: 'title'})], [('23', 'title')])
    else:
        assert rows == [('bound', {0: 'title'})] and edges == [('23', 'title')]


@pytest.mark.parametrize('body,expected', [
    ('def go():\n change=take\n change()\ngo()\nanswer=R.show(31)', 'instance'),
    ('def go(f):f()\ngo(take)\nanswer=R.show(31)', 'instance'),
    ('def go(f):f()\ngo(f=take)\nanswer=R.show(31)', 'instance'),
    ('class Tools:\n def change(self):take()\nTools().change()\nanswer=R.show(31)', 'instance'),
    ('for i in [0,1]:\n if i:answer=R.show(31)\n change=take\n change()', 'unknown'),
    ('answer=[R.show(31) if i else (R:=Book()) for i in [0,1]][1]', 'unknown'),
    ('answer=[(R:=Book()) if not i else R.show(31) for i in [0,1]][1]', 'unknown'),
    ('def outer():\n R=Book\n def change():\n  nonlocal R\n  R=Book()\n'
     ' def inner():\n  edit=change\n  edit()\n inner()\n return R.show(31)\nanswer=outer()', 'instance'),
    ('def go():\n change=take\n return 1\ngo()\nanswer=R.show(Book(),31)', 'class'),
    ('def go(f):f()\ndef edit():\n global Z\n Z=Book()\ngo(edit)\nanswer=R.show(Book(),31)', 'class'),
    ('answer=R.show(Book(),31)\nchange=take\nchange()', 'class')])
def test_indirect_effects(tmp_path, body, expected):
    ns = {}
    exec(WRITER + body, ns)
    assert ns['answer'] == 31
    _, rows, edges = bindings(build(tmp_path, WRITER + body)[0])
    if expected == 'instance':
        assert rows == [('bound', {0: 'title'})] and edges == [('31', 'title')]
    elif expected == 'class':
        assert rows == [('bound', {0: 'self', 1: 'title'})]
        assert sorted(edges) == [('31', 'title'), ('Book', 'self')]
    else:
        assert rows == [('unknown', {})] and not edges


@pytest.mark.parametrize('pre', [False, True])
@pytest.mark.parametrize('prefix,eol', [(b'', b'\r'), (b'#!book\r', b'\r'), (b'', b'\n'),
                                         (b'#!book\r\n', b'\r\n')])
def test_cookie_bytes(tmp_path, pre, prefix, eol):
    raw = prefix + b'# coding: latin-1 # \xe9' + eol + b"title='caf\xe9'" + eol
    expected = ast.parse(raw)
    g, art, _ = build(tmp_path, raw, pre=pre)
    assert art.raw_digest == hashlib.sha256(raw).hexdigest()
    assert art.text_digest == hashlib.sha256(raw.decode('latin-1').encode()).hexdigest()
    assert art.mapping == 'unknown'
    assert ast.dump(art.tree(), include_attributes=True) == ast.dump(expected, include_attributes=True)
    assert "'café'" in g.vs['name']


@pytest.mark.parametrize('fault', ['param', 'entry', 'expression', 'same_param', 'same_entry'])
def test_parent_slots(tmp_path, fault):
    py = not fault.endswith('entry')
    lang = 'python' if py else 'php'
    src = ('def one(count=7):return count\ndef two(count=7):return count\n0<mid()<9'
           if py else "<?php $a=['red'=>7]; $b=['red'=>7];")
    g, _, digest = build(tmp_path, src, lang)
    links = [(e.source, e.target, e.attributes()) for e in g.es]
    indices = [i for i, (_, target, attrs) in enumerate(links)
               if (attrs['label'] == 'own' and g.vs[target]['label'] == 'parameter' if py else
                   attrs['label'] == 'ast' and attrs['role'] == 'item')]
    a, b = indices
    if fault in ('param', 'entry'):
        links[a], links[b] = (links[a][0], links[b][1], links[a][2]), (links[b][0], links[a][1], links[b][2])
    if fault == 'expression':
        g.vs.find(label='default_expression')['expression_ast'] = 'Constant(value=81)'
    g.delete_edges(list(range(g.ecount())))
    for u, v, data in reversed(links):
        g.add_edge(u, v, **data)
    for v in g.vs:
        if v['label'] in ('const', 'default_expression'):
            v['name'] = '_'
    before = facts(g)
    pipeline.save_scan_graph(g, 2860, str(tmp_path), [lang], digest, 1)
    history = AstGraphIO(workspace.get_scan_dir(2860)).load()
    read = view.python_parameters if py else view.php_array
    results = [read(history, links[i][0]) for i in indices]
    assert facts(history) == before
    for _ in range(2):
        hot, info = pipeline.load_cached_graph(str(tmp_path), lang, digest)
        print(fault, info, results)
        if fault.startswith('same'):
            assert facts(hot) == before and all(r.exact for r in results)
        else:
            assert hot is None and info['reason'] == 'structure_invalid'
            assert info['structure_errors'][0]['file']
            assert all(not r.exact and r.reason for r in results)


@pytest.mark.parametrize('lang,source,only', [
    ('python', 'class Catalog: pass', True), ('python', 'def catalog(): pass', True),
    ('python', 'async def catalog(): pass', True), ('php', '<?php class Catalog {}', True),
    ('php', '<?php class Catalog {public $count=1;}', True),
    ('php', '<?php class Catalog {} $count=1;', False),
    ('python', 'class Catalog: pass\ncount=1', False)])
def test_declaration_only(tmp_path, lang, source, only):
    g, _, digest = build(tmp_path, source, lang)
    assert g['edges_complete'] and g['applicable_files'] == 1 and not g['incomplete_files']
    if only:
        assert g.ecount() == 1 and g.es[0]['label'] == 'own'
    else:
        del g.es['role']
        pipeline.save_scan_graph(g, 2880, str(tmp_path), [lang], digest, 1)
        hot, info = pipeline.load_cached_graph(str(tmp_path), lang, digest)
        assert hot is None and info['reason'] == 'structure_invalid'


def test_unverified_legacy_source(tmp_path):
    from types import SimpleNamespace
    f = tmp_path / 'Old.java'
    f.write_bytes(b'class Old { int count=13; }')
    files = [('.java', {'list': [str(f)]})]
    root = str(tmp_path)
    tree = pipeline._parse_source(str(f), 'java')
    f.write_bytes(b'class Later { int count=27; }')
    pre = SimpleNamespace(lan=['java'], target_directory=root, file_list=files,
                          pre_result={str(f): dict(language='java', ast_nodes=tree)})
    g = pipeline.build_ast_graph(pre, scan_id=2910, input_digest=pipeline.scan_input_digest(root, files))
    assert g.vcount() and 'Old' in g.vs['name']
    assert not list(tmp_path.rglob('*.pkz'))


_CALLBACKS = [
    ('def run(flag):\n fn=take if flag else noop\n fn()\nrun(True)', True),
    ('def run(flag):\n if flag:fn=take\n else:fn=noop\n fn()\nrun(bool(1))', False),
    ('def choose(flag):\n if flag:return take\n return noop\nchoose(bool(1))()', False),
    ('class Tools:\n @classmethod\n def edit(cls):take()\n @staticmethod\n def start():Tools.edit()\nTools().start()', True),
    ('def run():\n fn:object=take\n fn()\nrun()', True),
    ('def run():\n (fn:=take)()\nrun()', True),
    ('def run(fn=take):fn()\ntake=noop\nrun()', True),
    ('def run(*, fn=take):fn()\nrun()', True),
    ('class Tools:\n def edit(x):take()\n def start(x):x.edit()\nTools().start()', True),
    ('def factory(fn):\n def act():fn()\n return act\na=factory(take)\nb=factory(noop)\na()', True),
    ('def run(flag):\n if flag:fn=take\n else:fn=noop\n fn()\nrun(True)', True),
]


@pytest.mark.parametrize('action,definite', _CALLBACKS + [
    ('def factory(fn):\n def act(x):fn()\n return act\n@factory(take)\n@factory(noop)\ndef tag():pass', True)])
@pytest.mark.parametrize('decorated', [False, True])
def test_callback_effect(tmp_path, action, definite, decorated):
    prefix = 'def noop():pass\n'
    if decorated:
        prefix += ('from builtins import staticmethod as fixed\ndef take():\n global fixed\n fixed=lambda f:f\n')
        text = prefix + action + '\nclass Book:\n @fixed\n def show(self,title=4):return title\nanswer=Book().show(23)'
    else:
        text = prefix + WRITER + action + '\nanswer=R.show(31)'
    ns = {}
    exec(text, ns)
    assert ns['answer'] == (23 if decorated else 31)
    graph = build(tmp_path, text)[0]
    method, rows, edges = bindings(graph)
    # bool(1) 的调用对象未证明，两个可达分支的写回不同。
    if not definite:
        assert method == ('unknown' if decorated else 'instance')
        assert graph.vs.select(label='operator', name='show')[0]['receiver_kind'] == ('instance' if decorated else 'unknown')
        assert rows == [('unknown', {})] and edges == []
        return
    assert method == 'instance'
    assert graph.vs.select(label='operator', name='show')[0]['receiver_kind'] == 'instance'
    assert rows == [('bound', {0: 'title'})] and edges == [(str(ns['answer']), 'title')]


@pytest.mark.parametrize('action', [
    'def run(flag):\n fn=take if flag else noop\n fn()\nrun(False)',
    'def run(flag):\n global R\n if flag:R=Book()\nrun(False)',
    'def run(fn=take):return 7\nrun()',
    'def run(fn=take):fn()\nrun(noop)',
    'def run(*,fn=take):fn()\nrun(fn=noop)',
    'def run(fn=noop):fn()\nnoop=take\nrun()',
    'def factory(fn):\n def act():fn()\n return act\na=factory(noop)\nb=factory(take)\na()',
    'def run(flag):\n if flag:fn=take\n else:fn=noop\n fn()\nrun(False)',
    'def run(flag):\n if flag:fn=noop\n else:fn=take\n fn()\nrun(True)',
])
def test_callback_stable(tmp_path, action):
    text = WRITER + 'def noop():pass\n' + action + '\nanswer=R.show(Book(),31)'
    ns = {}
    exec(text, ns)
    assert ns['answer'] == 31
    graph = build(tmp_path, text)[0]
    method, rows, edges = bindings(graph)
    assert (method, rows) == ('instance', [('bound', {0: 'self', 1: 'title'})])
    assert sorted(edges) == [('31', 'title'), ('Book', 'self')]



@pytest.mark.parametrize('write', [False, True])
@pytest.mark.parametrize('tail', ['', ' return True', ' return False', ' return 17'])
def test_callback_replay_count(write, tail):
    import sys
    from core.graph.normalizers.python import declarations as decl
    counts = []
    for depth in (10, 12):
        source = WRITER + 'def layer0():' + ('take()' if write else 'pass') + '\n'
        source += ''.join(f'def layer{i}():\n layer{i-1}()\n layer{i-1}()\n{tail}\n' for i in range(1, depth + 1))
        tree = ast.parse(source + f'layer{depth}()\n' + ('R.show(31)' if write else 'R.show(Book(),31)'))
        count = 0

        def observe(frame, event, arg):
            nonlocal count
            if event == 'call' and frame.f_code.co_name == 'apply_effects' and frame.f_globals is vars(decl):
                count += 1

        previous = sys.getprofile()
        try:
            sys.setprofile(observe)
            result = decl.receiver_kinds(tree)
        finally:
            sys.setprofile(previous)
        assert result[tree.body[-1].value] == ('instance' if write else 'class')
        counts.append(count)
    assert 0 < counts[1] < min(1000, 2 * counts[0]), counts


def test_callback_replay_arguments():
    from core.graph.normalizers.python.declarations import receiver_kinds
    tree = ast.parse(WRITER + 'def noop():pass\ndef repeat(fn):\n repeat(fn)\n fn()\n'
                     'repeat(noop)\nR.show(Book(),31)\nrepeat(take)\nR.show(31)')
    result = receiver_kinds(tree)
    assert [result[tree.body[i].value] for i in (-3, -1)] == ['class', 'unknown']


_SET = ('def make(fn):\n def change(new):\n  nonlocal fn\n  fn=new\n'
        ' def click():fn()\n')


@pytest.mark.parametrize('body,changed,definite', [
    ('def invoke(cb):cb()\ndef outer(fn):\n def click():fn()\n invoke(click)\n fn=take\n invoke(click)\nouter(noop)', True, True),
    ('def invoke(cb):cb()\ndef outer(fn):\n def click():fn()\n invoke(click)\n fn=noop\n invoke(click)\nouter(noop)', False, True),
    ('def inner():edit()\nedit=noop\nif bool(1):\n edit=take\n inner()', True, False),
    ('def inner():edit()\nedit=take\nif bool(1):\n edit=noop\n inner()', False, True),
    ('def inner():edit()\ndef wrap(edit):inner()\nedit=noop\nwrap(noop)\nedit=take\nwrap(noop)', True, True),
    ('def inner():edit()\ndef wrap(other):inner()\nedit=noop\nwrap(noop)\nedit=take\nwrap(noop)', True, True),
    ('def run(R):take()\nrun(1)', True, True),
    ('def run(shelf):take()\nrun(1)', True, True),
    ('def inner():take()\ndef outer():\n take=noop\n inner()\nouter()', True, True),
    ('def inner():noop()\ndef outer():\n noop=take\n inner()\nouter()', False, True),
    ('def inner():edit()\nedit=noop\ndef outer():\n edit=take\n inner()\nedit=take\nouter()', True, True),
    ('def run(flag):flag and take()\nrun(False)', False, True),
    ('def run(flag):flag or take()\nrun(True)', False, True),
    ('def run(flag):flag or take()\nrun(False)', True, True),
    ('def run(flag):flag and take()\nrun(True)', True, True),
    ('def run(flag):flag and take()\nrun(bool(1))', True, False),
    ('def test():\n take()\n return False\ntest() and noop()', True, True),
    (_SET + ' change(take)\n return click\nmake(noop)()', True, True),
    (_SET + ' change(noop)\n return click\nmake(take)()', False, True),
    (_SET + ' click()\n change(take)\n click()\nmake(noop)', True, True),
    (_SET + ' change(noop)\n click()\n change(take)\n change(noop)\n click()\nmake(take)', False, True),
    (_SET + ' if bool(1):change(take)\n return click\nmake(noop)()', True, False),
    (_SET + ' change(fn)\n return click\nfirst=make(noop)\nsecond=make(take)\nfirst()', False, True),
])
def test_lexical_owner(tmp_path, body, changed, definite):
    call = 'R.show(31)' if changed else 'R.show(Book(),31)'
    text = WRITER + 'def noop():pass\n' + body + '\nanswer=' + call
    ns = {}
    exec(text, ns)
    assert ns['answer'] == 31 and isinstance(ns['R'], ns['Book']) == changed
    graph = build(tmp_path, text)[0]
    method, rows, edges = bindings(graph)
    call, = graph.vs.select(label='operator', name='show')
    assert method == 'instance'
    if changed and definite:
        assert (call['receiver_kind'], rows, edges) == ('instance', [('bound', {0: 'title'})], [('31', 'title')])
    elif changed:
        assert (call['receiver_kind'], rows, edges) == ('unknown', [('unknown', {})], [])
    else:
        assert (call['receiver_kind'], rows, sorted(edges)) == (
            'class', [('bound', {0: 'self', 1: 'title'})], [('31', 'title'), ('Book', 'self')])


def test_lexical_local_after_global(tmp_path):
    text = WRITER + ('def outer():\n R=Book\n take()\n return R.show(Book(),42)\n'
                     'answer=outer(),R.show(31)')
    ns = {}
    exec(text, ns)
    assert ns['answer'] == (42, 31)
    method, rows, edges = bindings(build(tmp_path, text)[0])
    assert rows == [('bound', {0: 'self', 1: 'title'}), ('bound', {0: 'title'})]
    assert sorted(edges) == [('31', 'title'), ('42', 'title'), ('Book', 'self')]


@pytest.mark.parametrize('change', [True, False])
def test_lexical_decorator(tmp_path, change):
    op, shadow = ('reset', 'noop') if change else ('noop', 'reset')
    args = 'self,title=4' if change else 'title,qty=5'
    text = ('from builtins import staticmethod as fixed\ndef reset():\n global fixed\n fixed=lambda x:x\n'
            f'def noop():pass\ndef inner():{op}()\ndef outer(fixed):\n {op}={shadow}\n inner()\nouter(4)\n'
            f'class Rack:\n @fixed\n def show({args}):return title\nanswer=Rack().show(23)')
    ns = {}
    exec(text, ns)
    assert ns['answer'] == 23
    assert bindings(build(tmp_path, text)[0]) == (
        ('instance', [('bound', {0: 'title'})], [('23', 'title')]) if change else
        ('staticmethod', [('bound', {0: 'title'})], [('23', 'title')]))


@pytest.mark.parametrize('which', ['a', 'b'])
def test_distinct_returned_callback(tmp_path, which):
    text = (WRITER + 'def noop():pass\n' + _SET +
            ' def run(new=None):\n  if new:change(take)\n  else:click()\n return run\n'
            'a=make(noop)\nb=make(noop)\na(True)\n' + which + '(False)\nanswer=' +
            ('R.show(31)' if which == 'a' else 'R.show(Book(),31)'))
    ns = {}
    exec(text, ns)
    assert ns['answer'] == 31
    _, rows, edges = bindings(build(tmp_path, text)[0])
    if which == 'a':
        assert rows == [('bound', {0: 'title'})] and edges == [('31', 'title')]
    else:
        assert rows == [('bound', {0: 'self', 1: 'title'})]
        assert sorted(edges) == [('31', 'title'), ('Book', 'self')]


@pytest.mark.parametrize('identity, expected', [
    ('mirror=lambda obj:obj', 'instance'),
    ('def mirror(obj):return obj', 'instance'),
    ('def mirror(obj):return other(obj)', 'unknown'),
    ('def mirror(obj):touch();return obj', 'unknown'),
])
def test_identity_proof(tmp_path, identity, expected):
    text = identity + '\nclass Book:\n @mirror\n def show(this,title=0):return title\nBook().show(47)'
    graph = build(tmp_path, text)[0]
    method, rows, edges = bindings(graph)
    assert method == expected
    if expected == 'instance':
        assert (rows, edges) == ([('bound', {0: 'title'})], [('47', 'title')])
    else:
        assert (rows, edges) == ([('unknown', {})], [])


@pytest.mark.parametrize('body, expected', [
    ('def choose(b):\n if b:take()\n else:take()\nchoose(flag)', 'instance'),
    ('def choose(b):\n if b:return\n take()\nchoose(flag)', 'unknown'),
    ('def choose(b):\n if b:take();return\n take()\nchoose(flag)', 'instance'),
    ('def choose(b):\n if b:take()\n else:pass\nchoose(flag)', 'unknown'),
    ('def go(cb=take):cb()\ngo()', 'instance'),
    ('def go(cb=take):cb()\ngo(noop)', 'class'),
    ('def go():\n for x in []:take()\ngo()', 'class'),
    ('[take() for x in []]', 'class'),
    ('pending=(take() for x in [1])', 'class'),
    ('pending=(take() for x in [1])\nnext(pending)', 'unknown'),
    ('def later():\n take()\n yield 1\nnext(later())', 'unknown'),
    ('def skip():\n while False:take()\nskip()', 'class'),
    ('def later():\n take()\n yield 1\nlater()', 'class'),
    ('def make(cb):\n def run():cb()\n return run\na=make(noop)\nb=make(take)\na()\nb()', 'instance'),
    ('def make(cb):\n def run():cb()\n return run\na=make(noop)\nb=make(take)\na()', 'class'),
])
def test_receiver_exit_proof(tmp_path, body, expected):
    text = WRITER + 'def noop():pass\n' + body
    graph = build(tmp_path, text + ('\nR.show(Book(),47)' if expected == 'class' else '\nR.show(47)'))[0]
    assert graph.vs.select(label='operator', name='show')[0]['receiver_kind'] == expected
    method, rows, edges = bindings(graph)
    assert method == 'instance'
    if expected == 'unknown':
        assert (rows, edges) == ([('unknown', {})], [])
    elif expected == 'class':
        assert rows == [('bound', {0: 'self', 1: 'title'})]
        assert sorted(edges) == [('47', 'title'), ('Book', 'self')]
    else:
        assert (rows, edges) == ([('bound', {0: 'title'})], [('47', 'title')])


@pytest.mark.parametrize('action,expected', [
    ("go(**{'edit':noop})", 'class'),
    ("go(*[1,noop])", 'class'),
    ("def proxy(opts):go(**opts)\nproxy({'edit':take})", 'instance'),
    ("def choose():\n global cb\n old=cb\n cb=noop\n return old\ncb=take\ngo(*[1,choose()])", 'instance'),
    ("go(*(), **{})", 'instance'),
    ("go(*(2,), *[noop])", 'class'),
    ("go(*[2], **{'edit':noop})", 'class'),
    ("go(**{**{'edit':noop}, 'edit':take})", 'instance'),
    ("go(*[1,*[noop]])", 'class'),
    ("go(*[(cb:=noop), cb])", 'class'),
    ("go(*(1,noop), **{'note':take})", 'class'),
    ("def proxy(*items,**opts):go(*items,**opts)\nproxy(2,noop)", 'class'),
    ("def proxy(items,opts):go(*items,**opts)\nproxy((),{'edit':noop})", 'class'),
    ("def proxy(*items,**opts):go(*items,**opts)\nproxy(edit=noop)", 'class'),
    ("def proxy(items):go(*items)\nproxy(data)", 'unknown'),
    ("def proxy(opts):go(**opts)\nproxy(data)", 'unknown'),
    ("options={'edit':noop}\noptions['edit']=take\ngo(**options)", 'unknown'),
    ("items=[1,take]\nitems.pop()\nitems.append(noop)\ngo(*items)", 'unknown'),
    ("def proxy(*items,**opts):go(*items,**opts)\nproxy(**data)", 'unknown'),
    ("def proxy(*items,**opts):go(*items,**opts)\nproxy(*data)", 'unknown'),
    ("def skip(*items,**opts):pass\nskip(*data)", 'class'),
    ("take=noop\ngo(**data)", 'unknown'),
    ("take=noop\ngo(*data)", 'unknown'),
    ("go(**({'edit':take} if flag else {}))", 'instance'),
    ("go(**({'other':noop} if flag else {}))", 'instance'),
    ("go(*((1,take) if flag else ()))", 'instance'),
    ("go(*data)", 'unknown'),
    ("go(**data)", 'unknown'),
    ("go(*data,edit=noop)", 'class'),
    ("go(1,noop,**data)", 'class'),
    ("if False:go(*data)", 'class'),
    ("pending=(go(**data) for x in [1])", 'class'),
    ("def choose():\n take()\n return noop\ngo(*(0,choose()))", 'instance'),
])
def test_callback_unpack(tmp_path, action, expected):
    text = WRITER + 'def noop():pass\ndef go(key=1,edit=take,**rest):edit()\n' + action + '\nR.show(31)'
    graph = build(tmp_path, text)[0]
    assert graph.vs.select(label='operator', name='show')[0]['receiver_kind'] == expected
    if expected == 'unknown':
        assert bindings(graph) == ('instance', [('unknown', {})], [])
    else:
        ns = {'data': () if '*data,' in action else {}, 'flag': True}
        exec(text, ns)
        assert ns['R'].show(31) == (31 if expected == 'instance' else 5)
        param = 'title' if expected == 'instance' else 'self'
        assert bindings(graph) == ('instance', [('bound', {0: param})], [('31', param)])


@pytest.mark.parametrize('call,expected', [
    ("change(**{'edit':reset})", 'instance'),
    ("change(**{})", 'staticmethod'),
    ("change(**params)", 'unknown'),
])
def test_decorator_unpack(tmp_path, call, expected):
    text = ('from builtins import staticmethod as fixed\ndef reset():\n global fixed\n fixed=lambda x:x\n'
            'def noop():pass\ndef change(*,edit=noop):edit()\n' + call +
            '\nclass Book:\n @fixed\n def show(first,title=4):return title\nBook().show(23)')
    method, rows, edges = bindings(build(tmp_path, text)[0])
    assert method == expected
    if expected == 'unknown':
        assert rows == [('unknown', {})] and edges == []
    else:
        param = 'title' if expected == 'instance' else 'first'
        assert rows == [('bound', {0: param})] and edges == [('23', param)]


def test_nonlocal_unpack(tmp_path):
    text = (BOOK + 'def run(cb):cb()\ndef outer(options):\n R=Book\n def take():\n'
            '  nonlocal R\n  R=Book()\n run(**options)\n return R.show(31)')
    graph = build(tmp_path, text)[0]
    assert graph.vs.select(label='operator', name='show')[0]['receiver_kind'] == 'unknown'
    assert bindings(graph) == ('instance', [('unknown', {})], [])
