"""普通书目图构建、复用与读取契约。"""
import os
from types import SimpleNamespace
from unittest.mock import Mock

import django
import pytest

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings_ci')
django.setup()

from core.graph import graph_pipeline as p, workspace
from core.parse_context import ParseContext
from web.result_occurrences import _source_lines


@pytest.fixture(autouse=True)
def isolate(monkeypatch, tmp_path):
    monkeypatch.setattr(workspace, 'WORKSPACE_ROOT', str(tmp_path / 'store'))


def build(root, files, lang, task=None, ctx=None):
    return p.build_ast_graph(files=files, language=[lang], target_directory=str(root),
                             db_path=None, scan_id=task, parse_context=ctx)


@pytest.mark.parametrize('raw,text', [(b'# coding: latin1\r\nprice("caf\xe9")', 'price("café")'),
                                      (b'\xef\xbb\xbf# name\r\nprice(3)', 'price(3)')])
def test_frozen(tmp_path, raw, text):
    path = tmp_path / 'title.py'
    path.write_bytes(raw)
    files = [('.py', {'list': [path.name]})]
    row = SimpleNamespace(file_path=str(path), line_number=2)
    with ParseContext(str(tmp_path)) as ctx:
        p.scan_input_digest(str(tmp_path), files, ctx)
        path.write_text('# new\nprice(4)')
        assert dict(_source_lines([row], str(tmp_path), files)) == {(str(path), 2): text}
    assert ctx.closed


def test_zero(tmp_path):
    (tmp_path / 'notes.txt').write_text('title')
    g = build(tmp_path, [('.txt', {'list': ['notes.txt']})], 'javascript')
    assert not p.graph_build_issue(g)
    assert not list(g.es.select(label='crg'))
    g.add_edge(0, 0)
    assert p.graph_build_issue(g) == 'structure_invalid'


@pytest.mark.parametrize('names,counts', [
    ([], (0, 0, 0)), (['compact.js'], (1, 1, 0)),
    (['full.js'], (1, 1, 0)), (['full.js', 'compact.js'], (2, 2, 0)),
    (['compact.min.js'], (1, 0, 1)), (['full.js', 'compact.min.js'], (2, 1, 1)),
])
def test_scope(tmp_path, names, counts):
    for filename in ('compact.js', 'compact.min.js'):
        (tmp_path / filename).write_text('function price(){return 3;}')
    (tmp_path / 'full.js').write_text('function price(){\nreturn 3;\n}\n\n\n')
    files = [('.js', {'list': names + names})]
    graph = build(tmp_path, files, 'javascript', 909)
    assert graph['applicable_files'] == counts[1]
    cov = graph['scope_evidence']
    assert (cov['candidate'], cov['selected'], cov['skipped']) == counts
    assert cov['success'] + cov['failed'] == counts[1]
    digest = p.scan_input_digest(str(tmp_path), files, include_empty=True)
    for _ in range(2):
        hot, info = p.load_cached_graph(str(tmp_path), 'javascript', digest)
        assert info['scan_id'] == 909 and hot['scope_evidence'] == cov



def test_current(tmp_path):
    path = tmp_path / 'book.py'
    path.write_text('def edition_one():return 3')
    files = [('.py', {'list': [path.name]})]
    build(tmp_path, files, 'python', 910)
    digest = p.scan_input_digest(str(tmp_path), files, include_empty=True)
    for _ in range(2):
        assert p.load_cached_graph(str(tmp_path), 'python', digest)[1]['scan_id'] == 910
    path.write_text('def edition_two():return 4')
    changed = p.scan_input_digest(str(tmp_path), files)
    assert p.load_cached_graph(str(tmp_path), None, changed)[0] is None
    assert p.load_cached_graph(str(tmp_path))[0] is None
    from core.graph.graph_io import AstGraphIO
    assert 'edition_one' in AstGraphIO(workspace.get_scan_dir(910)).load().vs['name']


def test_environment(tmp_path, monkeypatch):
    from core import parse_context
    from dataclasses import replace
    (tmp_path / 'book.py').write_text('price=3')
    files = [('.py', {'list': ['book.py']})]
    build(tmp_path, files, 'python', 911)
    digest = p.scan_input_digest(str(tmp_path), files)
    config = parse_context.default_config('python')
    monkeypatch.setattr(parse_context, 'default_config', lambda lang: replace(config, options='changed'))
    g, info = p.load_cached_graph(str(tmp_path), 'python', digest)
    assert g is None and info['reason'] == 'parser_changed'


def test_session(tmp_path):
    from web.api import graph_session_manager as m
    path = tmp_path / 'book.py'
    files = [('.py', {'list': ['book.py']})]
    path.write_text('def first():return 1')
    build(tmp_path, files, 'python', 912)
    old, err = m.load_session(912)
    assert not err and 'first' in old.graph.vs['name']
    path.write_text('def second():return 2')
    build(tmp_path, files, 'python', 912)
    fresh = m.get_session(912)
    assert 'second' in fresh.graph.vs['name']
    assert 'first' in old.graph.vs['name']
    assert m.session_info()['loaded'][0]['generation'] == fresh.generation
    m.release_session(912)


def test_publish_during_read(tmp_path, monkeypatch):
    import subprocess
    import sys
    from web.api import graph_session_manager as m
    from core.graph.graph_io import AstGraphIO
    path = tmp_path / 'title.py'
    path.write_text('def previous():return 1')
    build(tmp_path, [('.py', {'list': ['title.py']})], 'python', 913)
    io = AstGraphIO(workspace.get_scan_dir(913))
    load = AstGraphIO.load
    snapshots = []

    def paused(reader):
        graph = load(reader)
        if reader.index_path == io.index_path and not snapshots:
            snapshots.append(graph)
            subprocess.run([sys.executable, '-B', '-c', """
import sys,django
django.setup()
from pathlib import Path
from core.graph import graph_pipeline as p, workspace
workspace.WORKSPACE_ROOT=sys.argv[1]
(Path(sys.argv[2])/'title.py').write_text('def latest():return 2')
p.build_ast_graph(files=[('.py',{'list':['title.py']})], language=['python'],
                  target_directory=sys.argv[2],scan_id=913)
""", str(workspace.WORKSPACE_ROOT), str(tmp_path)], check=True)
        return graph

    monkeypatch.setattr(AstGraphIO, 'load', paused)
    current, error = m.load_session(913)
    assert not error and current.generation == io.generation()
    assert 'previous' in snapshots[0].vs['name'] and 'latest' in current.graph.vs['name']
    import sqlite3
    with sqlite3.connect(io.index_path) as conn:
        conn.execute("UPDATE parts SET directory='broken'")
        conn.rollback()
    assert m.get_session(913) is current
    path.write_text('def newer():return 3')
    build(tmp_path, [('.py', {'list': ['title.py']})], 'python', 913)
    monkeypatch.setattr(AstGraphIO, 'load', lambda reader: None)
    assert m.get_session(913) is None and m.session_info()['errors'][913]
    m.release_session(913)


@pytest.mark.parametrize('call,targets', [('edit(stay)', ['apply']), ('edit(*(stay,))', ['apply']),
    ("edit(**{'apply':stay})", ['apply']), ('edit(*(stay,stay))', ['apply','other']),
    ('edit(stay,**opts)', []), ("edit(stay,**{'apply':stay})", [])])
def test_bindings(tmp_path, call, targets):
    from core.graph.normalizers.python.declarations import bind_call
    from core.graph.semantic_view import python_parameters
    (tmp_path / 'book.py').write_text('def stay():pass\ndef edit(apply,other=None):pass\n'+call)
    files = [('.py', {'list':['book.py']})]
    graph = build(tmp_path, files, 'python', 915)
    for _ in range(3):
        fn, = graph.vs.select(label='function', name='edit')
        op, = graph.vs.select(label='operator', name='edit')
        ids = python_parameters(graph, fn.index).ids
        edges = sorted(graph.vs[e.target]['name'] for e in graph.es if e['label']=='dfg'
                       and e.target in ids and graph.vs[e.source]['name']=='stay')
        assert edges == targets
        status, mapping = bind_call(graph, op.index, list(ids))
        assert status == ('bound' if targets else 'unknown' if 'opts' in call else 'invalid')
        if len(targets) == 1:
            assert mapping == {0:ids[0]}
        graph, info = p.load_cached_graph(str(tmp_path), 'python', p.scan_input_digest(str(tmp_path),files))
        assert info['scan_id']==915


def test_catalogue(tmp_path):
    from core.graph.graph_io import AstGraphIO
    names = {'book.py':'def shelf():return 1', 'list.php':'<?php function inventory(){return 2;}', 'note.txt':'old'}
    files = []
    for name, text in names.items():
        (tmp_path / name).write_text(text)
        files.append((os.path.splitext(name)[1], {'list':[name]}))
    for lang in ('python','php'):
        build(tmp_path, files, lang, 914)
    io = AstGraphIO(workspace.get_scan_dir(914))
    graph = io.load()
    assert sorted(n['name'] for n in graph.vs if n['label'].lower()=='file') == sorted(names)
    assert io.get_meta()['node_count']==graph.vcount()
    assert sorted(v['language'] for v in graph.vs if v['label']=='file') == ['php','python']
    for name, expected in [('note.txt',(True,True)),('book.py',(False,True)),('list.php',(False,False))]:
        (tmp_path/name).write_text('changed')
        d = p.scan_input_digest(str(tmp_path),files)
        assert tuple(p.load_cached_graph(str(tmp_path),lang,d)[0] is not None
                     for lang in ('python','php')) == expected


def test_ci_path():
    from pathlib import Path
    workflow = (Path(__file__).parents[1]/'.github/workflows/architecture-acceptance.yml').read_text()
    assert 'tools/graph_acceptance.py' in workflow
    assert 'push:' in workflow and 'pull_request:' in workflow


def test_api_refresh(tmp_path):
    from django.test import Client, override_settings
    from django.urls import path
    from web.api import graph_session_manager as m
    from web.api.views import GraphLoadApiView

    class Login:
        def __init__(self, get_response):
            self.respond = get_response

        def __call__(self, request):
            request.user = SimpleNamespace(is_authenticated=True)
            return self.respond(request)

    routes = type('Routes', (), {'urlpatterns':[path('books/', GraphLoadApiView.as_view())]})
    with override_settings(ROOT_URLCONF=routes, MIDDLEWARE=[__name__ + '.BookLogin'],
                           ALLOWED_HOSTS=['testserver']):
        globals()['BookLogin'] = Login
        client = Client()
        try:
            versions = []
            for title in ('first', 'second'):
                (tmp_path/'book.py').write_text(f'def {title}(): return 1')
                build(tmp_path, [('.py', {'list':['book.py']})], 'python', 926)
                for _ in range(2):
                    reply = client.post('/books/', {'scan_id':926}).json()
                    session = m.get_session(926)
                    assert reply['generation'] == session.generation
                    assert title in session.graph.vs['name']
                assert reply['message'] == 'Already loaded'
                versions.append(reply['generation'])
            assert versions[0] != versions[1]
        finally:
            m.release_session(926)
            globals().pop('BookLogin')


def test_partial_accounting(tmp_path):
    import hashlib
    from core.scan_receipts import aggregate_receipts
    from tools.fp_compare import compare
    names = ['kept.js', 'compact.min.js']
    (tmp_path/names[0]).write_text('function title(){\nreturn 3;\n}\n\n\n')
    (tmp_path/names[1]).write_text('function title(){return 3;}')
    scope = build(tmp_path, [('.js', {'list':names})], 'javascript')['scope_evidence']
    files = scope['files']
    facts = []
    for i, name in enumerate(names, 1):
        filename = str(tmp_path/name)
        facts.append(dict(id=i, language='javascript', scan_project_id=2, cvi_id='42',
                          vulfile_path=filename+':1', source_code='title',
                          version=hashlib.sha256((tmp_path/name).read_bytes()).hexdigest(), processed=True))
    def reconcile(seen, evidence):
        data = dict(vulnerabilities=seen, scope_files=files, coverage=evidence)
        payload = aggregate_receipts([('javascript', dict(code=1001, result=data), None)], 2, 1, str(tmp_path))
        n = len(seen)
        task = dict(payload, id=7, status='success', rows=seen, coverage=facts,
                    export=dict(file_sha256='a'*64, raw_rows=n, unique=n, task_id=7,
                                in_db=n, only_export=0, only_db=0))
        return [r['结果'] for r in compare(facts, [task])['逐项']]
    assert (scope['selected'], scope['skipped']) == (1, 1)
    assert files[str(tmp_path/names[1])]['reason'] == 'special'
    partial = dict(complete=False, execution_complete=True, scope=dict(scope, state='partial'))
    assert reconcile([], partial) == ['覆盖内未见', '缺覆盖证据']
    assert reconcile(facts[:1], partial) == ['仍见', '缺覆盖证据']
    assert reconcile([], {}) == ['缺覆盖证据'] * 2
    assert reconcile([], dict(complete=False)) == ['缺覆盖证据'] * 2
    # 两份都已选中时，矛盾的部分覆盖声明不能证明未见。
    names[1] = 'compact.js'
    (tmp_path/names[1]).write_text('function title(){return 3;}')
    full = build(tmp_path, [('.js', {'list': names})], 'javascript')['scope_evidence']
    assert (full['selected'], full['skipped']) == (2, 0)
    files = full['files']
    facts[1]['vulfile_path'] = str(tmp_path/names[1]) + ':1'
    conflict = dict(partial, scope=dict(full, state='partial'))
    assert reconcile([], conflict) == ['缺覆盖证据'] * 2



def test_shard_dependencies(tmp_path):
    from core.graph.graph_io import AstGraphIO
    import sqlite3
    import json
    files = []
    target = str(tmp_path)
    for name, text in [('book.py','def a():return 1'), ('list.php','<?php function b(){return 1;}'),
                       ('info.txt','old'), ('shared.txt','v1')]:
        (tmp_path/name).write_text(text)
        files.append((os.path.splitext(name)[1], dict(list=[name], shared=name=='shared.txt')))
    for lang in ('python', 'php'):
        build(tmp_path, files, lang, 928)
    io = AstGraphIO(workspace.get_scan_dir(928))
    before = io.generation()
    d = p.scan_input_digest(target, files)
    assert p.load_cached_graph(target, None, dict(python=d, php=d))[0] is not None
    assert p.load_cached_graph(target, None, dict(python=d))[0] is None
    assert p.load_cached_graph(target, None, d)[0] is None
    (tmp_path/'info.txt').write_text('new')
    updated = p.scan_input_digest(target, files)
    assert updated != d
    for lang in ('python', 'php'):
        cached, info = p.load_cached_graph(target, lang, updated)
        assert info['scan_id']==928 and cached is not None
        p.save_scan_graph(cached, 928, target, [lang], updated, info['file_count'])
    assert before != io.generation()
    with sqlite3.connect(io.index_path) as conn:
        directory = json.loads(conn.execute('SELECT data FROM catalog').fetchone()[0])
        assert len(directory)==4
        assert directory[str(tmp_path/'info.txt')][0] == updated.catalog[str(tmp_path/'info.txt')][0]
    for new in [files[:-1], files+[('.txt',dict(list=['extra.txt']))], files]:
        (tmp_path/'extra.txt').write_text('new path')
        (tmp_path/'shared.txt').write_text('v2')
        changed = p.scan_input_digest(target, new)
        for lang in ('python', 'php'):
            assert p.load_cached_graph(target, lang, changed)[0] is None


def test_partial_relation(tmp_path):
    from core.graph.normalizers.python.declarations import binding
    from core.graph.semantic_view import python_parameters
    (tmp_path/'cards.py').write_text('def edit(a,b,/,c=3):pass\nedit(*(1,2))\nedit(1,*unknown)')
    g = build(tmp_path, [('.py', {'list':['cards.py']})], 'python', 929)
    ids = python_parameters(g, g.vs.select(label='function', name='edit')[0].index).ids
    static, unknown = (binding(g, v.index, ids) for v in g.vs.select(label='operator',name='edit'))
    assert static.status=='bound'
    assert [(s.argument,s.member,t) for s,t in static.pairs] == [(0,0,ids[0]),(0,1,ids[1]),(None,None,ids[2])]
    assert static.pairs[-1][0].origin=='default'
    assert all(s.span for s,t in static.pairs[:2])
    assert unknown.status=='unknown' and unknown.reason
    assert [t for s,t in unknown.pairs]==[ids[0]]


def test_gate_rejects_empty_and_failure(monkeypatch):
    from tools import graph_acceptance as gate
    import sys
    import subprocess
    with pytest.raises(subprocess.CalledProcessError):
        gate.run([sys.executable, '-c', 'raise SystemExit(7)'])
    monkeypatch.setattr(sys,'argv',['gate'])
    with pytest.raises(SystemExit) as error:
        gate.main()
    assert error.value.code != 0
    monkeypatch.setattr(sys,'argv',['gate','--other',sys.executable])
    monkeypatch.setattr(gate,'run',lambda args:None)
    monkeypatch.setattr(subprocess,'check_output',lambda *args,**kwargs:b'')
    with pytest.raises(SystemExit) as error:
        gate.main()
    assert error.value.code != 0

def test_source_proof(tmp_path, monkeypatch):
    from unittest.mock import patch
    path = tmp_path / 'price.py'
    raw = b'\xef\xbb\xbf# price\r\nprice("caf\xc3\xa9")'
    files = [('.py', {'list':[path.name]})]
    rows = [SimpleNamespace(file_path=name, line_number=2) for name in (path.name, str(path))]
    path.write_bytes(raw)
    for attempt in range(3):
        with ParseContext(str(tmp_path)) as context:
            digest = p.scan_input_digest(str(tmp_path), files, context)
            if attempt:
                graph, info = p.load_cached_graph(str(tmp_path), 'python', digest)
                assert info['scan_id']==934
            else:
                graph = build(tmp_path, files, 'python', 934, context)
            path.write_text('# changed\nprice(4)')
            sources = context.source_index(files, graph['scope_evidence']['files'])
        with patch('builtins.open', side_effect=AssertionError):
            assert dict(_source_lines(rows, str(tmp_path), files, sources)) == {
                (name,2): 'price("café")' for name in (path.name,str(path))}
        with ParseContext(str(tmp_path)) as changed:
            p.scan_input_digest(str(tmp_path), files, changed)
            assert not changed.source_index(files, graph['scope_evidence']['files'])
        path.write_bytes(raw)


def test_missing_markers_and_edge_label(tmp_path):
    from core.graph.graph_io import AstGraphIO
    target = str(tmp_path)
    files = [('.py', {'list':['sale.py']})]
    (tmp_path/'sale.py').write_text('price=3')
    digest = p.scan_input_digest(target, files)
    for task, reason in enumerate(['parser_unverified', 'structure_invalid'], 935):
        g = build(tmp_path, files, 'python')
        if reason=='parser_unverified':
            del g['parser_identity']
        else:
            g.es[0]['label']=''
        p.save_scan_graph(g, task, target, ['python'], digest, 1)
        io = AstGraphIO(workspace.get_scan_dir(task))
        meta = io.get_meta()
        for _ in range(2):
            assert io.load() is not None
            cached, info = p.load_cached_graph(target, 'python', digest)
            assert cached is None and info['reason']==reason
        assert meta==io.get_meta()


def test_callback_and_binding(tmp_path):
    from core.graph.normalizers.python.declarations import binding
    from core.graph.semantic_view import python_parameters
    for i, call in enumerate(('edit(stay)', 'edit(*(stay,))', "edit(**{'apply':stay})")):
        code = """class Book:
    def show(self,title=5):return title
R=Book
def stay():pass
def take():
    global R
    R=Book()
def edit(apply=take):apply()
""" + call + "\nvalue=R.show(31)"
        namespace = {}
        exec(code, namespace)
        assert namespace['value']==5
        (tmp_path/'book.py').write_text(code)
        files = [('.py', {'list':['book.py']})]
        g = build(tmp_path, files, 'python', 937+i)
        for step in range(3):
            if step:
                g,info=p.load_cached_graph(str(tmp_path),'python',p.scan_input_digest(str(tmp_path),files))
                assert info['scan_id']==937+i
            for name, target in [('edit','apply'),('show','self')]:
                fn, = g.vs.select(label='function',name=name)
                op, = g.vs.select(label='operator',name=name)
                rel = binding(g,op.index,python_parameters(g,fn.index).ids)
                assert rel.status=='bound'
                pair, = [(s,t) for s,t in rel.pairs if s.origin=='argument']
                source,tid = pair
                assert g.vs[tid]['name']==target and source.span
                assert len(g.es.select(_source=source.node,_target=tid,label='dfg'))==1

def test_source_scope_and_lifetime(tmp_path):
    from unittest.mock import patch
    files = [('.py', {'list':['book.py']})]
    roots = [tmp_path/'first', tmp_path/'other']
    for i, root in enumerate(roots):
        root.mkdir()
        (root/'book.py').write_text(f'price({i})')
    row = SimpleNamespace(file_path='book.py', line_number=1)
    def read(root, sources=None):
        return list(_source_lines([row], str(root), files, sources))
    with ParseContext(str(roots[0])) as ctx:
        p.scan_input_digest(str(roots[0]), files, ctx)
        proof = ctx.source_index(files)
        assert read(roots[0]) == [(('book.py', 1), 'price(0)')]
        assert not read(roots[1])
        assert not read(roots[1], proof)
        assert not list(_source_lines([row], str(roots[0]), [], proof))
    (roots[0]/'book.py').write_text('price(99)')
    with patch('builtins.open', side_effect=AssertionError):
        assert not read(roots[0])
        assert read(roots[0], proof) == [(('book.py', 1), 'price(0)')]

def _partial_receipt(**changes):
    from core.scan_receipts import aggregate_receipts
    scope = dict(candidate=2, selected=1, success=1, failed=0, skipped=1, state='partial')
    files = {'book.py':dict(status='success', digest='a'*64), 'other.py':dict(status='skipped')}
    row = dict(id=1, language='python', scan_project_id=1, cvi_id='7', vulfile_path='book.py:1',
               version='a'*64, processed=True, source_code='price')
    cov = dict(complete=False, execution_complete=True, scope=scope, analysis_state='finished')
    cov.update(changes)
    payload = dict(code=1001, result=dict(vulnerabilities=[], scope_files=files, coverage=cov))
    agg = aggregate_receipts([('python', payload, None)], 2, 1, 'books')
    export = dict(file_sha256='b'*64, task_id=9, raw_rows=0, unique=0, in_db=0, only_export=0, only_db=0)
    return row, dict(agg, id=9, status='success', rows=[], coverage=[row], export=export)


@pytest.mark.parametrize('change', [dict(timeout=True), dict(analysis_state='failed'), dict(error='failed'),
    dict(pb_budget_tripped=True), dict(edges_complete=False), dict(incomplete_files=1),
    dict(analysis_warnings=['warning']), dict(status='failed'), dict(graph_issue='structure_invalid')])
def test_partial_conflicts(change):
    from tools.fp_compare import compare
    row, task = _partial_receipt(**change)
    assert task['result']['coverage']['coverage_state'] != 'partial'
    assert compare([row],[task])['逐项'][0]['结果']=='缺覆盖证据'
    for nested in (False,True):
        row, task = _partial_receipt()
        cov = task['result']['coverage']
        if nested:
            cov = cov['shards'][0]['coverage']
        cov.update(change)
        assert compare([row],[task])['逐项'][0]['结果']=='缺覆盖证据'


@pytest.mark.parametrize('declared,plan,valid', [('python',['python'],True),
    ('python,php',['python'],False), ('python,python',['python'],False),
    ('python',['python','php'],False), ('python',['python','python'],False)])
def test_partial_plan(declared,plan,valid):
    from tools.fp_compare import compare
    row, task = _partial_receipt()
    task['result']['language']=declared
    task['expected_shards']=plan
    assert compare([row],[task])['逐项'][0]['结果']==('覆盖内未见' if valid else '缺覆盖证据')
    task['rows']=[row]
    task['export'].update(raw_rows=1, unique=1, in_db=1)
    assert compare([row],[task])['逐项'][0]['结果']=='仍见'


def test_mixed_receipts(tmp_path, monkeypatch):
    for folder, filename, expected in [('books', 'compact.js', 'complete'),
                                       ('shelf', 'compact.min.js', 'partial'),
                                       ('jquery-guides', 'compact.min.js', 'partial')]:
        root = tmp_path / folder
        root.mkdir()
        monkeypatch.setattr(workspace, 'WORKSPACE_ROOT', str(tmp_path / ('store-' + folder)))
        _check_mixed_receipts(root, filename, expected)


def _check_mixed_receipts(tmp_path, filename, expected):
    from core.scan_receipts import aggregate_receipts
    files = []
    for path,text in [(filename,'price(1)'),('price.js','function p(){\nreturn 3;\n}\n\n\n'),('book.py','price=1')]:
        (tmp_path/path).write_text(text)
        files.append((os.path.splitext(path)[1],dict(list=[path])))
    digest=p.scan_input_digest(str(tmp_path), files)
    for i in range(3):
        shards=[]
        for lang in ('javascript','python'):
            if i:
                graph, info = p.load_cached_graph(str(tmp_path),lang,digest)
                assert info['scan_id']==986
            else:
                graph=build(tmp_path,files,lang,986)
            scope=graph['scope_evidence'].copy()
            records=scope.pop('files')
            skipped = int(lang == 'javascript' and expected == 'partial')
            count = 2 if lang == 'javascript' else 1
            assert (scope['candidate'], scope['selected'], scope['skipped']) == (count, count-skipped, skipped)
            scope.update(state='partial' if scope['skipped'] else 'full')
            cov=dict(complete=not scope['skipped'], execution_complete=True,scope=scope)
            shards.append((lang,dict(code=1001,result=dict(vulnerabilities=[],coverage=cov,scope_files=records)),None))
        result=aggregate_receipts(shards,3,3,str(tmp_path))
        assert result['code']==1001 and result['result']['coverage']['coverage_state']==expected
        if not i:
            first=result
        assert first==result

@pytest.mark.parametrize('shrink',[False, True])
def test_republish_without_catalog(tmp_path,shrink):
    import json
    import sqlite3
    from core.graph.graph_io import AstGraphIO
    target = str(tmp_path)
    files = [('.py',dict(list=['book.py'])),('.txt',dict(list=['notes.txt']))]
    book = tmp_path/'book.py'
    book.write_text('def original():return 1')
    (tmp_path/'notes.txt').write_text('note')
    build(tmp_path,files,'python',990)
    before=p.scan_input_digest(target,files)
    revised=files[:1] if shrink else files
    book.write_text('def revised():return 2')
    now=p.scan_input_digest(target,revised)
    g=build(tmp_path,revised,'python')
    p.save_scan_graph(g,990,target,['python'],str(now),1)
    io=AstGraphIO(workspace.get_scan_dir(990))
    with sqlite3.connect(io.index_path) as c:
        directory=json.loads(c.execute('SELECT data FROM catalog').fetchone()[0])
    assert set(directory) <= set(now.catalog)
    for _ in range(2):
        for digest in (now,str(now),{'python':now}):
            hot,info=p.load_cached_graph(target,None if isinstance(digest,dict) else 'python',digest)
            assert hot is not None and 'revised' in hot.vs['name']
    book.write_text('def original():return 1')
    assert p.load_cached_graph(target,'python',before)[0] is None
    assert p.load_cached_graph(target,None,{'python':now,'php':before})[0] is None
    assert 'revised' in io.load().vs['name']
    build(tmp_path,files,'python',990)
    assert 'original' in p.load_cached_graph(target,'python',before)[0].vs['name']
    assert p.load_cached_graph(target,'python',now)[0] is None


def test_prior_hash_not_current_manifest(tmp_path):
    from core.graph.sqlite_index import FileHash
    from core.graph.graph_io import AstGraphIO
    title=tmp_path/'title.py'
    title.write_text('def first():return 1')
    files=[('.py',dict(list=['title.py']))]
    build(tmp_path,files,'python',991)
    digest=p.scan_input_digest(str(tmp_path),files)
    assert p.load_cached_graph(str(tmp_path),None,digest)[0] is not None
    assert p.load_cached_graph(str(tmp_path),None,{'python':digest,'php':'a'})[0] is None
    hashes=FileHash(workspace.get_workspace_db())
    hashes.update_hash(str(title),p._compute_file_hash(str(title)),'python',991)
    (tmp_path/'price.py').write_text('price=3')
    assert p.load_cached_graph(str(tmp_path))[0] is None
    assert 'first' in AstGraphIO(workspace.get_scan_dir(991)).load().vs['name']

@pytest.mark.parametrize('call,status',[
    ('edit(1,2,3,**opts)','invalid'),('edit(1,apply=2,**opts)','invalid'),
    ('edit(**{1:2})','invalid'),("edit(**{'apply':1,None:2})",'invalid'),
    ('edit(*items,1,2,3)','invalid'),('edit(*items,extra=2)','invalid'),
    ('edit(*items,apply=2)','unknown'),('edit(1,**opts)','unknown'),
    ('edit(**{name:1})','unknown'),("edit(**{'apply':1})",'bound')])
def test_provable_conflicts(tmp_path,call,status):
    from core.graph.normalizers.python.declarations import binding
    from core.graph.semantic_view import python_parameters
    (tmp_path/'card.py').write_text('def edit(apply,other=1):return apply,other\n'+call)
    files=[('.py',dict(list=['card.py']))]
    g=build(tmp_path, files, 'python', 994)
    for step in range(3):
        if step:
            g, info=p.load_cached_graph(str(tmp_path),'python',p.scan_input_digest(str(tmp_path),files))
            assert info['scan_id']==994
        fn,=g.vs.select(label='function', name='edit')
        call_id=g.vs.select(label='operator',name='edit')[0].index
        ids=python_parameters(g,fn.index).ids
        result=binding(g,call_id,ids)
        assert result.status==status
        if status!='bound':
            assert result.reason
            assert not [e for e in g.es if e['label']=='dfg' and e.target in ids]
        if status=='invalid':
            assert not result.pairs


@pytest.mark.parametrize('params,call,status,pairs', [
    ('a, /', '**opts', 'invalid', []),
    ('a, /, **rest', '**opts', 'invalid', []),
    ('a, /, **rest', '3, **opts', 'unknown', [(0, None, 'a')]),
    ('*, title', '*items', 'invalid', []),
    ('*, title', '*items, title="X"', 'unknown', []),
    ('a, *, title', '1, *items', 'invalid', []),
    ('a, *, title', '1, **opts', 'unknown', [(0, None, 'a')]),
    ('a, /, *, title', '*items, **opts', 'unknown', []),
    ('a, /, b=1', '*items, a=1', 'invalid', []),
    ('a, b', '*items, a=1', 'invalid', []),
    ('a, b', '*items, b=1', 'unknown', []),
    ('a, b', '*items, **{"a":1}', 'invalid', []),
    ('a, b=1', '*items, **{"a":1}', 'unknown', []),
    ('a', '**{1:2}', 'invalid', []),
    ('a, /, b=1', '2, **{"b":1}', 'bound', [(0, None, 'a'), (1, 'b', 'b')]),
    ('a, b', '*(1,2)', 'bound', [(0, 0, 'a'), (0, 1, 'b')]),
    ('a, b', '*(1,2,3), **opts', 'invalid', []),
    ('a, *, b', '*items, **opts', 'unknown', []),
    ('book, price, *more', '*rows, book=4', 'invalid', []),
    ('book, price, *more', '*rows, book=4, **extra', 'unknown', []),
    ('book, price=None', '*rows, book=4', 'unknown', []),
    ('book, price=None', '*rows, 2, book=4', 'invalid', []),
    ('book, price=None', '*rows, *(2,), book=4', 'invalid', []),
    ('book, price=None', '*[1,*rows,2], price=3', 'invalid', []),
    ('book, price=None', '*[1,*rows], price=3', 'unknown', [(0, 0, 'book')]),
    ('book, price=None', '*[1,*(2,)]', 'bound', [(0, 0, 'book'), (0, 1, 'price')]),
    ('book, /, **extra', '7, book=4', 'bound', [(0, None, 'book'), (1, None, 'extra')]),
    ('book=None, /, **extra', 'book=4', 'bound', [(None, None, 'book'), (0, None, 'extra')]),
    ('book, **extra', '**{"book":1,"book":2}', 'bound', [(0, 'book', 'book')]),
    ('book, **extra', '*rows, book=4, **{"book":2}', 'invalid', []),
    ('book, price', '*rows, **{"book":2, **extra}, book=4', 'invalid', []),
    ('book, *, price=None', '*rows', 'unknown', []),
    ('book, *, price', '*rows, **extra', 'unknown', []),
    ('book, /, *rows, price, **rest', '**extra', 'invalid', []),
])
def test_unpack_feasibility(tmp_path, params, call, status, pairs):
    import ast
    from core.graph.normalizers.python.declarations import binding, bind_call, receiver_kinds
    from core.graph.semantic_view import python_parameters
    # 通过后续读取观察回放是否进入函数体。无解时不应应用写回。
    source = f"""class Book:
    def show(self, title=5): return title
R = Book
def edit({params}):
    global R
    R = Book()
edit({call})
R.show(31)
"""
    tree = ast.parse(source)
    observed = receiver_kinds(tree)[tree.body[-1].value]
    (tmp_path/'card.py').write_text(source)
    files = [('.py', dict(list=['card.py']))]
    g = build(tmp_path, files, 'python', 995)
    digest = p.scan_input_digest(str(tmp_path), files)
    for step in range(3):
        if step:
            g, info = p.load_cached_graph(str(tmp_path), 'python', digest)
            assert info['scan_id'] == 995
        fn, = g.vs.select(label='function', name='edit')
        op, = g.vs.select(label='operator', name='edit')
        ids = python_parameters(g, fn.index).ids
        result = binding(g, op.index, ids)
        assert result.status == status
        assert [(s.argument, s.member, g.vs[t]['name']) for s, t in result.pairs] == pairs
        assert observed == ('class' if status == 'invalid' else 'instance')
        show, = g.vs.select(label='operator', name='show')
        assert show['receiver_kind'] == observed
        if status != 'bound':
            assert result.reason and bind_call(g, op.index, ids) == (status, {})
            assert not [e for e in g.es if e['label'] == 'dfg' and e.target in ids]


@pytest.mark.parametrize('target,method,receiver', [
    ('Book', '__init__', True), ('Book().edit', 'edit', None),
])
def test_unpack_receiver(tmp_path, target, method, receiver):
    from core.graph.normalizers.python.declarations import binding
    from core.graph.semantic_view import python_parameters
    (tmp_path/'card.py').write_text(
        f'class Book:\n def {method}(owner, price, /, *, note=None): pass\n'
        f'{target}(**opts)\n{target}(4, **opts)\n{target}(*(4,))\n')
    g = build(tmp_path, [('.py', dict(list=['card.py']))], 'python')
    fn, = g.vs.select(label='function', name=method)
    ids = python_parameters(g, fn.index).ids
    calls = g.vs.select(label='operator', name='Book' if receiver else 'edit')
    results = [binding(g, op.index, ids, receiver=receiver) for op in calls]
    assert [r.status for r in results] == ['invalid', 'unknown', 'bound']
    assert [[(s.origin, t) for s, t in r.pairs] for r in results] == [
        [], [('receiver', ids[0]), ('argument', ids[1])],
        [('receiver', ids[0]), ('argument', ids[1]), ('default', ids[2])]]


@pytest.mark.parametrize('signature,arguments,status,expected', [
    ('sku, qty', '*rows, **{"sku":8}', 'invalid', []),
    ('sku, qty', '*rows, **{**{**{"sku":8}}}', 'invalid', []),
    ('sku, qty', '*rows, **{**{"qty":8}}', 'unknown', []),
    ('sku, qty', '*rows, **{**{"sku":8}, **opts}', 'unknown', []),
    ('sku, qty', '*rows, **{**{"sku":8}, **opts}, sku=3', 'invalid', []),
    ('sku, qty', '*rows, **{**opts, **{"sku":8}}, sku=3', 'invalid', []),
    ('sku, qty', '**{**{"sku":8, "qty":5}}, **{"sku":3}', 'invalid', []),
    ('*, qty', '**{**{**{}}}', 'invalid', []),
    ('*, qty=None', '**{**{}}', 'bound', [('qty', None, None, 'None')]),
    ('*, qty', '**{**{"qty":14}}', 'bound', [('qty', 0, 'qty', '14')]),
    ('sku, /, **extras', '9, **{**{"sku":14}}', 'bound',
     [('sku', 0, None, '9'), ('extras', 1, 'sku', '14')]),
    ('sku, /', '*rows, **{**{"sku":14}}, **opts', 'invalid', []),
    ('**extras', '**{**{**{3:14}}, **opts}', 'invalid', []),
    ('**extras', '**{**opts, **{None:14}}', 'invalid', []),
    ('**extras', '**{**{"sku":14}, **opts}', 'unknown', []),
    ('**extras', '**{**opts, **{"sku":14}}', 'unknown', []),
    ('**extras', '**{**{"sku":14, "qty":12}, "sku":15}', 'bound',
     [('extras', 0, 'sku', '15'), ('extras', 0, 'qty', '12')]),
    ('**extras', '**{"sku":15, **{**{"qty":12, "sku":14}}}', 'bound',
     [('extras', 0, 'sku', '14'), ('extras', 0, 'qty', '12')]),
    ('book', '{(-1,):3}', 'bound', [('book', 0, None, '{(-1,):3}')]),
    ('book', '**{"book":{-2: 3}}', 'bound', [('book', 0, 'book', '{-2: 3}')]),
    ('sku', '{**{3:14}}', 'bound', [('sku', 0, None, '{**{3:14}}')]),
])
def test_nested_keyword_sources(tmp_path, signature, arguments, status, expected):
    import ast
    from core.graph.normalizers.python.declarations import binding, bind_call, receiver_kinds
    from core.graph.semantic_view import python_arguments, python_parameters
    source = f"""class Book:
    def show(self): pass
current = Book
def record({signature}):
    global current
    current = Book()
record({arguments})
current.show()
"""
    tree = ast.parse(source)
    observed = receiver_kinds(tree)[tree.body[-1].value]
    assert observed == ('class' if status == 'invalid' else 'instance')
    (tmp_path/'card.py').write_text(source)
    files = [('.py', dict(list=['card.py']))]
    graph = build(tmp_path, files, 'python', 996)
    digest = p.scan_input_digest(str(tmp_path), files)
    for step in range(3):
        if step:
            graph, info = p.load_cached_graph(str(tmp_path), 'python', digest)
            assert info['scan_id'] == 996
        fn, = graph.vs.select(label='function', name='record')
        call, = graph.vs.select(label='operator', name='record')
        ids = python_parameters(graph, fn.index).ids
        result = binding(graph, call.index, ids)
        assert result.status == bind_call(graph, call.index, ids)[0] == status
        assert graph.vs.select(label='operator', name='show')[0]['receiver_kind'] == observed
        assert len(result.pairs) == len(expected)
        for (s, target), (name, arg, member, text) in zip(result.pairs, expected, strict=True):
            assert (graph.vs[target]['name'], s.argument, s.member) == (name, arg, member)
            if s.origin == 'argument':
                line, start, end_line, end = s.span
                assert line == end_line == 7
                assert source.splitlines()[6][start:end] == text
                if member is not None:
                    assert graph.vs[s.node]['name'] == text
                else:
                    assert python_arguments(graph, call.index).items[arg].root_id == s.node
                assert len(graph.es.select(_source=s.node, _target=target, label='dfg')) == 1
            else:
                assert s.origin == 'default' and graph.vs[s.node]['name'] == text
        if status != 'bound':
            assert not [e for e in graph.es if e['label'] == 'dfg' and e.target in ids]


@pytest.mark.parametrize('inner,last', [
    ('"price":21, **opts', None),
    ('**opts, "price":21', '21'),
    ('"price":21, **opts, "price":22', '22'),
])
def test_nested_mapping_evidence(tmp_path, inner, last):
    from core.graph.normalizers.python.declarations import _mapping_sources, _SPREAD, binding
    from core.graph.semantic_view import python_arguments, python_parameters
    line = 'record(**{**{**{' + inner + '}}})'
    (tmp_path/'book.py').write_text('def record(**books): pass\n' + line)
    g = build(tmp_path, [('.py', dict(list=['book.py']))], 'python')
    fn, = g.vs.select(label='function', name='record')
    call, = g.vs.select(label='operator', name='record')
    ids = python_parameters(g, fn.index).ids
    slot, = python_arguments(g, call.index).items
    root = slot.root_id
    for depth in range(3):
        mapping = _mapping_sources(g, root, slot.arg_index)
        assert _SPREAD in mapping and 'price' in mapping
        value = mapping['price']
        if last is None:
            assert value is None
        else:
            assert (value.argument, value.member, g.vs[value.node]['name']) == (0, 'price', last)
            col = line.index(last)
            assert value.span == (2, col, 2, col + len(last))
        if depth < 2:
            edge, = [e for e in g.vs[root].out_edges() if e['label'] == 'ast']
            assert edge['mapping_kind'] == 'unpack' and int(edge['mapping_index']) == 0
            root = edge.target
    assert binding(g, call.index, ids).reason == 'keywords'
    g.vs[root]['mapping_count'] = None
    broken = binding(g, call.index, ids)
    assert (broken.status, broken.reason, broken.pairs) == ('unknown', 'mapping', ())


@pytest.mark.parametrize('key,kind,status', [
    ('-12', 'non_string', 'invalid'),
    ('+3.5', 'non_string', 'invalid'),
    ('-7j', 'non_string', 'invalid'),
    ('()', 'non_string', 'invalid'),
    ('("book",)', 'non_string', 'invalid'),
    ('(token, 3)', 'non_string', 'invalid'),
    ('None', 'non_string', 'invalid'),
    ('("book")', 'entry', 'bound'),
    ('-token', 'dynamic_key', 'unknown'),
    ('token.name', 'dynamic_key', 'unknown'),
])
@pytest.mark.parametrize('nested', [False, True])
def test_keyword_key_evidence(tmp_path, key, kind, status, nested):
    import ast
    from core.graph.normalizers.python.declarations import binding, bind_call, receiver_kinds
    from core.graph.semantic_view import python_parameters
    package = '{' + key + ': 45}'
    if nested:
        package = '{**{**' + package + '}}'
    source = f"""class Item:
    name = "book"
    def __neg__(self): return self.name
    def show(self): pass
token = Item()
owner = Item
def save(**options):
    global owner
    owner = Item()
save(**{package})
owner.show()
"""
    tree = ast.parse(source)
    receiver = receiver_kinds(tree)[tree.body[-1].value]
    (tmp_path/'entry.py').write_text(source)
    files = [('.py', dict(list=['entry.py']))]
    g = build(tmp_path, files, 'python', 997)
    for step in range(3):
        if step:
            g, info = p.load_cached_graph(str(tmp_path), 'python', p.scan_input_digest(str(tmp_path), files))
            assert info['scan_id'] == 997
        fn, = g.vs.select(label='function', name='save')
        call, = g.vs.select(label='operator', name='save')
        ids = python_parameters(g, fn.index).ids
        result = binding(g, call.index, ids)
        kinds = [e.attributes().get('mapping_kind') for e in g.es]
        assert kinds.count(kind) == 1
        assert result.status == bind_call(g, call.index, ids)[0] == status
        assert g.vs.select(label='operator', name='show')[0]['receiver_kind'] == receiver
        assert receiver == ('class' if status == 'invalid' else 'instance')
        if status == 'invalid':
            assert result.reason == 'non_string_key'
        if status != 'bound':
            assert not result.pairs and not bind_call(g, call.index, ids)[1]
            assert not [e for e in g.es if e['label'] == 'dfg' and e.target in ids]

@pytest.mark.parametrize("directory", ["books", "shelf.min.js", "shelf.min.css", "jquery-guides",
                                       "node_modules-neighbor", "node_modules", "bower_components"])
@pytest.mark.parametrize("lang,filename,body", [
    ("python", "jquery_notes.py", "price=1"),
    ("go", "book.go", "package books\nfunc count() int {return 3}\n"),
    ("javascript", "book.js", "function pick(){return 1;}"),
    ("typescript", "book.ts", "function pick():number{return 1;}"),
])
def test_directory_scope(tmp_path, directory, lang, filename, body):
    folder = tmp_path / directory
    folder.mkdir()
    f = folder / filename
    f.write_bytes(body.encode())
    files = [(f.suffix, dict(list=[str(f)], count=1))]
    graph = build(tmp_path, files, lang, 941)
    scope = graph["scope_evidence"]
    excluded = directory in ("node_modules", "bower_components")
    assert (scope["success"], scope["skipped"]) == (int(not excluded), int(excluded))
    record, = scope["files"].values()
    assert record["reason"] == ("special" if excluded else None)
    digest = p.scan_input_digest(str(tmp_path), files, include_empty=True)
    hit, info = p.load_cached_graph(str(tmp_path), lang, digest)
    assert info["scan_id"] == 941 and hit["scope_evidence"] == scope


@pytest.mark.parametrize('folder,old_skip,compatible', [
    ('jquery-guides', True, False), ('node_modules', False, False),
    ('shelf', False, True), ('bower_components', True, True),
])
def test_mixed_selection(tmp_path, monkeypatch, folder, old_skip, compatible):
    # 仅替换建图时的旧非脚本选件，真实保存后用当前判据热读。
    sub = tmp_path / folder
    sub.mkdir()
    (sub / 'price.py').write_text('value=3')
    (tmp_path / 'page.min.js').write_text('function amount(){return 9;}')
    (tmp_path / 'item.js').write_text('function price(){return 1;}')
    files = [('.py', {'list': [str(sub / 'price.py')]}),
             ('.js', {'list': ['item.js', 'page.min.js']})]
    langs = ['javascript', 'python']
    root = str(tmp_path)
    digest = p.scan_input_digest(root, files, include_empty=True)
    with monkeypatch.context() as old:
        old.setattr(p, 'dependency_path', lambda path: old_skip)
        graph = p.build_ast_graph(files=files, language=langs, target_directory=root,
                                  scan_id=733, input_digest=digest)
    assert graph['scope_evidence']['selected'] == 2 - old_skip
    for _ in range(2):
        hit, info = p.load_cached_graph(root, langs, digest)
        if compatible:
            assert hit['scope_evidence'] == graph['scope_evidence']
        else:
            assert hit is None and info['reason'] == 'selection_changed'
