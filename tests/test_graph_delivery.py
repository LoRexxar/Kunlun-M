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


@pytest.mark.parametrize('names,counts', [([], (0, 0, 0)), (['compact.js'], (1, 0, 1)),
                                         (['full.js'], (1, 1, 0)), (['full.js','compact.js'], (2, 1, 1))])
def test_scope(tmp_path, names, counts):
    (tmp_path / 'compact.js').write_text('function price(){return 3;}')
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

