"""普通书目语法的实际图关系。"""
import os

import django
import pytest

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings_ci')
django.setup()

from core.graph import graph_pipeline as p, semantic_view, workspace


@pytest.fixture
def build(tmp_path, monkeypatch):
    monkeypatch.setattr(workspace, 'WORKSPACE_ROOT', str(tmp_path / 'store'))

    def make(**sources):
        files = []
        langs = []
        for name, code in sources.items():
            ext = name.split('_')[0]
            path = tmp_path / (name + '.' + ext)
            path.write_text(('<?php ' if ext == 'php' else '') + code, encoding='utf8')
            files.append((path.suffix, {'list': [str(path)]}))
            langs.append('python' if ext == 'py' else ext)
        graph = p.build_ast_graph(files=files, language=list(dict.fromkeys(langs)),
                                  target_directory=str(tmp_path))
        assert not p.graph_build_issue(graph)
        return graph
    return make


def pairs(g, label):
    return [(g.vs[e.source], g.vs[e.target]) for e in g.es if e['label'] == label]


@pytest.mark.parametrize('call,target', [('caption', 'South\\caption'), ('\\North\\CAPTION', 'North\\caption'),
                                         ('readIt', 'North\\caption'), ('other', 'other')])
def test_b1_namespace(build, call, target):
    g = build(php_a='namespace North; function caption(){return "River";}',
              php_b='namespace South; use function North\\caption as readIt; '
                    'function caption(){return "Field";} function show(){return ' + call + '();}',
              php_c='function other(){return "Garden";}')
    assert [(a['name'], b['fullname']) for a, b in pairs(g, 'use')] == [(call, target)]
    assert ('show', target) in [(a['name'], b['fullname']) for a, b in pairs(g, 'cg')]
    expected = {'North\\caption': 'River', 'South\\caption': 'Field', 'other': 'Garden'}[target]
    assert [a['name'] for a, b in pairs(g, 'dfg') if b['name'] == call and a['label'] == 'const'] == [repr(expected)]


def children(g, v):
    return {e['role']: g.vs[e.target] for e in g.es.select(_source=v.index, label_eq='ast')}


@pytest.mark.parametrize('expr', ['books[0]', 'books[:1]', 'books(0)'])
def test_b2_index(build, expr):
    g = build(py='def books(i): return "River"\ndef show(books): return ' + expr)
    if expr == 'books(0)':
        assert [(a['name'], b['name']) for a, b in pairs(g, 'use')] == [('books', 'books')]
        assert any(a['name'] == "'River'" and b['name'] == 'books' for a, b in pairs(g, 'dfg'))
        return
    assert not pairs(g, 'use')
    assert not any(a['name'] == 'show' for a, b in pairs(g, 'cg'))
    assert not any(a['name'] == "'River'" and b['name'] == 'books[...]' for a, b in pairs(g, 'dfg'))
    op = g.vs.find(name='books[...]')
    assert children(g, op)['container']['name'] == 'books'
    if expr == 'books[0]':
        assert children(g, op)['index']['name'] == '0'


@pytest.mark.parametrize('expr,rhs', [('$out=$b?->title', 'title'), ('$out=($b?->title)', 'title'),
                                      ('(($out=$b))?->title', '$b'), ('$out=$b?->label()', 'label'),
                                      ('$out=$b?->owner->title', 'title'), ('$out=$b->title', 'title')])
def test_b3_access(build, expr, rhs):
    g = build(php=expr + ';')
    assign = g.vs.find(label='operator', name='$out')
    assert children(g, assign)['rhs']['name'] == rhs
    members = g.es.select(label_eq='member')
    assert bool(members)
    assert bool(members[0].attributes().get('nullsafe')) == ('?->' in expr)
