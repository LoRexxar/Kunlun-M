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
