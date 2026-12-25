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
    digest = p.scan_input_digest(str(tmp_path), files)
    for _ in range(2):
        hot, info = p.load_cached_graph(str(tmp_path), 'javascript', digest)
        assert info['scan_id'] == 909 and hot['scope_evidence'] == cov

