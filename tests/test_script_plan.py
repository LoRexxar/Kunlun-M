"""同一输入切换计划时，按当前分片范围判定是否可复用。"""
import os

import django
import pytest

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings_ci')
django.setup()

from core.graph import graph_pipeline as gp, workspace
from core.pretreatment import Pretreatment
from utils.file import Directory


@pytest.mark.parametrize('first', [True, False])
@pytest.mark.parametrize('gap', [True, False])
def test_scope_switch(tmp_path, monkeypatch, first, gap):
    root = tmp_path / 'books'
    root.mkdir()
    monkeypatch.setattr(workspace, 'WORKSPACE_ROOT', str(tmp_path / 'graphs'))
    (root / 'count.ts').write_text('let a:number=71;')
    (root / 'book.js').write_text('let b=25;')
    (root / 'extra.mjs').write_text('let c=32;')
    (root / 'a.html').write_text('<script src="extra.mjs"></script>' * 2 if gap else '<p>book</p>')

    def build(mixed):
        files = Directory(str(root), []).collect_files()[0]
        pre = Pretreatment()
        pre.init_pre(str(root), files)
        try:
            pre.pre_ast_all(['typescript', 'javascript'] if mixed else ['typescript'])
            digest = gp.scan_input_digest(str(root), files, pre.parse_context)
            graph = gp.build_ast_graph(files=files, language=['typescript'],
                                       target_directory=str(root), parse_context=pre.parse_context)
            return digest, graph
        finally:
            pre.close()

    before, graph = build(first)
    after, actual = build(not first)
    gp.save_scan_graph(graph, 413, str(root), ['typescript'], before, len(before.catalog),
                       roster=['typescript'], owner='books')
    assert gp.load_cached_graph(str(root), 'typescript', before)[0] is not None
    hit, _ = gp.load_cached_graph(str(root), 'typescript', after)
    if gap:
        assert graph['scope_evidence'] != actual['scope_evidence']
        assert hit is None
        assert gp.load_cached_graph(str(root), 'typescript', str(after))[0] is None
    else:
        assert hit['scope_evidence'] == actual['scope_evidence']
