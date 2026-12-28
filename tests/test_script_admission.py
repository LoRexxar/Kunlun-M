"""合成页面的发现、派生、准入与图范围。"""
import os
from pathlib import Path

import django
import pytest

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings_ci')
django.setup()

from core.detection import Detection
from core.graph import graph_pipeline as gp
from core.pretreatment import Pretreatment
from utils.file import Directory


def prepare(root, files=None):
    files = files or Directory(str(root), []).collect_files()[0]
    pre = Pretreatment()
    pre.init_pre(str(root), files)
    pre.pre_ast_all(['javascript', 'typescript'])
    return pre


@pytest.mark.parametrize('src', ['https://invalid.test/book.js', '//host/a.js', '#part', '?v=1', '', '  '])
def test_nonlocal(tmp_path, src):
    for name in ('a.HTML', 'b.vue'):
        (tmp_path / name).write_text(f'<script src="{src}">let pages=3;</script>')
    assert not Detection(str(tmp_path), Directory(str(tmp_path), []).collect_files()[0]).language
    (tmp_path / 'Book.TS').write_text('let pages=71;')
    assert Detection(str(tmp_path), Directory(str(tmp_path), []).collect_files()[0]).language == ['typescript']


def test_mixed_page(tmp_path):
    origin = tmp_path / 'book.html'
    script = tmp_path / 'info page.js'
    script.write_text('let size=77;')
    origin.write_text('<script src="//host/book.js"></script>\n'
                      '<script src="info%20page.js?v=2"></script>\n'
                      '<script src="info%20page.js#top"></script>\n'
                      '<script type="text/javascript; charset=utf-8">let total=42;</script>')
    pre = prepare(tmp_path)
    try:
        ctx = pre.parse_context
        a, b, c = ctx.script_units[str(origin)]
        assert a['path'] == b['path'] == str(script)
        assert [unit['index'] for unit in (a, b, c)] == [1, 2, 3]
        assert ctx.derived[c['path']]['source_line'] == 4
        assert set(pre.pre_result) == {str(script), c['path']}
        graph = gp.build_ast_graph(files=pre.file_list, language=['javascript'],
                                   target_directory=str(tmp_path), parse_context=ctx)
        assert graph['scope_evidence']['success'] == 2
        assert sorted(v['name'] for v in graph.vs if v['label'] == 'const') == ['42', '77']
    finally:
        pre.close()


@pytest.mark.parametrize('ext', ['html', 'vue'])
@pytest.mark.parametrize('offset', [0, 20])
def test_placement(tmp_path, ext, offset):
    origin = tmp_path / ('book.' + ext)
    dense = 'let pages=0;' + 'pages++;' * 90
    # 第二段的换行是正文的一部分，不能当成宿主定位补行。
    origin.write_bytes(('\n' * offset + '<script>' + dense + '</script>\n'
                        '<script>\n\n' + dense + '</script>').encode())
    pre = prepare(tmp_path)
    try:
        ctx = pre.parse_context
        first, second = [u['path'] for u in ctx.script_units[str(origin)]]
        assert pre.pre_result[first].get('skip_reason') == 'compact'
        assert pre.pre_result[second]['ast_nodes']
        assert ctx.snapshot(second).text == '\n' * (offset + 3) + dense
        graph = gp.build_ast_graph(files=pre.file_list, language=['javascript'],
                                   target_directory=str(tmp_path), parse_context=ctx)
        scope = graph['scope_evidence']
        assert (scope['success'], scope['skipped']) == (1, 1)
        assert scope['files'][first]['reason'] == 'compact'
        assert scope['files'][second]['status'] == 'success'
        assert ctx.derived[second]['generated_start'] == offset + 2
        assert [v['lineno'] for v in graph.vs if v['label'] == 'const'] == [offset + 4]
    finally:
        pre.close()


@pytest.mark.parametrize('extra', [0, 1])
def test_utf8_limit(tmp_path, extra):
    from tools.languages import SOURCE_LIMIT
    text = 'const title="书";'
    body = text + '\n' * (SOURCE_LIMIT - len(text.encode()) + extra)
    origin = tmp_path / 'item.html'
    origin.write_bytes(('\n' * 35 + '<script>' + body + '</script>').encode())
    pre = prepare(tmp_path)
    try:
        ctx = pre.parse_context
        path, = ctx.derived
        reason = 'oversize' if extra else None
        assert ctx.snapshot(path).raw == ('\n' * 35 + body).encode()
        assert pre.pre_result[path].get('skip_reason') == reason
        graph = gp.build_ast_graph(files=pre.file_list, language=['javascript'],
                                   target_directory=str(tmp_path), parse_context=ctx)
        assert graph['scope_evidence']['files'][path]['reason'] == reason
        assert graph['scope_evidence']['success'] == 1 - extra
    finally:
        pre.close()


@pytest.mark.parametrize('name,excluded', [
    ('without-jquery-notes/book.js', False), ('notjqueryBook.ts', False),
    ('notjqueryBook.tsx', False), ('books-jquery-editor.js', False),
    ('not_node_modules/book.ts', False), ('shelf/bower_componentsX/pages.js', False),
    ('jquery-3.7.1.notes.js', False), ('jquery.js', True), ('jQuery-3.7.1.JS', True),
    ('node_modules/pages.tsx', True), ('bower_components/pages.js', True),
    ('book.min.js', True), ('book.min.ts', True), ('book.min.tsx', True),
])
def test_exact_exclusion(tmp_path, name, excluded):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('function pages(){return 17;}')
    lang = 'javascript' if path.suffix.lower() == '.js' else 'typescript'
    pre = prepare(tmp_path, [(path.suffix.lower(), {'list': [str(path)], 'count': 1})])
    try:
        reason = 'special' if excluded else None
        assert pre.pre_result[str(path)].get('skip_reason') == reason
        graph = gp.build_ast_graph(files=pre.file_list, language=[lang],
                                   target_directory=str(tmp_path), parse_context=pre.parse_context)
        assert graph['scope_evidence']['files'][str(path)]['reason'] == reason
        assert [v['name'] for v in graph.vs if v['label'] == 'const'] == ([] if excluded else ['17'])
    finally:
        pre.close()
