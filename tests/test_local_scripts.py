"""本地页面引用、实体归属和脚本覆盖。"""
import os
from pathlib import Path

import django
import pytest

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings_ci')
django.setup()

from core.detection import Detection
from core.graph import graph_pipeline as gp
from core.pretreatment import Pretreatment
from tools.input_manifest import applicable, freeze
from utils.file import Directory


def inspect_inputs(root, languages=None, pages_only=False):
    files = Directory(str(root), []).collect_files()[0]
    if pages_only:
        files = [entry for entry in files if entry[0] == '.html']
    pre = Pretreatment()
    pre.init_pre(str(root), files)
    ctx = pre.parse_context
    detected = Detection(str(root), files, ctx).language
    plan = languages or detected
    pre.pre_ast_all(plan)
    doc = freeze(ctx, files, 1, 2, 'attempt', plan)
    return pre, detected, doc


@pytest.mark.parametrize('suffix', ['TS', 'tsx', 'JS'])
@pytest.mark.parametrize('pages_only', [False, True])
def test_reference_identity(tmp_path, suffix, pages_only):
    for folder in ['one', 'two']:
        (tmp_path / folder).mkdir()
        (tmp_path / folder / ('A B.' + suffix)).write_text('let pages=31;')
    link = '<script src="one/A%20B.' + suffix + '?v=1#chapter"></script>'
    (tmp_path / 'book.html').write_text(link + link + link.replace('one/', 'two/'))
    pre, detected, doc = inspect_inputs(tmp_path, pages_only=pages_only)
    try:
        lang = 'javascript' if suffix == 'JS' else 'typescript'
        assert detected == [lang]
        units, = doc['script_units'].values()
        assert len(units) == 3 and units[0]['path'] == units[1]['path'] != units[2]['path']
        assert len(applicable(doc, lang)) == len(pre.pre_result) == 2
        graph = gp.build_ast_graph(files=pre.file_list, language=[lang],
                                   target_directory=str(tmp_path), parse_context=pre.parse_context)
        assert graph['scope_evidence']['success'] == 2
        assert [v['name'] for v in graph.vs if v['label'] == 'const'] == ['31', '31']
    finally:
        pre.close()


@pytest.mark.parametrize('reverse', [True, False])
@pytest.mark.parametrize('ext,other', [('js', 'ts'), ('ts', 'js')])
def test_reference_weight(tmp_path, reverse, ext, other):
    entries = [('one.' + other, 'let a=34;'), ('two.' + other, 'let b=56;'),
               ('book.' + ext, 'let p=11;')]
    entries += [(name, f'<script src="book.{ext}"></script>') for name in ('a.html', 'b.vue')]
    for name, text in entries[::(-1 if reverse else 1)]:
        (tmp_path / name).write_text(text)
    pre, detected, doc = inspect_inputs(tmp_path)
    try:
        assert detected == (['typescript', 'javascript'] if ext == 'js' else ['javascript', 'typescript'])
        assert [len(applicable(doc, lang)) for lang in detected] == [2, 1]
        assert len(doc['script_units']) == 2
    finally:
        pre.close()

@pytest.mark.parametrize('suffix', ['.jsx', '.cjs', '.mjs', ''])
def test_unsupported_reference(tmp_path, suffix):
    page = tmp_path / 'book.html'
    source = tmp_path / ('source' + suffix)
    source.write_text('let p=99;')
    (tmp_path / 'unused.mjs').write_text('let p=48;')
    link = f'<script src="{source.name}"></script>'
    page.write_text(link)
    assert Detection(str(tmp_path), Directory(str(tmp_path), []).collect_files()[0]).language == []
    page.write_text(link + link + '\n<script>let p=4;</script>')
    pre, detected, doc = inspect_inputs(tmp_path)
    try:
        assert detected == ['javascript']
        assert len(applicable(doc, 'javascript')) == 2
        a, b, _ = doc['script_units'][str(page)]
        assert a['reason'] == b['reason'] == 'unsupported'
        assert a['path'] == b['path'] == str(source)
        assert str(source) not in pre.pre_result
        graph = gp.build_ast_graph(files=pre.file_list, language=detected,
                                   target_directory=str(tmp_path), parse_context=pre.parse_context)
        scope = graph['scope_evidence']
        assert (scope['skipped'], scope['success']) == (1, 1)
        assert scope['files'][str(source)]['reason'] == 'unsupported'
        assert [(v['name'], v['lineno']) for v in graph.vs if v['label'] == 'const'] == [('4', 2)]
    finally:
        pre.close()

def test_page_cache_identity(tmp_path):
    from copy import deepcopy

    (tmp_path / 'index.html').write_text('<script src="page.mjs"></script>\n<script>let n=5;</script>')
    (tmp_path / 'page.mjs').write_text('let n=7;')
    pre, _, doc = inspect_inputs(tmp_path)
    try:
        context = pre.parse_context
        units = deepcopy(context.script_units)
        digest = gp.scan_input_digest(str(tmp_path), pre.file_list, context)
        for references in units.values():
            for item in references:
                if item['kind'] == 'external':
                    for key in ('source_line', 'coverage_language', 'reason', 'language'):
                        item.pop(key)
        context.script_units = units
        original = gp.scan_input_digest(str(tmp_path), pre.file_list, context)
        for language in ['python', 'php', 'java']:
            assert original.dependency(language) == digest.dependency(language)
        assert doc['script_units'][str(tmp_path / 'index.html')][0]['reason'] == 'unsupported'
    finally:
        pre.close()
