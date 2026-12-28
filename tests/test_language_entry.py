"""合成书目文件的发现、规则归属和语法选择。"""
import os

import django
import pytest

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings_ci')
django.setup()

from core.detection import Detection
from core.graph import graph_pipeline as gp
from core.pretreatment import Pretreatment, normalize_language
from core.rule import Rule
from tools.input_manifest import applicable
from utils.file import Directory


def collect(root):
    return Directory(str(root), []).collect_files()[0]


@pytest.mark.parametrize('reverse', [False, True])
def test_languages(tmp_path, reverse):
    owners = dict(c='c', cpp='cpp', cs='csharp', lua='lua', rs='rust', kt='kotlin',
                  js='javascript', ts='typescript', rb='ruby', go='go')
    for ext in sorted(owners, reverse=reverse):
        (tmp_path / ('book.' + ext)).write_text(' ')
    files = collect(tmp_path)
    assert sorted(Detection(str(tmp_path), files).language) == sorted(owners.values())
    assert normalize_language(['C#', 'cs', 'csharp', 'C++', 'cpp', 'nodejs', 'js']) == [
        'csharp', 'cpp', 'javascript']
    doc = {'files': {k: {'path': 'book.' + k} for k in owners}}
    for ext, lang in owners.items():
        assert applicable(doc, lang) == {ext}


@pytest.mark.parametrize('suffix,body,plan', [
    ('jar', '', ['java']), ('class', '', ['java']), ('java', 'class Book {}', ['java']),
    ('vue', '<script>let pages=7</script>', ['javascript']),
    ('html', '<script src="book.js"></script>', ['javascript']),
    ('html', '<script type="application/json">{}</script>', []),
    ('xml', '<book/>', []), ('txt', 'summary', []),
])
def test_discovery(tmp_path, suffix, body, plan):
    (tmp_path / ('summary.' + suffix)).write_text(body)
    assert Detection(str(tmp_path), collect(tmp_path)).language == plan


def test_rules(monkeypatch):
    seen = []
    original = Rule.list_parse

    def read(rule):
        seen.append(os.path.basename(rule.rules_path))
        return original(rule)

    monkeypatch.setattr(Rule, 'list_parse', read)
    monkeypatch.setattr(os, 'mkdir', lambda *a, **k: pytest.fail('规则发现不能创建目录'))
    rules = Rule(['cpp', 'c', 'node', 'js', 'javascript'])
    assert seen == ['base', 'c', 'javascript', 'nodejs']
    assert {module.__name__.split('.')[1] for module in rules.rules().values()} == set(seen)


def test_cpp_pre(tmp_path):
    path = tmp_path / 'shelf.hpp'
    path.write_text('namespace room { int pages(){return 7;} }')
    pre = Pretreatment()
    pre.init_pre(str(tmp_path), collect(tmp_path))
    try:
        pre.pre_ast_all(['c++'])
        entry = pre.pre_result[str(path)]
        assert entry['language'] == 'cpp'
        assert not entry['ast_nodes'].root_node.has_error
    finally:
        pre.close()

@pytest.mark.parametrize('name', ['Cover.TS', 'Book.tSx', 'Book.Rs', 'Book.GO', 'Book.JAR',
                                  'Book.CLASS', 'README', '.note', 'dir.extless'])
def test_suffix(tmp_path, name):
    path = tmp_path / name
    path.write_text(' ')
    for root in (path, tmp_path):
        assert collect(root) == [(path.suffix.lower() or 'no_extension', {'list': [name], 'count': 1})]


@pytest.mark.parametrize('operand', ['pages', '47'])
def test_assertion(tmp_path, operand):
    path = tmp_path / 'Book.TS'
    path.write_text('function choose(pages: unknown) {\n const n =\n <number>' + operand + ';\n return n;\n}')
    jsx = tmp_path / 'Shelf.tsx'
    jsx.write_text('const shelf = <T,>(item:T) => (\n <div>\n {item}\n </div>\n);')
    files = collect(tmp_path)
    pre = Pretreatment()
    pre.init_pre(str(tmp_path), files)
    try:
        pre.pre_ast_all(['typescript'])
        for file in [path, jsx]:
            assert not pre.pre_result[str(file)]['ast_nodes'].root_node.has_error
        graph = gp.build_ast_graph(files=files, language=['ts'], target_directory=str(tmp_path),
                                   parse_context=pre.parse_context)
        assert not gp.graph_build_issue(graph)
        facts = graph['scope_evidence']['files']
        assert {row['grammar'] for row in facts.values()} == {'typescript', 'tsx'}
        cast, = [v for v in graph.vs if v['raw_type'] == 'type_assertion']
        assert cast['cast_type'] == 'number'
        assert [e.target_vertex['name'] for e in cast.out_edges()
                if e['label'] == 'ast' and e['role'] == 'operand'] == [operand]
    finally:
        pre.close()


@pytest.mark.parametrize('suffix', ['ts', 'tsx'])
def test_invalid(tmp_path, suffix):
    (tmp_path / ('book.' + suffix)).write_text('function broken(\n {\n return\n ;\n}')
    graph = gp.build_ast_graph(files=collect(tmp_path), language=['ts'], target_directory=str(tmp_path))
    assert gp.graph_build_issue(graph)

@pytest.mark.parametrize('ext,lang', [('js','javascript'), ('ts','typescript'), ('tsx','typescript')])
@pytest.mark.parametrize('lines', [1, 4, 5])
def test_short(tmp_path, ext, lang, lines):
    source = ['function pages()', '{', 'return 37;', '}', 'pages();']
    code = '\n'.join(source[:lines-1] + [' '.join(source[lines-1:])])
    path = tmp_path / ('book.' + ext)
    path.write_text(code)
    files = collect(tmp_path)
    pre = Pretreatment()
    pre.init_pre(str(tmp_path), files)
    try:
        pre.pre_ast_all([lang])
        assert pre.pre_result[str(path)]['ast_nodes']
        graph = gp.build_ast_graph(files=files, language=[lang], target_directory=str(tmp_path),
                                   parse_context=pre.parse_context)
        assert graph['scope_evidence']['success'] == 1
        assert [v['name'] for v in graph.vs if v['label'] == 'const'] == ['37']
    finally:
        pre.close()


@pytest.mark.parametrize('ext', ['js', 'ts', 'tsx'])
def test_script_policy(tmp_path, ext):
    lang = 'javascript' if ext == 'js' else 'typescript'
    samples = {'normal': ('let pages=17;', None), 'bundle.min': ('let pages=7;', 'special'),
               'dense': ('let pages=0;' + 'pages++;'*100, 'compact'),
               'large': (' '*530000, 'oversize')}
    for name, (code, _) in samples.items():
        (tmp_path / (name + '.' + ext)).write_text(code)
    files = collect(tmp_path)
    pre = Pretreatment()
    pre.init_pre(str(tmp_path), files)
    try:
        pre.pre_ast_all([lang])
        graph = gp.build_ast_graph(files=files, language=[lang], target_directory=str(tmp_path),
                                   parse_context=pre.parse_context)
        scope = graph['scope_evidence']
        assert (scope['success'], scope['skipped'], scope['selected']) == (1, 3, 1)
        for name, (_, reason) in samples.items():
            path = str(tmp_path / (name + '.' + ext))
            assert scope['files'][path]['reason'] == reason
            assert pre.pre_result[path].get('skip_reason') == reason
    finally:
        pre.close()
