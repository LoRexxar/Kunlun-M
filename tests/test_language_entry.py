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
