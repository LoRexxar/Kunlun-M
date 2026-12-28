"""仅以合成书目验证条目到声明、页面到脚本的归属。"""
import copy
import hashlib
import os
import subprocess
import zipfile
from pathlib import Path

import django
import pytest

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings_ci')
django.setup()

from core.graph import graph_pipeline as gp, workspace
from core.pretreatment import Pretreatment
from tools.input_manifest import freeze
from tools.receipt_evidence import archive_errors, archive_delivered
from utils.file import Directory


@pytest.fixture(autouse=True)
def private(tmp_path, monkeypatch):
    monkeypatch.setattr(workspace, 'WORKSPACE_ROOT', str(tmp_path/'图'))


@pytest.fixture(scope='module')
def classes(tmp_path_factory):
    root = tmp_path_factory.mktemp('编译')
    files = []
    for package, value in [('catalog', 43), ('lib.catalog', 61), ('index', 52)]:
        folder = root/package
        folder.mkdir()
        src = folder/'Atlas.java'
        src.write_text(f'package {package}; public class Atlas {{ public int volume() {{return {value};}} }}')
        files.append(str(src))
    subprocess.run(['javac', '-d', str(root), *files], check=True)
    return {f.relative_to(root).as_posix(): f.read_bytes() for f in root.rglob('*.class')}


def build(folder, lang):
    files = Directory(str(folder)).collect_files()[0]
    pre = Pretreatment()
    pre.init_pre(str(folder), files)
    pre.pre_ast_all([lang])
    if pre.decompiled_files:
        files.append(('.java', dict(list=pre.decompiled_files[:])))
    ctx = pre.parse_context
    doc = freeze(ctx, files, 1, 2, '书目', [lang])
    graph = gp.build_ast_graph(files=files, language=[lang], target_directory=str(folder), parse_context=ctx)
    pre.close()
    return doc, graph


@pytest.fixture
def archive(tmp_path, monkeypatch):
    tool = os.getenv('KUNLUN_TEST_CFR')
    if not tool:
        pytest.skip('需要本地 CFR')
    monkeypatch.setattr(Pretreatment, '_ensure_cfr', lambda self: tool)

    def run(items):
        path = tmp_path/'原件'/'Catalog.jar'
        path.parent.mkdir()
        with zipfile.ZipFile(path, 'w') as z:
            for name, data in items:
                z.writestr(name, data)
        doc, graph = build(path.parent, 'java')
        return doc, doc['archives'][str(path)], sorted(v['name'] for v in graph.vs if v['label']=='const')
    return run


@pytest.mark.parametrize('package, expected', [('lib/catalog', '61'), ('index', '52')])
@pytest.mark.parametrize('reverse', [False, True])
def test_R1_packages(archive, classes, package, expected, reverse):
    names = ['catalog/Atlas.class', package+'/Atlas.class']
    doc, row, values = archive([(k, classes[k]) for k in (names[::-1] if reverse else names)])
    assert values == ['43', expected] and archive_delivered(row)
    assert len(set(e['digest'] for e in row['entries'])) == 2
    for entry in row['entries']:
        unit, = [r for r in doc['files'].values() if r['physical'] == entry['output']]
        assert unit['derived']['unit'] == entry['path'][:-6]+'.java'
