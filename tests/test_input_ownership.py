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


@pytest.mark.parametrize('mode', ['duplicate', 'short', 'version', 'forged', 'inner'])
@pytest.mark.parametrize('reverse', [False, True])
def test_R2_delivery(archive, classes, tmp_path, mode, reverse):
    key = 'catalog/Atlas.class'
    items = [(key, classes[key])]
    if mode == 'inner':
        src = tmp_path/'Atlas.java'
        src.write_text('package catalog; class Atlas {class Chapter {}}')
        subprocess.run(['javac', '-d', str(tmp_path), str(src)], check=True)
        items = [(f.relative_to(tmp_path).as_posix(), f.read_bytes())
                 for f in (tmp_path/'catalog').glob('*.class')]
    elif mode != 'forged':
        prefix = 'META-INF/versions/11/' if mode == 'version' else 'BOOT-INF/classes/'
        data = classes[key]
        items.append((prefix+key, data[:8] if mode == 'short' else data))
    doc, row, values = archive(items[::-1] if reverse else items)
    if mode in ('inner', 'forged'):
        assert archive_delivered(row)
        assert len(row['outputs']) == 1 and len(row['entries']) == len(items)
        forged = copy.deepcopy(doc)
        altered, = forged['archives'].values()
        altered['entries'][0]['source_digest'] = '0'*64
        assert not archive_delivered(altered)
        assert archive_errors(forged, forged['archives'])
    else:
        assert not archive_delivered(row) and row['status']=='failed'
        if mode == 'short':
            assert values == ['43']
            assert sorted(e['status'] for e in row['entries']) == ['failed','success']
    assert {e['path']:e['source_digest'] for e in row['entries']} == {
        path:hashlib.sha256(data).hexdigest() for path,data in items}


@pytest.mark.parametrize('order', [('first','other'), ('other','first'), ('first','first'),
                                   (None,None), ('both','both')])
def test_R3_references(tmp_path, order):
    root = tmp_path/'页面'
    root.mkdir()
    scripts = {'first': '41', 'other': '83'}
    for name, n in scripts.items():
        (root/(name+'.js')).write_text(f'function bookTotal(){{\nreturn {n};\n}}\n\n')
    expected = []
    for i, key in enumerate(order):
        names = list(scripts) if key=='both' else [key] if key else []
        tags = ''.join(f'<script src="{k}.js?x=1"></script>' for k in names)
        page = root/f'page{i}.html'
        page.write_text(tags+'<script>bookTotal();</script>')
        if len(names)==1:
            expected.append((str(page), str(root/(key+'.js')), scripts[key]))
    doc, graph = build(root, 'javascript')
    owners = {v['physical']:v['derived']['source'] for v in doc['files'].values() if 'derived' in v}
    uses, returns = [], []
    for edge in graph.es:
        src, dst = edge.source_vertex, edge.target_vertex
        if edge['label']=='use' and src['file_path'] in owners:
            uses.append((owners[src['file_path']], dst['file_path']))
        if edge['label']=='dfg' and dst['file_path'] in owners:
            returns.append((owners[dst['file_path']], src['file_path'], src['name']))
    assert sorted(uses)==sorted((a,b) for a,b,_ in expected)
    assert sorted(returns)==sorted(expected)
    assert len([v for v in graph.vs if v['label']=='function'])==2


@pytest.mark.parametrize('mime', [' application/JSON ', 'Application/LD+JSON', 'text/plain'])
@pytest.mark.parametrize('bad', [False, True])
def test_R4_data(tmp_path, mime, bad):
    root = tmp_path/'输入'
    root.mkdir()
    body = ('<script type="'+mime+'">{"pages":17}</script>\n<script></script>\n'
            '<script type=" Text/JavaScript ">function sheet(){return 67;}</script>\n'
            '<script>sheet();</script>')
    if bad:
        body += '\n<script>function {</script>'
    (root/'reader.html').write_text(body, encoding='utf8')
    doc, graph = build(root, 'javascript')
    scripts = [r['derived'] for r in doc['files'].values() if 'derived' in r]
    assert sorted(s['source_line'] for s in scripts) == ([3,4,5] if bad else [3,4])
    assert graph['scope_evidence']['success'] == 2
    assert graph['incomplete_files'] == int(bad)
    assert [e.source_vertex['name'] for e in graph.es if e['label']=='dfg'] == ['67']
    assert gp.graph_build_issue(graph) == ('parse_incomplete' if bad else None)


def test_R4_module_visible(tmp_path):
    (tmp_path/'entry.html').write_text('<script type="module">export const page=4;</script>')
    doc, graph = build(tmp_path, 'javascript')
    assert any(r.get('derived') for r in doc['files'].values())
    assert graph['scope_evidence']['selected'] == 1


@pytest.mark.parametrize('compression', [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, None])
def test_R5_member_failure(tmp_path, classes, archive, compression):
    path = tmp_path/'input'/'Books.jar'
    path.parent.mkdir()
    if compression is None:
        path.write_bytes(b'not a zip')
    else:
        bad = 'index/Atlas.class'
        with zipfile.ZipFile(path, 'w', compression=compression) as z:
            for name in sorted(classes):
                z.writestr(name, classes[name])
            info = z.getinfo(bad)
        data = bytearray(path.read_bytes())
        start = info.header_offset + 30 + len(bad)
        data[start + info.compress_size//2] ^= 1
        path.write_bytes(data)
    doc, graph = build(path.parent, 'java')
    row = doc['archives'][str(path)]
    assert row['status'] == 'failed'
    if compression is None:
        assert row['reason'] == 'BadZipFile' and not row['entries'] and not row['outputs']
        return
    assert sorted(v['name'] for v in graph.vs if v['label']=='const') == ['43', '61']
    assert len(row['entries']) == 3 and len(row['outputs']) == 2
    for entry in row['entries']:
        if entry['path'] == bad:
            assert entry['status'] == 'failed' and entry['reason']
            assert 'source_digest' not in entry and 'output' not in entry
        else:
            assert entry['status'] == 'success' and entry['output'] in row['outputs']
            assert entry['source_digest'] == hashlib.sha256(classes[entry['path']]).hexdigest()


@pytest.mark.parametrize('first, second, local, expected', [
    ('module', 'module', False, []), ('module', '', False, []),
    ('', 'module', False, ['42']), ('', '', False, ['42']),
    ('', 'module', True, ['56']),
])
def test_R6_scope(tmp_path, first, second, local, expected):
    page = tmp_path/'index.html'
    own = 'function countPages(){return 56;}\n' if local else ''
    page.write_text(f'<script type="{first}">function countPages(){{return 42;}}</script>\n'
                    f'<script type="{second}">{own}globalThis.number=countPages();</script>')
    _, graph = build(tmp_path, 'javascript')
    assert not gp.graph_build_issue(graph)
    assert len([v for v in graph.vs if v['raw_type']=='CallExpression' and v['name']=='countPages']) == 1
    uses = [e for e in graph.es if e['label']=='use' and e.source_vertex['name']=='countPages']
    assert len(uses) == len(expected)
    assert [e.source_vertex['name'] for e in graph.es if e['label']=='dfg'
            and e.target_vertex['name']=='globalThis.number'] == expected


def test_R6_per_load(tmp_path):
    script = tmp_path/'shared.js'
    script.write_text('function volume(){\nreturn 47;\n}\n\n')
    for kind in ('module', 'classic'):
        mode = 'module' if kind=='module' else 'text/javascript'
        (tmp_path/(kind+'.html')).write_text(
            f'<script src="shared.js" type="{mode}"></script>\n<script>globalThis.number=volume();</script>')
    doc, graph = build(tmp_path, 'javascript')
    pages = {v['physical']:Path(v['derived']['source']).name for v in doc['files'].values() if 'derived' in v}
    assert len([v for v in graph.vs if v['raw_type']=='FunctionDeclaration']) == 1
    assert [pages[e.source_vertex['file_path']] for e in graph.es
            if e['label']=='use' and e.source_vertex['name']=='volume'] == ['classic.html']
    assert [(pages[e.target_vertex['file_path']], e.source_vertex['name']) for e in graph.es
            if e['label']=='dfg' and e.target_vertex['name']=='globalThis.number'] == [('classic.html','47')]
