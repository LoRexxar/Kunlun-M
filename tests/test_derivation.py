"""合成输入的身份、归档交付、脚本映射及解析覆盖。"""
import hashlib
import os
from pathlib import Path
import subprocess
import zipfile

import django
import pytest

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings_ci')
django.setup()

from core.parse_context import ParseContext
from core.pretreatment import Pretreatment
from tools.input_manifest import freeze
from utils.file import Directory


@pytest.mark.parametrize('style', ['dir', 'slash', 'file'])
def test_A01_path(tmp_path, style, monkeypatch):
    root = tmp_path/'目录 空格'
    root.mkdir()
    for package in ('a','b'):
        (root/package).mkdir()
        (root/package/'Book.class').write_bytes(package.encode())
    path = str(root/'a'/'Book.class') if style=='file' else str(root)
    if style=='slash':
        path = root.as_posix()+'/'
    names = Directory(path).collect_files()[0][0][1]['list']
    monkeypatch.setattr(os, 'chdir', lambda *_: pytest.fail('改变工作目录'))
    pre = Pretreatment()
    pre.init_pre(path, [])
    assert all(not os.path.isabs(n) for n in names)
    assert sorted(pre.parse_context.snapshot(pre.get_path(n)).raw for n in names) == (
        [b'a'] if style=='file' else [b'a',b'b'])


def test_A01_boundary(tmp_path):
    ctx = ParseContext(tmp_path)
    for path in (tmp_path.parent/'other', tmp_path/'.kunlun-derived'/'unknown.js'):
        with pytest.raises(ValueError):
            ctx.canonical(ctx.target, str(path))


def test_A01_units(tmp_path):
    keys = []
    for folder in ['left','right']:
        root = tmp_path/folder
        root.mkdir()
        src = root/'Book.vue'
        src.write_text('book', encoding='utf8')
        with ParseContext(root) as ctx:
            units = [ctx.derive(str(src), 'inline', '1', [], f'{i}.js', b'f()', 3) for i in range(2)]
            files = [('.vue', dict(list=[str(src)])), ('.js', dict(list=units))]
            doc = freeze(ctx, files, 1, 1, 'attempt', ['javascript'])
            keys.append(sorted(doc['files']))
            assert len(keys[-1])==3 and not doc['rejected']
            for unit in units:
                assert ctx.source_index(files).entries[unit].raw == b'f()'
    assert keys[0] == keys[1]

def compile_book(folder, number, extra=''):
    folder.mkdir(exist_ok=True)
    src = folder/'Book.java'
    src.write_text('package demo; public class Book {public int pages(){return %d;}%s}' % (number, extra))
    subprocess.run(['javac','-d',str(folder),str(src)],check=True)
    return (folder/'demo/Book.class').read_bytes()


def prepare(path, language='java'):
    files = [(path.suffix.lower(),dict(list=[str(path)],count=1))]
    pre = Pretreatment()
    pre.init_pre(str(path), files)
    pre.pre_ast_all([language])
    if pre.decompiled_files:
        files.append(('.java',dict(list=pre.decompiled_files[:])))
    return pre,files


@pytest.fixture(autouse=True)
def private_outputs(monkeypatch, tmp_path):
    from core.graph import workspace
    monkeypatch.setattr(workspace, 'WORKSPACE_ROOT', str(tmp_path/'work'))


@pytest.fixture
def cfr(monkeypatch):
    tool = os.environ.get('KUNLUN_TEST_CFR')
    if not tool:
        pytest.skip('需要本地 CFR')
    monkeypatch.setattr(Pretreatment, '_ensure_cfr', lambda self:tool)


@pytest.mark.parametrize('ext', ['.jar','.class'])
def test_A02_same_path(tmp_path,cfr,ext):
    from core.graph import graph_pipeline as gp
    path = tmp_path/('Book'+ext)
    legacy = tmp_path/(path.name+'_decompiled')
    legacy.mkdir()
    (legacy/'summary.txt').write_text('old')
    (legacy/'Stale.java').write_text('class Stale {}')
    seen = []
    for number in (11,22,11):
        data = compile_book(tmp_path/'build',number)
        if ext=='.jar':
            with zipfile.ZipFile(path,'w') as z:
                z.writestr(zipfile.ZipInfo('demo/Book.class'),data)
                z.writestr(zipfile.ZipInfo('resource'),b'x'*600000)
        else:
            path.write_bytes(data)
        os.utime(path,(1700000000,1700000000))
        pre,files = prepare(path)
        ctx = pre.parse_context
        doc = freeze(ctx,files,1,2,'run',['java'])
        unit, = pre.decompiled_files
        assert ('return %d;' % number) in ctx.snapshot(unit).text
        assert ctx.derived[unit]['version']==hashlib.sha256(path.read_bytes()).hexdigest()
        assert all(not r['reason'] for r in doc['files'].values())
        graph=gp.build_ast_graph(files=files, language=['java'], target_directory=str(path),parse_context=ctx)
        assert [v['name'] for v in graph.vs if v['label']=='const']==[str(number)]
        seen.append((path.stat().st_size,gp.scan_input_digest(str(path),files,ctx)))
        pre.close()
    assert len({s for s,_ in seen})==1 and seen[0]==seen[2]!=seen[1]
    assert (legacy/'Stale.java').read_text()=='class Stale {}'

@pytest.mark.parametrize('fault', ['missing','timeout','exit','empty','syntax','broken','mixed',
                                   'resource','nested','inner','boot','ok'])
def test_A03_archive(tmp_path, cfr, monkeypatch, fault):
    path = tmp_path/'Book.jar'
    data = compile_book(tmp_path/'classes',11,'class Chapter {}')
    with zipfile.ZipFile(path,'w') as z:
        z.writestr('book.txt',b'book')
        if fault not in ('resource','nested'):
            z.writestr(('BOOT-INF/classes/' if fault=='boot' else '')+'demo/Book.class',data)
        if fault=='inner':
            z.write(tmp_path/'classes/demo/Book$Chapter.class','demo/Book$Chapter.class')
        if fault in ('nested','boot'):
            z.writestr('BOOT-INF/lib/other.jar',b'unexpanded')
        if fault=='mixed':
            z.writestr('demo/Missing.class',b'bad')
    if fault=='broken':
        path.write_bytes(b'bad')
    if fault=='missing':
        monkeypatch.setattr(Pretreatment,'_ensure_cfr',lambda self:None)
    if fault in ('timeout','exit','empty','syntax'):
        def run(cmd, **kw):
            if fault=='timeout':
                raise subprocess.TimeoutExpired(cmd,1)
            if fault=='syntax':
                folder=Path(cmd[-1])/'demo'
                folder.mkdir(parents=True)
                (folder/'Book.java').write_text('class Book {')
            return subprocess.CompletedProcess(cmd,int(fault=='exit'),b'',b'')
        monkeypatch.setattr(subprocess, 'run', run)
    pre,files = prepare(path)
    ctx = pre.parse_context
    doc = freeze(ctx,files,1,2,'run',['java'])
    row = doc['archives'][str(path)]
    assert row['status']==dict(resource='empty',nested='partial',boot='partial',
                               inner='success',ok='success').get(fault,'failed')
    if fault in ('mixed','inner','boot','ok'):
        assert len(pre.decompiled_files)==1
    if fault=='inner':
        assert len(row['entries'])==2
    from tools.receipt_evidence import archive_errors
    assert bool(archive_errors(doc,{}))
    assert not archive_errors(doc,doc['archives'])
    if fault == 'ok':
        from tools.receipt_evidence import archive_delivered
        assert archive_delivered(row)
        for changes in ({'entries': []}, {'code': 1}, {'tool': None}, {'outputs': []}):
            assert not archive_delivered(dict(row, **changes))
    if row['status']=='failed':
        assert row['reason']

@pytest.mark.parametrize('ext',['.html','.vue'])
def test_A04_scripts(tmp_path,ext):
    from core.graph import graph_pipeline as gp
    existing=tmp_path/'tmp.js'
    existing.write_bytes(b'// user file')
    stamp=existing.stat().st_mtime_ns
    source=tmp_path/('Book'+ext)
    for n in (11,22,22):
        source.write_text('<script>function page(){return %d;}</script>\n<script></script>'%n)
        pre,files=prepare(source,'javascript')
        ctx=pre.parse_context
        assert existing.read_bytes()==b'// user file' and existing.stat().st_mtime_ns==stamp
        unit,=ctx.derived
        graph=gp.build_ast_graph(files=files,language=['javascript'],target_directory=str(source),parse_context=ctx)
        assert [v['name'] for v in graph.vs if v['label']=='const']==[str(n)]
        assert pre.get_content(unit)==ctx.snapshot(unit).text
        pre.close()


def test_A04_multiple(tmp_path):
    from core.graph import graph_pipeline as gp
    ext=tmp_path/'external.js'
    ext.write_text('function other(){\nreturn 4;\n}\nother();\n')
    for name in ('A.vue','B.html'):
        (tmp_path/name).write_text('<script src="./external.js"></script>\n<script>function page(){return 7;}</script>\n'
                                   '<script>function next(){return 8;}</script>\n<div v-html="name"></div>')
    files=Directory(str(tmp_path)).collect_files()[0]
    pre=Pretreatment()
    pre.init_pre(str(tmp_path),files)
    pre.pre_ast_all(['javascript'])
    ctx=pre.parse_context
    assert sorted(x['source_line'] for x in ctx.derived.values())==[2,2,3,3,4]
    assert sum(ctx.canonical(str(tmp_path),n)==str(ext) for _,group in files for n in group['list'])==1
    graph=gp.build_ast_graph(files=files,language=['javascript'],target_directory=str(tmp_path),parse_context=ctx)
    assert sorted(v['lineno'] for v in graph.vs if v['label']=='function' and v['name']=='page')==[2,2]
    doc=freeze(ctx,files,1,1,'a',['javascript'])
    pre.close()
    assert not list(tmp_path.glob('*.pretty'))
    assert len([r for r in doc['files'].values() if r.get('derived',{}).get('text')])==5
    from tools.input_manifest import derived_position
    for name, unit in ctx.derived.items():
        point=derived_position(doc, name+':'+str(unit['source_line']))
        assert point['path']==Path(unit['source']).name
        assert point['line']==unit['source_line'] and point['original']

@pytest.mark.parametrize('language,ext,valid',[
    ('typescript','ts','function price(n:number){return n;}'),
    ('go','go','package book\nfunc cost() int {return 2}'),
    ('c','c','int price(){return 3;}'),('cpp','cpp','int price(){return 3;}'),
    ('csharp','cs','class Book { int Cost(){return 3;} }'),
    ('ruby','rb','def cost\n 3\nend'),('lua','lua','function cost() return 3 end'),
    ('rust','rs','fn cost()->i32 {3}'),('kotlin','kt','fun price():Int {return 3}'),
    ('javascript','js','function price(){return 3;}'),
])
def test_A05_quality(tmp_path,language,ext,valid):
    from core.graph import graph_pipeline as gp
    sources=[valid,valid+'\n} ))','( + )','function (']
    names=[]
    for i,source in enumerate(sources):
        path=tmp_path/f'page{i}.{ext}'
        path.write_text(source+'\n'*5,encoding='utf8')
        names.append(str(path))
    graph=gp.build_ast_graph(files=[('.'+ext,dict(list=names))], language=[language],
                             target_directory=str(tmp_path))
    scope=graph['scope_evidence']
    assert (scope['success'],scope['failed'],graph['incomplete_files'])==(1,3,3)
    healthy = scope['files'][names[0]]
    assert healthy['status']=='success' and healthy['parser_version'] != 'unverified'
    for name in names[1:]:
        fact=scope['files'][name]
        assert fact['reason'] in ('parse','recovered') and fact['parser_version']
        if fact['reason']=='recovered':
            assert fact['diagnostics'][0]['range']
    assert gp.graph_build_issue(graph)=='parse_incomplete'


@pytest.mark.parametrize('symbol', ['find', 'bookPage'])
def test_A04_distinct_calls(tmp_path, symbol):
    from core.graph import graph_pipeline as gp
    from concurrent.futures import ThreadPoolExecutor
    for i, name in enumerate(('Page.vue', 'Title.html')):
        (tmp_path/name).write_text('<script>function %s(){return %d;}%s();</script>' % (symbol, 6+i, symbol))

    def check(_):
        files = Directory(str(tmp_path)).collect_files()[0]
        pre = Pretreatment()
        pre.init_pre(str(tmp_path), files)
        pre.pre_ast_all(['javascript'])
        graph = gp.build_ast_graph(files=files, language=['javascript'], target_directory=str(tmp_path),
                                   parse_context=pre.parse_context)
        relations = []
        for edge in graph.es:
            a, b = edge.source_vertex, edge.target_vertex
            if edge['label'] in ('use', 'dfg'):
                assert a['file_path'] == b['file_path']
                relations.append((edge['label'], a['name'], b['name']))
        # find 由既有内建摘要处理返回值，两组均校验调用点与声明身份。
        assert [r for r in relations if r[0]=='use'] == [('use',symbol,symbol)] * 2
        if symbol == 'bookPage':
            assert sorted(r for r in relations if r[0]=='dfg') == [('dfg','6',symbol), ('dfg','7',symbol)]
        pre.close()

    with ThreadPoolExecutor(2) as pool:
        list(pool.map(check, range(2)))
