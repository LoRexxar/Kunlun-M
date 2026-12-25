"""普通书目程序的来源及回执边界。"""
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import django

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings_ci')
django.setup()
from Kunlun_M.const import VulnerabilityResult
from core.parse_context import ParseContext
from core.scan_receipts import aggregate_receipts


@pytest.mark.parametrize('kind', ['absolute', 'directory', 'trailing', 'file'])
def test_registered_db_alias(tmp_path, kind):
    item = tmp_path/'title.py'
    item.write_bytes(b'\xef\xbb\xbfprice(9)\r\n')
    target = str(item if kind == 'file' else tmp_path) + (os.sep if kind == 'trailing' else '')
    files = [('.py', {'list': [str(item)]})]
    with ParseContext(target) as context:
        context.snapshot(str(item))
        index = context.source_index(files)
    obj = VulnerabilityResult.from_match((str(item), 1, 'price'), '42', 'python')
    position = obj.to_db_params('' if kind == 'absolute' else target)['vulfile_path']
    item.write_text('new')
    assert index.entries[position.rpartition(':')[0]].raw_digest == hashlib.sha256(b'\xef\xbb\xbfprice(9)\r\n').hexdigest()


def sample(tmp_path):
    row = dict(id=1, scan_project_id=2, cvi_id='42', language='python',
               vulfile_path='title.py:1', source_code='price', processed=True, version='a'*64)
    files = {'title.py': dict(digest='a'*64, status='success')}
    scope = dict(candidate=1, selected=1, skipped=0, failed=0, success=1, state='full')
    cov = dict(complete=True, execution_complete=True, analysis_state='finished', scope=scope)
    data = dict(coverage=cov, scope_files=files, vulnerabilities=[])
    task = aggregate_receipts([('python', dict(code=1001, result=data), None)], 1, 1, str(tmp_path))
    task.update(id=9, status='success', coverage=[row], rows=[],
                export=dict(task_id=9, file_sha256='b'*64, raw_rows=0, unique=0, in_db=0, only_db=0, only_export=0))
    return row, task


def command(tmp_path, row, task):
    args = []
    for name, value in [('old', row), ('task', task)]:
        path = tmp_path/(name+'.json')
        path.write_text(json.dumps([value]), encoding='utf8')
        args.append(str(path))
    return json.loads(subprocess.check_output([sys.executable, '-X', 'utf8',
                      str(Path(__file__).resolve().parents[1]/'tools/fp_compare.py'), *args]))


@pytest.mark.parametrize('problem', ['no_artifact', 'count', 'failed', 'unknown', 'missing', 'raw', 'timeout'])
def test_missing_delivery(tmp_path, problem):
    row, task = sample(tmp_path)
    cov = task['result']['coverage']
    part = cov['shards'][0]
    if problem == 'count':
        part['coverage']['scope']['success'] = 0
    elif problem == 'failed':
        part['scope_files']['lost.py'] = dict(status='failed')
    elif problem == 'unknown':
        cov['coverage_state'] = 'unknown'
    elif problem == 'missing':
        part.pop('scope_files')
    elif problem == 'raw':
        task['result']['vulnerabilities'] = [row]
        part['count'] = 1
    elif problem == 'timeout':
        task['timeout'] = True
    assert command(tmp_path, row, task)['逐项'][0]['结果'] == '缺覆盖证据'


def test_legacy_hit(tmp_path):
    row, task = sample(tmp_path)
    task['rows'] = [row]
    task['export'].update(raw_rows=1, unique=1, in_db=1)
    assert command(tmp_path, row, task)['逐项'][0]['结果'] == '仍见'



def test_input_identity(tmp_path):
    from tools.input_manifest import alias_index, file_key, freeze, location
    outside = tmp_path/'elsewhere'
    outside.write_bytes(b'x')
    roots = [tmp_path/'left', tmp_path/'right']
    for root in roots:
        names = ['books/card.py', 'other/card.py']
        for name in names:
            path = root/name
            path.parent.mkdir(parents=True)
            path.write_bytes(b'# coding: latin-1\nprice("\xe9")\n')
        files = [('.py', dict(list=names + [str(root/names[0]), str(outside)]))]
        with ParseContext(str(root)) as ctx:
            first = ctx.snapshot(str(root/names[0]))
            (root/names[0]).write_bytes(b'changed')
            data = freeze(ctx, files, 1, 5, 'owner', ['python'])
            assert len(data['files']) == 2 and data['rejected']
            index = alias_index(data)
            key, line = location(index, str(root/names[0])+':2')
            assert line == 2 and key == file_key(1, names[0])
            assert key != file_key(2, names[0])
            assert data['files'][key]['version'] == first.raw_digest
            with pytest.raises(ValueError):
                location(index, 'card.py:2')
            for rec in data['files'].values():
                rec['aliases'].append('dup')
            with pytest.raises(ValueError):
                location(alias_index(data), 'dup:2')
    assert file_key(1, 'A.py') != file_key(1, 'a.py')
    with pytest.raises(ValueError):
        file_key(1, '../card.py')


def test_derived_version(tmp_path):
    from tools.input_manifest import freeze, file_key
    origin = tmp_path/'book.class'
    origin.write_bytes(b'book')
    generated = tmp_path/'book.java'
    generated.write_bytes(b'notes')
    items = [('.java', dict(list=[str(generated)])), ('.class', dict(list=[str(origin)]))]
    def obtain(inputs):
        with ParseContext(str(tmp_path)) as context:
            return freeze(context, inputs, 1, 1, 'owner', ['java'],
                          {str(generated):dict(source=str(origin), step='generate')})
    first = obtain(items)
    generated.write_bytes(b'other')
    assert first['manifest_id'] != obtain(items)['manifest_id']
    key = file_key(1, generated.name)
    assert first['files'][key]['derived']['version'] == hashlib.sha256(b'book').hexdigest()
    assert obtain(items[:1])['files'][key]['reason'] == 'derived_source_unknown'



@pytest.mark.parametrize('fault', ['success', 'candidate', 'failed_file', 'duplicate', 'negative', 'boolean'])
def test_inconsistent_scope(fault, tmp_path):
    _, task = sample(tmp_path)
    part = task['result']['coverage']['shards'][0]
    cov = part['coverage']
    if fault in ('success', 'candidate'):
        cov['scope'][fault] = 0
    elif fault == 'failed_file':
        part['scope_files']['lost.py'] = dict(status='failed')
    elif fault == 'negative':
        cov['scope']['skipped'] = -1
    elif fault == 'boolean':
        cov['scope']['success'] = True
    payload = dict(code=1001, result=dict(vulnerabilities=[], coverage=cov, scope_files=part['scope_files']))
    result = aggregate_receipts([('python', payload, None)] * (2 if fault == 'duplicate' else 1),
                                1, 1, str(tmp_path))
    assert not result['result']['coverage']['complete']



def test_raw_byte_versions(tmp_path):
    from tools.input_manifest import freeze
    path = tmp_path/'card.py'
    files = [('.py', dict(list=[str(path)]))]
    seen = set()
    for payload in (b'# book\ncost=5\n', b'# book\r\ncost=5\r\n', b'\xef\xbb\xbf# book\ncost=5\n',
                    b'# coding: latin-1\ncost=5\n'):
        path.write_bytes(payload)
        with ParseContext(str(tmp_path)) as context:
            manifest = freeze(context, files, 1, 2, 'active', ['python'])
            entry, = manifest['files'].values()
            assert entry['version'] == hashlib.sha256(payload).hexdigest()
            assert context.source_index(files).entries[str(path)].source.splitlines()[1] == 'cost=5'
            seen.add(entry['version'])
    assert len(seen) == 4


def test_platform_aliases(tmp_path):
    from tools.input_manifest import freeze, alias_index
    path = tmp_path/'Book.py'
    path.write_bytes(b'cost=5')
    paths = [str(path), path.as_posix()]
    if os.name != 'nt':
        lower = tmp_path/'book.py'
        lower.write_bytes(b'cost=5')
        paths.append(str(lower))
    with ParseContext(str(tmp_path)) as context:
        manifest = freeze(context, [('.py', {'list':paths})], 1, 2, 'active', ['python'])
    index = alias_index(manifest)
    assert index[str(path)] == index[path.as_posix()]
    if os.name != 'nt':
        assert index[str(lower)] != index[str(path)]


def test_graph_required_modules():
    from tools.graph_acceptance import SUITE
    assert {'manifest_contract', 'fp_reconcile', 'csv_export',
            'scan_coverage', 'graph_delivery'} <= set(SUITE)


def test_architecture_required_modules():
    from tools.architecture_acceptance import MODULES
    assert {'tests.test_input_delivery', 'tests.test_publications',
            'tests.test_task_attempts', 'tests.test_arch4_issue02_late_receipts',
            'tests.test_arch4_issue04_export_pairing',
            'tests.test_architecture_project_identity'} <= set(MODULES)


def test_platform_source_identity(tmp_path):
    folder = tmp_path / '书目 空格'
    folder.mkdir()
    first = folder / 'Book.py'
    first.write_bytes(b'cost = 2')
    if os.name == 'nt':
        print('Windows 同一文件的盘符及分隔符别名')
        names = [str(first), first.as_posix(), str(first).swapcase()]
        assert all(os.path.samefile(first, item) for item in names)
    else:
        print(sys.platform, '大小写不同的独立文件')
        second = folder / 'book.py'
        with second.open('xb') as handle:
            handle.write(b'cost = 3')
        assert not os.path.samefile(first, second)
        names = [str(first), str(second)]
    target = str(tmp_path)
    with ParseContext(target) as context:
        paths = context.canonical_many(target, names)
        for item in paths:
            context.snapshot(item)
        entries = context.source_index([('.py', {'list': names})]).entries
        assert len(paths) == (1 if os.name == 'nt' else 2)
        for item in names:
            assert entries[item] is entries[os.path.relpath(item, target)]
            assert entries[item].raw_digest == hashlib.sha256(Path(item).read_bytes()).hexdigest()
        assert (entries[names[0]] is entries[names[-1]]) == (os.name == 'nt')


@pytest.mark.parametrize('script,ok', [
    ('def test_book(): pass', True),
    ('title = "Book"', False),
    ('import pytest\ndef test_book(): pytest.skip("未验")', False),
    ('def test_book(): assert False', False),
])
def test_graph_acceptance_execution(tmp_path, script, ok):
    sample = tmp_path / '中文 书目.py'
    sample.write_text(script, encoding='utf8')
    root = Path(__file__).resolve().parents[1]
    env = dict(os.environ, PYTHONPATH=str(root))
    run = subprocess.run([sys.executable, '-B', '-m', 'pytest', '-p', 'no:cacheprovider',
                          '-p', 'tools.graph_acceptance', sample.name], cwd=tmp_path,
                         env=env, capture_output=True)
    assert (run.returncode == 0) == ok, run.stdout


@pytest.mark.parametrize('codes', [(1, 0), (0, 2), (0, 0)])
def test_architecture_exit_codes(monkeypatch, codes):
    from tools import architecture_acceptance
    results = iter(codes)
    monkeypatch.setattr(subprocess, 'call', lambda *args, **kwargs: next(results))
    assert architecture_acceptance.main() == (codes[1] or codes[0])
