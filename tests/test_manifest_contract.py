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

