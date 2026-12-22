"""使用合成任务回执验证 CSV 文件导出。"""
import csv
import json
from pathlib import Path
from unittest.mock import patch

from Kunlun_M.const import VulnerabilityResult
from utils import export


def write(tmp_path, payload, name='result.csv', fmt='csv'):
    (tmp_path / 'sample_data').write_text(json.dumps(payload), encoding='utf-8')
    with patch.multiple(export, RUNNING_PATH=str(tmp_path), EXPORT_PATH=str(tmp_path),
                        DEFAULT_RESULT_PATH=str(tmp_path)):
        return export.write_to_file('示例', 'sample', fmt, name)


def success(rows):
    return {'code': 1001, 'result': {'vulnerabilities': rows}}


def read_csv(path):
    with path.open(encoding='utf-8', newline='') as f:
        reader = csv.DictReader(f)
        return reader.fieldnames, list(reader)


def test_empty_and_existing_csv(tmp_path):
    before = Path.cwd()
    assert write(tmp_path, success([]), None)
    fresh = tmp_path / '示例.csv'
    header, rows = read_csv(fresh)
    assert header[0] == 'target' and 'id' in header and 'location' in header
    assert rows == [] and len(fresh.read_bytes().splitlines()) == 1
    old = tmp_path / 'old.json'
    old.write_bytes(b'old data')
    assert write(tmp_path, success([]), str(old), 'CSV')
    assert old.read_bytes() == fresh.read_bytes()
    assert Path.cwd() == before


def test_nonempty_csv(tmp_path):
    row = vars(VulnerabilityResult())
    row.update(id='20', file_path='sample', line_number=3, code_content='甲,乙\n第二行')
    assert write(tmp_path, success([row]))
    header, rows = read_csv(tmp_path / 'result.csv')
    assert write(tmp_path, success([]), 'empty.csv')
    assert header == read_csv(tmp_path / 'empty.csv')[0]
    assert header == ['target'] + sorted(set(row) | {'location', 'relative_file', 'severity'})
    assert len(rows) == 1 and rows[0]['code_content'] == row['code_content']
    assert rows[0]['target'] == '示例' and rows[0]['location'] == 'sample:3'
    assert b'\r\r\n' not in (tmp_path / 'result.csv').read_bytes()


def test_invalid_csv_preserves_output(tmp_path):
    old = tmp_path / 'result.csv'
    old.write_bytes(b'old data')
    with patch.object(export, 'RUNNING_PATH', str(tmp_path)):
        assert not export.write_to_file('示例', 'missing', 'csv', str(old))
        (tmp_path / 'broken_data').write_bytes(b'{')
        assert not export.write_to_file('示例', 'broken', 'csv', str(old))
    for data in (None, {}, {'code': 1001}, {'code': 1001, 'result': {}},
                 {'result': {'vulnerabilities': []}}, dict(success([]), code=1002),
                 dict(success([{'id': '20'}]), code=1002), success(None), success({}),
                 success(''), success([None]), success([{}]),
                 success([{'id': 1}, {'id': 2, 'extra': 3}])):
        assert write(tmp_path, data) is False
        assert old.read_bytes() == b'old data'


def test_other_formats(tmp_path):
    assert write(tmp_path, success([]), 'unused', 'stream') is False
    assert not (tmp_path / 'unused').exists()
    assert write(tmp_path, success([]), 'result.json', 'json')
    result = json.loads((tmp_path / 'result.json').read_text(encoding='utf-8'))
    assert result['sample']['vulnerabilities'] == []
