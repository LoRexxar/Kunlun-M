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
