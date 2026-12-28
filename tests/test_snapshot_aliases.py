"""同一任务中的目录映射与原件状态。仅重定向测试目录的文件访问。"""
import builtins
import os
from pathlib import Path

import django
import pytest

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings_ci')
django.setup()

from core.parse_context import ParseContext
from tools.input_manifest import freeze


@pytest.fixture
def mapped(tmp_path, monkeypatch):
    alias, root = tmp_path/'目录映射', tmp_path/'原件'
    alias.mkdir()
    root.mkdir()
    realpath, original, size = os.path.realpath, builtins.open, os.path.getsize
    reads = []

    def physical(path):
        if isinstance(path, (str, Path)) and Path(path).is_relative_to(alias):
            return root/Path(path).relative_to(alias)
        return path

    def traced(path, *args, **kwargs):
        path = physical(path)
        if isinstance(path, (str, Path)) and Path(path).is_relative_to(root):
            reads.append(Path(path))
        return original(path, *args, **kwargs)

    monkeypatch.setattr(os.path, 'realpath', lambda p, **kw: realpath(physical(p), **kw))
    monkeypatch.setattr(os.path, 'getsize', lambda p: size(physical(p)))
    monkeypatch.setattr(builtins, 'open', traced)
    return alias, root, reads


@pytest.mark.parametrize('reverse', [False, True])
@pytest.mark.parametrize('before', [False, True])
@pytest.mark.parametrize('state', ['success', 'missing', 'large'])
def test_snapshot_aliases(mapped, reverse, before, state):
    alias, root, reads = mapped
    source = root/'book.py'
    other = root/'other.py'
    other.write_bytes(b'n=9')
    if state != 'missing':
        source.write_bytes(b'n=1' if state=='success' else b'#'*64)
    names = [str(alias/source.name), str(source)]
    first, second = names[::-1] if reverse else names

    def observe(ctx, name):
        if state=='missing':
            with pytest.raises(OSError):
                ctx.admitted_snapshot(name, 16)
        elif state=='large':
            assert ctx.admitted_snapshot(name, 16) is None
        else:
            assert ctx.admitted_snapshot(name, 16).raw == b'n=1'

    with ParseContext(str(alias)) as ctx:
        if before:
            ctx.canonical_many(ctx.target, names + [str(other)])
        observe(ctx, first)
        source.write_bytes(b'n=2')
        assert ctx.canonical_many(ctx.target, names + [str(other)]) == {str(source), str(other)}
        observe(ctx, second)
        files = [('.py', {'list': names})]
        doc = freeze(ctx, files, 1, 2, '当次', ['python'])
        item, = doc['files'].values()
        assert item['reason'] == {'success':None, 'large':'oversize', 'missing':'unreadable'}[state]
        if state=='success':
            assert ctx.snapshot(first) is ctx.snapshot(second)
            assert ctx.parse(first, 'python') is ctx.parse(second, 'python')
            assert ctx.counts('graph') == {'original':1}
            assert ctx.artifact(first, 'graph').file_id == source.name
            ctx.bind_input(doc)
            index = ctx.source_index(files)
            assert index.entries[first] is index.entries[second] is ctx.snapshot(first)
        assert reads == ([] if state=='large' else [source])
    with ParseContext(str(alias)) as fresh:
        assert fresh.admitted_snapshot(first, 16).raw == b'n=2'


def test_snapshot_alias_boundary(mapped, tmp_path):
    alias, root, reads = mapped
    with ParseContext(str(alias)) as ctx:
        for path, reason in [(tmp_path/'book.py','outside_root'),
                             (alias/'.kunlun-derived'/'book.py','unregistered_derived')]:
            with pytest.raises(ValueError, match=reason):
                ctx.admitted_snapshot(str(path), 16)
        assert not reads
        for n in ('first','second'):
            path = root/n/'book.py'
            path.parent.mkdir()
            path.write_text(n)
            assert ctx.snapshot(str(alias/n/path.name)).text == n
            assert ctx.source_index([('.py', {'list':[str(path)]})]).entries[str(path)].text == n
