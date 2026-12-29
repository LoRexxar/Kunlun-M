"""同号运行文件在真实进程交错下仍交付完整 JSON。"""
import json
import multiprocessing
import os
from contextlib import contextmanager
from unittest.mock import patch

import django
import portalocker
import pytest

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Kunlun_M.settings_ci")
django.setup()

from core import scanner


def _writer(path, method, pipe):
    scanner.RUNNING_PATH = str(path)
    lock = portalocker.lock

    def pause(file, flags):
        pipe.send(("申请锁前", os.getpid(), file.name, file.mode))
        assert pipe.recv() == "继续"
        lock(file, flags)

    with patch.object(portalocker, "lock", pause):
        getattr(scanner.Running("15"), method)({"status": "running"})


@contextmanager
def _paused(target, path, method):
    ctx = multiprocessing.get_context("spawn")
    parent, child = ctx.Pipe()
    process = ctx.Process(target=target, args=(path, method, child))
    process.start()
    child.close()
    try:
        assert parent.poll(60), "未到达交接点"
        event = parent.recv()
        print(method, event)
        yield event
    finally:
        parent.send("继续")
        parent.close()
        process.join(60)
        assert process.exitcode == 0


@pytest.fixture
def task(tmp_path, monkeypatch):
    monkeypatch.setattr(scanner, "RUNNING_PATH", str(tmp_path))
    return scanner.Running("15")


@pytest.mark.parametrize("method", ["status", "data"])
def test_short_writer_waiting(task, tmp_path, method):
    access = getattr(task, method)
    initial = {"status": "running", "report": "长记录"}
    later = {"status": "running", "report": "?sid=15"}
    access(initial)
    with _paused(_writer, tmp_path, method) as event:
        assert event[0] == "申请锁前"
        # 留存两个时间点的真实字节，即使父版读出空串也继续完成交错。
        path = tmp_path / ("15_" + method)
        before = path.read_bytes()
        access(later)
        assert access() == later
    print("申请锁前与短写后", before, path.read_bytes())
    assert json.loads(before) == initial
    assert access() == {"status": "running"}


@pytest.mark.parametrize("method", ["status", "data"])
def test_record_contract(task, tmp_path, method):
    access = getattr(task, method)
    with pytest.raises(FileNotFoundError):
        access()
    other = getattr(scanner.Running("16"), method)
    other({"独立": True})
    for value in ({"长": "空 格\n\t" * 80, "a": 1}, " \n ", "", False, 0, {}):
        access(value)
        assert access() == value
        assert (tmp_path / ("15_" + method)).read_text("utf8") == json.dumps(
            value, sort_keys=method == "data")
    assert other() == {"独立": True}
    for invalid in ("", " ", "{"):
        (tmp_path / ("15_" + method)).write_text(invalid, encoding="utf8")
        with pytest.raises(json.JSONDecodeError):
            access()
