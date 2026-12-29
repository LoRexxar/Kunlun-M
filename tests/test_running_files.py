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


def _registrar(path, method, pipe):
    scanner.RUNNING_PATH = str(path)
    exists = os.path.exists
    lock = portalocker.lock
    sent = False

    def pause(stage):
        nonlocal sent
        if not sent:
            sent = True
            pipe.send((stage, os.getpid()))
            assert pipe.recv() == "继续"

    def checked(name):
        found = exists(name)
        if name == str(path / "15_list") and not found:
            pause("已判缺失")
        return found

    def locking(file, flags):
        pause("申请锁前")
        lock(file, flags)

    task = scanner.Running("15")
    with patch.object(os.path, "exists", checked), patch.object(portalocker, "lock", locking):
        task.init_list(["甲", "乙"])
    task.list(("B", "第二份"))


def test_initializers_preserve_registration(task, tmp_path):
    with _paused(_registrar, tmp_path, "list") as event:
        assert event[0] in ("已判缺失", "申请锁前")
        task.init_list(["甲", "乙"])
        task.list(("A", "第一份"))
        assert task.list() == {"sids": {"A": "第一份"}, "total_target_num": 2}
    task.init_list("单件")
    print("重入后", task.list())
    assert task.list() == {"sids": {"A": "第一份", "B": "第二份"}, "total_target_num": 2}


def test_list_update_and_isolation(task):
    task.init_list("单件")
    task.list(("A", "首次登记较长的名称"))
    task.list(("A", "短"))
    other = scanner.Running("16")
    other.init_list([])
    assert other.list() == {"sids": {}, "total_target_num": 0}
    assert task.list() == {"sids": {"A": "短"}, "total_target_num": 1}
