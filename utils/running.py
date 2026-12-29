"""受管任务 JSON 的互斥读写。"""
import json
from contextlib import contextmanager

import portalocker


@contextmanager
def record_lock(path):
    """锁独立于记录，首建和覆盖都须在获得锁之后打开数据文件。"""
    with open(path + ".lock", "a+b") as guard:
        portalocker.lock(guard, portalocker.LOCK_EX)
        try:
            yield
        finally:
            portalocker.unlock(guard)


def read_record(path):
    with record_lock(path), open(path, encoding="utf-8") as stream:
        return json.load(stream)


def write_locked(path, value, *, sort_keys=False):
    """调用者持有记录锁。先完成序列化，关闭并刷出数据后再由调用者释放锁。"""
    payload = json.dumps(value, sort_keys=sort_keys)
    with open(path, "w", encoding="utf-8") as stream:
        stream.write(payload)
