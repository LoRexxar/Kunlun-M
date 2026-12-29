"""在临时项目根验证配置首次加载、重入与文件占位。"""
import multiprocessing
import os
from pathlib import Path
import runpy
import shutil
from unittest.mock import patch

import pytest


DIRECTORIES = ("db", "tmp", "tmp/running", "tmp/package", "tmp/git",
               "tmp/issue", "tmp/export", "result")


DEFAULTS = ("settings.py", "settings.py.bak", "settings.py.public")
LAYOUTS = [(f, "tmp") for f in DEFAULTS] + [("settings_ci.py", "tmp/ci")]


def _copy(root, module):
    path = root / "Kunlun_M" / ("settings_ci.py" if module == "settings_ci.py" else "settings.py")
    path.parent.mkdir()
    shutil.copyfile(Path(__file__).resolve().parents[1] / "Kunlun_M" / module, path)
    return path


def _load(path, target, gate):
    mkdir = os.mkdir
    reached = False

    def create(directory, *args, **kwargs):
        nonlocal reached
        if Path(directory) == target:
            reached = True
            gate.wait(timeout=30)
        return mkdir(directory, *args, **kwargs)

    with patch.object(os, "mkdir", create):
        runpy.run_path(str(path))
    assert reached and target.is_dir()


@pytest.mark.parametrize("directory", DIRECTORIES)
@pytest.mark.parametrize("module", DEFAULTS)
def test_first_start(tmp_path, directory, module):
    path = _copy(tmp_path, module)
    for previous in DIRECTORIES[:DIRECTORIES.index(directory)]:
        (tmp_path / previous).mkdir()
    ctx = multiprocessing.get_context("spawn")
    gate = ctx.Barrier(2)
    workers = [ctx.Process(target=_load, args=(path, tmp_path / directory, gate))
               for _ in range(2)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(60)
    assert [worker.exitcode for worker in workers] == [0, 0]
    assert all((tmp_path / part).is_dir() for part in DIRECTORIES)


@pytest.mark.parametrize("module,base", LAYOUTS)
def test_reentry(tmp_path, module, base):
    path = _copy(tmp_path, module)
    for _ in range(2):
        values = runpy.run_path(str(path))
        for key in ("RUNNING_PATH", "EXPORT_PATH"):
            directory = tmp_path / base / key.split("_")[0].lower()
            assert Path(values[key]) == directory and directory.is_dir()


@pytest.mark.parametrize("module,base", LAYOUTS)
@pytest.mark.parametrize("leaf", ["running", "export"])
def test_file_in_place(tmp_path, module, base, leaf):
    path = _copy(tmp_path, module)
    occupied = tmp_path / base / leaf
    occupied.parent.mkdir(parents=True)
    occupied.write_bytes(b"guard")
    with pytest.raises(FileExistsError):
        runpy.run_path(str(path))
    assert occupied.read_bytes() == b"guard"
