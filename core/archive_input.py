"""以本轮输入快照隔离反编译，不信任输入目录的旧输出。"""
import hashlib
import io
from pathlib import Path
import subprocess
import tempfile
import zipfile

from core.graph import workspace


def decompile(context, origin, tool):
    if origin in context.archives:
        return ()
    record = context.archives[origin] = dict(status='failed', outputs=[])
    try:
        source = context.snapshot(origin)
        record['version'] = source.raw_digest
        if not tool:
            record['reason'] = 'missing_tool'
            return ()
        if origin.lower().endswith('.jar'):
            with zipfile.ZipFile(io.BytesIO(source.raw)) as archive:
                for entry in archive.namelist():
                    if any(x in ('.', '..') or ':' in x for x in entry.split('/')) or entry.startswith('/') or chr(92) in entry:
                        raise ValueError('非法归档路径')
        parent = Path(workspace.WORKSPACE_ROOT)/'derived'
        parent.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(dir=parent))
        package = work/Path(origin).name
        package.write_bytes(source.raw)
        binary = Path(tool).read_bytes()
        jar = work/'tool'/'cfr.jar'
        jar.parent.mkdir()
        jar.write_bytes(binary)
        record['tool'] = hashlib.sha256(binary).hexdigest()
        output = work/'output'
        result = subprocess.run(['java','-jar',str(jar),str(package),'--outputdir',str(output)],
                                capture_output=True, timeout=120, cwd=work)
        record['code'] = result.returncode
        if result.returncode:
            record['reason'] = 'tool_exit'
            return ()
        units = [(item.relative_to(output).as_posix(), item.read_bytes())
                 for item in sorted(output.rglob('*.java')) if item.resolve().is_relative_to(output)]
        for unit, raw in units:
            name = context.derive(origin, 'cfr', record['tool'], ['--outputdir'], unit, raw)
            record['outputs'].append(name)
        record['status'] = 'success' if units else 'failed'
        return record['outputs']
    except (OSError, ValueError, subprocess.TimeoutExpired, zipfile.BadZipFile) as exc:
        record['reason'] = type(exc).__name__
        return ()
