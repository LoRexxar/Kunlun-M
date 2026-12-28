"""以本轮输入快照隔离反编译，类条目和源码交付分别记账。"""
from collections import Counter
import hashlib
import io
from pathlib import Path
import subprocess
import tempfile
import zipfile

import javalang

from core.graph import workspace


def _inventory(source, single):
    if single:
        return [dict(path=Path(source._path).name, status='pending')]
    entries = []
    with zipfile.ZipFile(io.BytesIO(source.raw)) as archive:
        for info in archive.infolist():
            name = info.filename
            if (any(x in ('.', '..') or ':' in x for x in name.split('/'))
                    or name.startswith('/') or '\\' in name):
                raise ValueError('非法归档路径')
            if name.lower().endswith(('.jar', '.war', '.zip')):
                entries.append(dict(path=name, status='skipped', reason='nested_archive'))
            elif name.endswith('.class'):
                entry = dict(path=name, status='pending')
                with archive.open(info) as stream:
                    if stream.read(4) != bytes.fromhex('cafebabe'):
                        entry.update(status='failed', reason='invalid_class')
                entries.append(entry)
    counts = Counter(e['path'] for e in entries)
    for entry in entries:
        if counts[entry['path']] > 1:
            entry.update(status='failed', reason='duplicate_entry')
    return entries


def _types(tree):
    """从声明树核对嵌套类，不能把名字中含 $ 的缺失类自动算作成功。"""
    prefix = tree.package.name.replace('.', '/') + '/' if tree.package else ''
    def visit(node, parent):
        name = parent + node.name
        yield name
        for child in node.children:
            if isinstance(child, list):
                for item in child:
                    if isinstance(item, javalang.tree.TypeDeclaration):
                        yield from visit(item, name+'$')
    for node in tree.types:
        yield from visit(node, prefix)


def _collect(context, origin, record, output, single):
    errors = record['errors']
    declarations = {}
    units = {}
    for item in sorted(output.rglob('*.java')):
        if not item.resolve().is_relative_to(output) or item.is_symlink():
            raise ValueError('非法输出路径')
        unit = item.relative_to(output).as_posix()
        raw = item.read_bytes()
        try:
            names = set(_types(javalang.parse.parse(raw.decode('utf8'))))
        except (javalang.parser.JavaSyntaxError, javalang.tokenizer.LexerError, UnicodeError, TypeError):
            errors.append([unit,'java_syntax'])
            continue
        units[unit] = raw
        for declared in names:
            declarations.setdefault(declared, []).append(unit)

    by_unit = {unit: [] for unit in units}
    for entry in record['entries']:
        if entry['status'] != 'pending':
            continue
        # 独立 CLASS 不携带包目录。归档只承认标准根和已知容器根。
        logical = entry['path'][:-6].removeprefix('BOOT-INF/classes/')
        candidates = (list(units) if single and declarations else declarations.get(logical, ()))
        if len(candidates) == 1:
            by_unit[candidates[0]].append(entry)

    for unit, matches in by_unit.items():
        raw = units[unit]
        if not matches:
            errors.append([unit,'unmatched_output'])
            continue
        name = context.derive(origin, 'cfr', record['tool'], ['--outputdir'], unit, raw)
        record['outputs'].append(name)
        for entry in matches:
            entry.update(status='success', output=name, digest=context.derived[name]['output'])


def decompile(context, origin, tool):
    if origin in context.archives:
        return ()
    record = context.archives[origin] = dict(status='failed', outputs=[], entries=[], errors=[])
    try:
        source = context.snapshot(origin)
        record['version'] = source.raw_digest
        single = origin.lower().endswith('.class')
        entries = record['entries'] = _inventory(source, single)
        if not entries:
            record.update(status='empty', reason='no_classes')
            return ()
        if all(e['status']=='skipped' for e in entries):
            record.update(status='partial', reason='nested_archive')
            return ()
        if not tool:
            record['reason'] = 'missing_tool'
            return ()
        parent = Path(workspace.WORKSPACE_ROOT)/'derived'
        parent.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(dir=parent)).resolve()
        package = work/'input'/Path(origin).name
        package.parent.mkdir()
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
        record['diagnostic'] = (result.stderr + result.stdout)[:4096].decode('utf8','replace').replace(str(work),'<任务>')
        if result.returncode:
            record['reason'] = 'tool_exit'
            return ()
        _collect(context, origin, record, output, single)
        if record['errors'] or any(e['status'] in ('pending','failed') for e in entries):
            record['reason'] = 'class_delivery'
        elif any(e['status']=='skipped' for e in entries):
            record.update(status='partial', reason='nested_archive')
        else:
            record['status'] = 'success'
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired, zipfile.BadZipFile) as exc:
        record['reason'] = type(exc).__name__
    finally:
        for entry in record['entries']:
            if entry['status']=='pending':
                entry.update(status='failed', reason=record.get('reason','missing_output'))
    return record['outputs']
