"""以本轮输入快照隔离反编译，类条目和源码交付分别记账。"""
from collections import Counter
import hashlib
import io
import lzma
from pathlib import Path
import subprocess
import tempfile
import zipfile
import zlib

import javalang

from core.graph import workspace
from tools.receipt_evidence import archive_binding


def _class_name(data):
    """读 ClassFile 的 this_class，并核实常量池、成员和属性的字节范围。"""
    stream = io.BytesIO(data)

    def take(size):
        if size > len(data) - stream.tell():
            raise ValueError('截断的类')
        return stream.read(size)

    def number(size=2):
        return int.from_bytes(take(size), 'big')

    if number(4) != 0xcafebabe:
        raise ValueError('类标记错误')
    take(4)
    strings, classes = {}, {}
    index, count = 1, number()
    widths = {3:4, 4:4, 5:8, 6:8, 8:2, 9:4, 10:4, 11:4, 12:4, 15:3, 16:2,
              17:4, 18:4, 19:2, 20:2}
    while index < count:
        tag = number(1)
        if tag == 1:
            strings[index] = take(number())
        elif tag == 7:
            classes[index] = number()
        elif tag in widths:
            take(widths[tag])
        else:
            raise ValueError('未知常量类型')
        index += 2 if tag in (5, 6) else 1
    number()
    name = strings[classes[number()]].decode('utf8')
    number()
    take(2 * number())

    def attributes():
        for _ in range(number()):
            number()
            take(number(4))

    for _ in range(2):
        for _ in range(number()):
            take(6)
            attributes()
    attributes()
    if stream.tell() != len(data):
        raise ValueError('类尾部异常')
    return name


def _entry(path, data, single=False):
    item = dict(path=path, source_digest=hashlib.sha256(data).hexdigest(), status='pending')
    try:
        name = item['declaration'] = _class_name(data)
    except (KeyError, ValueError):
        item.update(status='failed', reason='invalid_class')
    else:
        if not single and path.startswith('META-INF/versions/'):
            item.update(status='failed', reason='unsupported_version_layout')
        elif not single and path.removeprefix('BOOT-INF/classes/') != name+'.class':
            item.update(status='failed', reason='class_path_mismatch')
    return item


def _inventory(source, single):
    if single:
        return [_entry(Path(source._path).name, source.raw, True)]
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
                # 中央目录可枚举时，读取故障只属于该条目。不可用的字节没有摘要。
                try:
                    data = archive.read(info)
                except (zipfile.BadZipFile, EOFError, OSError, RuntimeError,
                        zlib.error, lzma.LZMAError) as exc:
                    entries.append(dict(path=name, status='failed', reason='member_read',
                                        error=type(exc).__name__, detail=str(exc)))
                else:
                    entries.append(_entry(name, data))
    paths = Counter(e['path'] for e in entries)
    declarations = Counter(e['declaration'] for e in entries if e['status']=='pending')
    for entry in entries:
        if paths[entry['path']] > 1:
            entry.update(status='failed', reason='duplicate_entry')
        elif entry['status']=='pending' and declarations[entry['declaration']] > 1:
            entry.update(status='failed', reason='ambiguous_class')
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


def _collect(context, origin, record, output):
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
        candidates = declarations.get(entry['declaration'], ())
        if len(candidates) == 1:
            by_unit[candidates[0]].append(entry)

    for unit, matches in by_unit.items():
        raw = units[unit]
        if not matches:
            errors.append([unit,'unmatched_output'])
            continue
        name = context.derive(origin, 'cfr', record['tool'], ['--outputdir'], unit, raw)
        record['outputs'].append(name)
        bindings = context.derived[name]['classes'] = {}
        for entry in matches:
            entry.update(status='success', output=name, digest=context.derived[name]['output'])
            entry['binding'] = bindings[entry['declaration']] = archive_binding(record, entry)


def decompile(context, origin, tool):
    if origin in context.archives:
        return ()
    record = context.archives[origin] = dict(status='failed', outputs=[], entries=[], errors=[])
    try:
        source = context.snapshot(origin)
        record['version'] = source.raw_digest
        record['single'] = origin.lower().endswith('.class')
        single = record['single']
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
        if any(e['status']=='failed' for e in entries):
            # 不能让损坏项或冲突项在 CFR 展开时覆盖可独立验证的类。
            admitted = {e['path'] for e in entries if e['status']=='pending'}
            if not admitted:
                record['reason'] = 'class_delivery'
                return ()
            with zipfile.ZipFile(io.BytesIO(source.raw)) as original, zipfile.ZipFile(package, 'w') as clean:
                for info in original.infolist():
                    if info.filename in admitted:
                        clean.writestr(zipfile.ZipInfo(info.filename), original.read(info))
        else:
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
        _collect(context, origin, record, output)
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
