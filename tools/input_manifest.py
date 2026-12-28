"""不依赖框架的文件身份与冻结清单。路径仅在生产端解析一次。"""
import hashlib
import json
import os
import re


_CODE_EXT_MAP = {
    "php": {".php", ".php3", ".php4", ".php5", ".php7", ".pht", ".phs", ".phtml", ".inc"},
    "java": {".java"},
    "javascript": {".js"},
    "typescript": {".ts", ".tsx"},
    "python": {".py"},
    "go": {".go"},
    "c": {".c", ".h"},
    "cpp": {".cpp", ".cc", ".cxx", ".hpp"},
    "ruby": {".rb"},
    "rust": {".rs"},
    "csharp": {".cs"},
    "kotlin": {".kt", ".kts"},
    "lua": {".lua"},
}

# Language aliases: user-facing name → internal normalizer name
_LANG_ALIASES = {
    "js": "javascript",
    "ts": "typescript",
    "py": "python",
    "rb": "ruby",
    "cs": "csharp",
    "kt": "kotlin",
}

def language_key(name):
    key = name.strip().casefold()
    return _LANG_ALIASES.get(key, key)


def applicable(doc, language):
    extensions = _CODE_EXT_MAP.get(language_key(language), ())
    return {key for key, rec in doc['files'].items()
            if os.path.splitext(rec['path'])[1].lower() in extensions}


def fingerprint(kind, value):
    data = json.dumps([1, kind, value], sort_keys=True, ensure_ascii=False,
                      allow_nan=False, separators=(',', ':'))
    return hashlib.sha256(data.encode('utf8')).hexdigest()


def file_key(project, relative):
    if (type(project) is not int or project <= 0 or not relative
            or any(x in ('', '.', '..') for x in relative.split('/'))):
        raise ValueError('缺项目或路径越界')
    return fingerprint('file', [project, relative])


def db_path(path, target):
    """保持历史展示及主键的路径拼写。"""
    if target and path:
        root = os.path.normpath(target)
        if os.path.normcase(os.path.normpath(path)) == os.path.normcase(root):
            return os.path.basename(root)
        if (path.startswith(target) and
                (target.endswith(('/', '\\')) or path[len(target):].startswith(('/', '\\')))):
            return path[len(target):]
    return path


def aliases(name, path, physical, root, target, logical_root=None):
    names = {os.fspath(name), path, physical, db_path(path, target), db_path(physical, target)}
    for entry in (path, physical):
        try:
            rel = os.path.relpath(entry, root)
        except ValueError:
            continue
        if '..' not in rel.split(os.sep):
            names.update((rel, os.sep + rel))
            if logical_root and entry == physical:
                names.add(os.path.normpath(os.path.join(logical_root, rel)))
    if os.path.isabs(path):
        names.add(os.path.normpath(path))
    if os.name == 'nt':
        names.update(s.replace('\\', '/') for s in tuple(names))
    return names


def freeze(context, files, project, task, attempt, plan, derived=None):
    if not attempt or not task or not plan or len(plan) != len(set(plan)):
        raise ValueError('执行或计划无效')
    derived = {**(derived or {}), **context.derived}
    root = context.physical_root
    records, rejected = {}, []
    for ext, group in files:
        for name in group['list']:
            try:
                physical = context.canonical(context.target, name)
                rel = os.path.relpath(physical, root).replace(os.sep, '/')
                key = file_key(project, rel)
            except ValueError as exc:
                rejected.append([str(name), str(exc)])
                continue
            if key not in records:
                try:
                    data = context.admitted_snapshot(physical, 512 * 1024)
                    reason = None if data else 'oversize'
                except OSError:
                    data, reason = None, 'unreadable'
                records[key] = dict(path=rel, physical=physical, aliases=[], groups=[],
                                    version=data.raw_digest if data else None, reason=reason)
            rec = records[key]
            names = aliases(name, context.resolve(context.target, name), physical, root, context.target, context.logical_root)
            rec['aliases'] = sorted(set(rec['aliases']) | names)
            rec['groups'] = sorted(set(rec['groups']) | {ext})
            if name in derived:
                rec['derived'] = derived[name]
    origins = alias_index(dict(project=project, files=records))
    for rec in records.values():
        if 'derived' in rec:
            step = rec['derived'] = dict(rec['derived'])
            origin = origins.get(step.get('source'))
            step.update(file_id=origin, version=records[origin]['version'] if origin else None)
            if origin and step.get('precision'):
                records[origin]['source_text'] = context.snapshot(step['source']).source
            if not step['version'] or not step.get('step'):
                rec['reason'] = 'derived_source_unknown'
    index = dict(protocol=1, project=project, task=task, attempt=attempt, root=root,
                 plan=sorted(plan), plan_digest=fingerprint('plan', sorted(plan)),
                 files=records, rejected=sorted(rejected), policy='source-v1')
    if context.script_units:
        index['script_units'] = {page: [dict(unit) for unit in units]
                                 for page, units in context.script_units.items()}
    if context.archives:
        from copy import deepcopy
        index['archives'] = deepcopy(context.archives)
    return dict(index, manifest_id=fingerprint('manifest', index))


def alias_index(manifest):
    result = {}
    for key, record in manifest['files'].items():
        if key != file_key(manifest['project'], record['path']):
            raise ValueError('文件身份不一致')
        for name in record['aliases']:
            if result.setdefault(name, key) != key:
                result[name] = None
    return result


def location(index, position):
    name, _, line = position.rpartition(':')
    if not re.fullmatch('[1-9][0-9]*', line) or name not in index:
        raise ValueError('位置缺证')
    if index[name] is None:
        raise ValueError('别名歧义')
    return index[name], int(line)


def derived_position(doc, position):
    """用冻结清单回读派生位置，不访问任务结束后的文件系统。"""
    key, line = location(alias_index(doc), position)
    unit = doc['files'][key]
    step = unit['derived']
    origin = doc['files'][step['file_id']]
    if (unit['reason'] or not origin['version'] or step['version'] != origin['version']
            or step['output'] != unit['version']
            or hashlib.sha256(step['text'].encode()).hexdigest() != unit['version']):
        raise ValueError('来源版本不符')
    lines = step['text'].splitlines()
    if not step.get('generated_start', 1) <= line <= len(lines):
        raise ValueError('行号越界')
    precision = step.get('precision', 'unknown')
    source_line = line if precision == 'line' else step.get('source_line')
    original = origin.get('source_text', '').splitlines()
    return dict(file_id=step['file_id'], path=origin['path'], version=origin['version'],
                text=lines[line-1], precision=precision, line=source_line,
                original=original[source_line-1] if source_line and source_line <= len(original) else None)
