"""单次构建持有原始快照与解析记录。仅在内存中使用。"""
from __future__ import annotations

import ast
import hashlib
import codecs
import tokenize
import os
import sys
import stat
from collections import Counter
from copy import copy
from functools import cached_property
from dataclasses import dataclass, field, replace
from importlib.metadata import version, PackageNotFoundError


def source_path(target, path, *, isfile=None):
    if not target or os.path.isabs(path):
        return path
    isfile = isfile or os.path.isfile
    for base in (target, os.path.dirname(target), ""):
        candidate = os.path.join(base, path)
        if isfile(candidate):
            return candidate
    return os.path.join(target, path)


@dataclass(frozen=True)
class Snapshot:
    _path: str
    _root: str
    raw_digest: str
    checksum: str
    size: int
    raw: bytes = field(repr=False)

    @cached_property
    def python_text(self):
        # 仅为展示文本读取 ASCII 编码声明。CPython 的字节解析器识别
        # 三种物理换行，声明后的注释不必先满足 UTF-8。
        header = self.raw.replace(b'\r\n', b'\n').replace(b'\r', b'\n')
        lines = iter(header.split(b'\n', 2))

        def readline():
            line = next(lines, b'')
            bom = codecs.BOM_UTF8 if line.startswith(codecs.BOM_UTF8) else b''
            return bom + line[len(bom):].decode('ascii', 'replace').encode('ascii', 'replace') + b'\n'

        encoding, _ = tokenize.detect_encoding(readline)
        return self.raw.decode(encoding, 'strict')

    @cached_property
    def text(self):
        if os.path.splitext(self._path)[1].lower() == '.py':
            return self.python_text
        return self.raw.decode('utf8', 'replace')

    def normalizer_text(self, language):
        # PHP 词法位置和键切片必须取自同一份未折叠换行的原文。代理转义
        # 只交给词法适配器，非法字节不能与真正的 U+FFFD 混淆。
        if language == 'php':
            return self.raw.decode('utf8', 'surrogateescape') if '\ufffd' in self.text else self.text
        return self.source if language == "python" else self.text

    @cached_property
    def file_id(self):
        # 摘要只需原始字节。解析或交付首次请求身份时才生成相对名。
        try:
            return os.path.relpath(self._path, self._root)
        except ValueError:  # Windows 跨盘符
            return self._path

    @property
    def source(self):
        # 保留原归一化器文本模式读取时的通用换行语义。
        return self.text.replace('\r\n', '\n').replace('\r', '\n')


@dataclass(frozen=True)
class ParseConfig:
    language: str
    dialect: str
    parser: str
    options: str
    feature_version: int | None = None


def default_config(language):
    if language == 'python':
        return ParseConfig(language, 'python3', 'ast-' + sys.version.split()[0], 'exec-v1')
    if language != 'php':
        raise ValueError(language)
    try:
        release = version('lphply')
    except PackageNotFoundError:
        release = version('phply')
    return ParseConfig(language, 'php', 'phply-' + release, 'tracking-v1')


def _copy_tree(root):
    """原生语法树是有向无环图。后序复制避免随表达式深度消耗调用栈。"""
    from phply.phpast import Node

    copies = {}
    stack = [(root, False)]
    while stack:
        item, ready = stack.pop()
        key = id(item)
        if key in copies:
            continue
        if isinstance(item, (ast.AST, Node)):
            children = vars(item).values()
        elif isinstance(item, (list, tuple)):
            children = item
        elif isinstance(item, dict):
            children = item.values()
        elif item is None or item is Ellipsis or type(item) in (bool, int, float, complex, str, bytes):
            copies[key] = item
            continue
        else:
            raise TypeError(f'不支持的语法树字段类型 {type(item).__name__}')
        if not ready:
            stack.append((item, True))
            stack.extend((child, False) for child in children if id(child) not in copies)
        elif isinstance(item, (list, tuple)):
            copies[key] = type(item)(copies[id(child)] for child in item)
        elif isinstance(item, dict):
            copies[key] = {name: copies[id(child)] for name, child in item.items()}
        else:
            node = copy(item)
            vars(node).update((name, copies[id(child)]) for name, child in vars(item).items())
            copies[key] = node
    return copies[id(root)]


@dataclass(frozen=True)
class ParseArtifact:
    file_id: str
    raw_digest: str
    text_digest: str | None
    config: ParseConfig
    status: str
    diagnostics: tuple[str, ...]
    mapping: str
    _tree: object = field(repr=False, compare=False)

    def tree(self):
        # 预处理旧读者和归一化器都可能修改原生节点。
        return _copy_tree(self._tree)


from contextvars import ContextVar
from weakref import ref

_active_source = ContextVar('active_source', default=None)


def active_source():
    handle = _active_source.get()
    return handle() if handle else None


def _manifest_names(files):
    return tuple(os.fspath(name) for _, group in files or () for name in group.get('list', ()))


@dataclass(frozen=True)
class SourceIndex:
    owner: object
    target: str
    names: tuple
    entries: object
    manifest_id: str = None

    def __bool__(self):
        return bool(self.entries)

    def matches(self, target, files):
        return (self.target == os.path.normcase(os.path.abspath(target or '.'))
                and self.names == _manifest_names(files))


def capture_sources(target, files):
    """独立生产者在取得结果时冻结输入，延迟发布只传递返回的凭据。"""
    with ParseContext(target) as context:
        for name in _manifest_names(files):
            try:
                context.admitted_snapshot(context.canonical(target, name), 512 * 1024)
            except OSError:
                continue
        return context.source_index(files)


class ParseContext:
    def __init__(self, target):
        self._cwd = os.getcwd()
        self._bounded = bool(target)
        self.parse_diagnostics = {}
        self.derived = {}
        self.script_units = {}
        self.page_inputs = {}
        self.archives = {}
        self.rejected = []
        self.target = os.path.abspath(target or '.')
        self._target_key = os.path.normcase(self.target)
        self._target_is_file = os.path.isfile(self.target)
        self._root = os.path.dirname(self.target) if self._target_is_file else self.target
        self._identities = {}
        self._paths = {}
        self._canonical = {}
        self._oversize = set()
        self._sources = {}
        self._failures = {}
        self._records = {}
        self._artifacts = {}
        self.verified_parts = {}
        self._configs = {}
        self.events = {}
        self.closed = False
        self._build = object()
        self._manifest = None

    @cached_property
    def physical_root(self):
        return os.path.realpath(self._root)

    @cached_property
    def _derived_root(self):
        return os.path.normcase(os.path.join(self.physical_root, '.kunlun-derived'))

    @property
    def logical_root(self):
        return self._root

    def register_manifest(self, target, files):
        if self._identity(target or '.')[0] == self._target_key:
            self._manifest = (files, _manifest_names(files))

    def active_index(self, target, files):
        if (self.closed or not self._manifest or self._manifest[0] is not files
                or self._manifest[1] != _manifest_names(files)
                or self._identity(target or '.')[0] != self._target_key):
            return None
        return self.source_index(files)

    def bind_input(self, doc):
        from tools.input_manifest import alias_index
        self.manifest_id = doc['manifest_id']
        self._frozen_names = alias_index(doc)
        self._frozen_aliases = {
            r['physical']:tuple(n for n in r['aliases'] if self._frozen_names[n] == key)
            for key,r in doc['files'].items()}

    def source_index(self, files, evidence=None):
        """只投影本任务已经读取的字节，不在定位时重新打开文件。"""
        from tools.input_manifest import aliases
        index = {}
        manifest_id = getattr(self, 'manifest_id', None)
        for _, group in files or ():
            for name in group.get('list', ()):
                if manifest_id and not self._frozen_names.get(os.fspath(name)):
                    manifest_id = None
                path = self.resolve(self.target, name)
                try:
                    key, physical = self._source_identity(path)
                except ValueError:
                    continue
                source = self._sources.get(key)
                if source is not None:
                    if evidence is not None:
                        fact = evidence.get(physical, {})
                        if fact.get('status') != 'success' or fact.get('digest') != source.raw_digest:
                            continue
                    names = (self._frozen_aliases.get(physical, ()) if getattr(self, "manifest_id", None)
                             else aliases(name, path, physical, self.physical_root, self.target, self._root))
                    for alias in names:
                        if index.setdefault(alias, source) is not source:
                            index[alias] = None
        from types import MappingProxyType
        return SourceIndex(self._build, self._target_key, _manifest_names(files), MappingProxyType(index),
                           manifest_id)

    def __enter__(self):
        self._source_token = _active_source.set(ref(self))
        return self

    def __exit__(self, *exc):
        _active_source.reset(self._source_token)
        self.close()

    def close(self):
        self.publication = None
        self._manifest = self.manifest_id = self._frozen_names = self._frozen_aliases = None
        self._paths.clear()
        self._canonical.clear()
        self._identities.clear()
        self._oversize.clear()
        self.page_inputs.clear()
        self._sources.clear()
        self._failures.clear()
        self._records.clear()
        self._artifacts.clear()
        self.verified_parts.clear()
        self.closed = True

    def derive(self, origin, step, tool, args, unit, raw, line=None):
        """逻辑文件只在本次内存清单内存在，不读取磁盘上的同名文件。"""
        origin = self.canonical(self.target, origin)
        source = self.snapshot(origin)
        relative = os.path.relpath(origin, self.physical_root).replace(os.sep, '/')
        if not unit or any(x in ('', '.', '..') or ':' in x for x in unit.split('/')) or chr(92) in unit:
            raise ValueError('非法派生路径')
        token = hashlib.sha256(relative.encode()).hexdigest()
        name = os.path.join(self.physical_root, '.kunlun-derived', token, *unit.split('/'))
        key = self._identity(name)[0]
        if key in self._sources or os.path.realpath(name) != name:
            raise ValueError('派生身份冲突')
        digest = hashlib.sha256(raw).hexdigest()
        self._sources[key] = Snapshot(name, self.physical_root, digest, hashlib.md5(raw).hexdigest(), len(raw), raw)
        self._canonical[key] = name
        self.derived[name] = dict(source=origin, step=step, tool=tool, arguments=args, unit=unit,
                                  version=source.raw_digest, output=digest, source_line=line,
                                  lines=len(raw.splitlines()), text=raw.decode('utf8', 'replace'))
        return name

    def _check(self, absolute, path=None):
        if not self._bounded:
            return
        root = self.physical_root
        if path is None:
            path = os.path.realpath(absolute)
        try:
            inside = os.path.commonpath([root, path]) == root
        except ValueError:
            inside = False
        reason = 'outside_root'
        if inside:
            # 只检查根下的保留子树，首次需要 file_id 时才计算相对名。
            if os.path.commonpath([self._derived_root, path]) != self._derived_root:
                return
            if path in self.derived:
                return
            reason = 'unregistered_derived'
        self.rejected.append([str(absolute), reason])
        raise ValueError(reason)

    def resolve(self, target, path):
        """同一目标和输入只做一次路径选择，后续不再查询候选文件是否存在。"""
        # 摘要仍使用原路径拼写，文件访问固定在任务起始目录。
        if not target or os.path.isabs(path):
            return path
        key = (self._identity(target)[0], os.fspath(path))
        if key not in self._paths:
            self._paths[key] = os.path.join(self._root, path)
        return self._paths[key]

    def canonical_many(self, target, paths):
        """同目录批量核实普通文件。目录别名、链接和无法确认的条目仍走物理路径解析。"""
        pending = {}
        selected = set()
        for path in paths:
            key, absolute = self._identity(self.resolve(target, path))
            if key in self._canonical:
                selected.add(self._canonical[key])
            else:
                directory, name = os.path.split(absolute)
                pending.setdefault(directory, {})[name] = key
        for directory, names in pending.items():
            if len(names) > 1:
                try:
                    parent = self.physical_root if directory == self._root else os.path.realpath(directory)
                    self._check(directory, parent)
                    # 大目录内的稀疏输入限制枚举成本，余下路径逐个核实。
                    budget = 4 * len(names)
                    with os.scandir(directory) as entries:
                        for i, entry in enumerate(entries):
                            if not names or i >= budget:
                                break
                            if entry.name not in names or not entry.is_file(follow_symlinks=False):
                                continue
                            if os.name == 'nt' and (entry.stat(follow_symlinks=False).st_file_attributes
                                                    & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                                continue
                            physical = os.path.join(parent, entry.name)
                            selected.add(self._bind(names.pop(entry.name), entry.path, physical))
                except OSError:
                    pass
            for name in names:
                selected.add(self.canonical(target, os.path.join(directory, name)))
        return selected

    def _bind(self, key, absolute, physical):
        """登记前先校验边界，批量或逐个发现的别名均使用首次登记的实体名。"""
        self._check(absolute, physical)
        selected = self._canonical.setdefault(os.path.normcase(physical), physical)
        return self._canonical.setdefault(key, selected)

    def canonical(self, target, path):
        """固定首次选中的物理路径，同一文件的别名共用快照和图身份。"""
        key, absolute = self._identity(self.resolve(target, path))
        if key not in self._canonical:
            return self._bind(key, absolute, os.path.realpath(absolute))
        return self._canonical[key]

    def _is_file(self, candidate):
        # 单文件目标的父目录候选可能正是目标本身。
        key, absolute = self._identity(candidate)
        return self._target_is_file if key == self._target_key else os.path.isfile(absolute)

    def _identity(self, path):
        name = os.fspath(path)
        if name not in self._identities:
            absolute = os.path.abspath(os.path.join(self._cwd, name))
            self._identities[name] = os.path.normcase(absolute), absolute
        return self._identities[name]

    def _source_identity(self, path):
        # 快照接口的相对名以构建起始目录为基准，清单相对名由调用者先 resolve。
        if self.closed:
            raise RuntimeError('构建已结束')
        return self._identity(self.canonical(None, path))

    def snapshot(self, path, *, limit=None):
        key, absolute = self._source_identity(path)
        if key in self._oversize:
            if limit is not None:
                return None
            raise OSError('本次构建已按大小跳过该输入')
        if key in self._failures:
            raise OSError(self._failures[key], '原始快照不可用', path)
        if key not in self._sources:
            try:
                with open(absolute, 'rb') as stream:
                    raw = stream.read() if limit is None else stream.read(limit + 1)
                if limit is not None and len(raw) > limit:
                    self._oversize.add(key)
                    return None
            except OSError as exc:
                self._failures[key] = exc.errno
                raise
            self._sources[key] = Snapshot(absolute, self.physical_root, hashlib.sha256(raw).hexdigest(),
                                          hashlib.md5(raw).hexdigest(), len(raw), raw)
        return self._sources[key]

    def exceeds_limit(self, path, limit):
        return self.admitted_snapshot(path, limit) is None

    def admitted_snapshot(self, path, limit):
        """先检查大小，超限只记标记。其余按实际读取的字节数决定准入。"""
        key, absolute = self._source_identity(path)
        if key in self._sources and self._sources[key]._path in self.derived:
            return self.snapshot(absolute)
        if os.path.splitext(absolute)[1].lower() in ('.jar', '.class'):
            return self.snapshot(absolute)
        if key in self._sources:
            source = self._sources[key]
            return source if source.size <= limit else None
        if key in self._oversize:
            return None
        if key not in self._failures:
            try:
                if os.path.getsize(absolute) > limit:
                    self._oversize.add(key)
                    return None
            except OSError:
                # 无法取得元数据时仍按上限读取，不能退回无界读取。
                pass
        return self.snapshot(path, limit=limit)

    def deliver(self, stage, path, artifact):
        try:
            return artifact.tree()
        except Exception as exc:
            self.record(stage, path, 'delivery_failed', type(exc).__name__, artifact)
            return None

    def _event_key(self, stage, path):
        # 未获准读取的路径仍须记录失败，不能为记录事件再次准入。
        key, absolute = self._identity(path)
        return stage, os.path.normcase(self._canonical.get(key, absolute))

    def record(self, stage, path, status, reason=None, artifact=None):
        key = self._event_key(stage, path)
        self.events[key] = (status, reason)
        self._artifacts[key] = artifact
        return artifact

    def artifact(self, path, stage) -> ParseArtifact | None:
        """只读该阶段最近一次的解析记录，未取得文本或已经释放时返回空。"""
        return self._artifacts.get(self._event_key(stage, path))

    def counts(self, stage):
        return Counter(status for (name, _), (status, _) in self.events.items() if name == stage)

    def config(self, language):
        if language not in self._configs:
            self._configs[language] = default_config(language)
        return self._configs[language]

    def parse(self, path, language, *, stage='graph', skip=False, config=None):
        source = self.snapshot(path)
        default = self.config(language)
        config = config or default
        if (config.language, config.dialect, config.parser, config.options) != (
                language, default.dialect, default.parser, default.options):
            self.record(stage, path, 'failed', 'incompatible_config')
            raise ValueError('语言、方言、解析器或配置不兼容')
        if config.feature_version is not None and language != 'python':
            raise ValueError('该方言不支持 feature_version')
        key = (self._identity(source._path)[0], source.raw_digest)
        records = self._records.setdefault(key, {})
        reason = None
        if skip:
            result = ParseArtifact(source.file_id, source.raw_digest, None, config, 'unprecom',
                                   ('unprecom',), 'unknown', None)
            return self.record(stage, path, 'skipped', 'unprecom', result)
        if config not in records:
            if records:
                reason = 'configuration_changed'
            try:
                text = source.python_text if language == 'python' else source.text
            except (SyntaxError, UnicodeError, LookupError) as exc:
                records[config] = ParseArtifact(source.file_id, source.raw_digest, None, config,
                                                'decode_error', (type(exc).__name__,), 'unknown', None)
            else:
                records[config] = self._attempt(source, path, config, text, ())
        result = records[config]
        if stage == 'pre' and result.status == 'syntax_error' and language == 'php':
            from core.pretreatment import Pretreatment
            try:
                repaired = Pretreatment._repair_php_code_for_parser(source.text)
            except Exception:
                status = 'repair_failed'
            else:
                status = 'repair_noop' if repaired == source.text else None
            if status:
                result = replace(result, status=status, diagnostics=result.diagnostics + (status,))
            else:
                result = self._attempt(source, path, config, repaired, result.diagnostics)
            records[config] = result
        if result.status == 'ok':
            state = 'original'
        elif result.status == 'ok_repaired' and stage == 'pre':
            state = 'repaired'
        else:
            state = 'failed'
            if result.status == 'ok_repaired':
                reason = 'pre_only_repair'
                result = replace(result, status=reason, _tree=None)
            elif reason is None:
                reason = result.status
        return self.record(stage, path, state, reason, result)

    @staticmethod
    def _attempt(source, path, config, text, diagnostics):
        from core import pretreatment as pre
        retry = bool(diagnostics)
        tree = None
        status = 'ok_repaired' if retry else 'ok'
        try:
            if config.language == 'python':
                tree = ast.parse(source.raw, filename=path, feature_version=config.feature_version)
            else:
                parser = pre.make_parser()
                stream = pre.new_php_lexer()
                if ',' in text:
                    from core.php_lexer import bind_call_arguments
                    bind_call_arguments(parser)
                if '[' in text or 'array' in text.lower():
                    from core.php_lexer import bind_array_literals
                    bind_array_literals(parser)
                if '[' in text:
                    from core.php_lexer import bind_array_offsets
                    bind_array_offsets(parser)
                if "'" in text or '"' in text:
                    from core.php_lexer import bind_literals
                    bind_literals(parser, stream, text)
                if '?' in text:
                    from core.php_lexer import preserve_short_ternary
                    preserve_short_ternary(parser)
                if '?->' in text:
                    from core.php_lexer import bind_nullsafe
                    bind_nullsafe(parser)
                parsed = parser.parse(text, debug=False, lexer=stream, tracking=True)
                if hasattr(stream, 'invalid_escape_line'):
                    error = SyntaxError('双引号字符串含无效转义')
                    error.lineno = stream.invalid_escape_line
                    raise error
                if hasattr(stream, 'invalid_literal_line'):
                    error = SyntaxError('字符串字面量前缺少运算符')
                    error.lineno = stream.invalid_literal_line
                    raise error
                if hasattr(stream, 'missing_argument_line'):
                    error = SyntaxError('函数调用缺少实参')
                    error.lineno = stream.missing_argument_line
                    raise error
                tree = parsed
        except Exception as exc:
            if retry:
                status = 'assertion_error' if isinstance(exc, AssertionError) else 'syntax_error_after_repair'
            elif isinstance(exc, pre.PhpLexerUnderflow):
                status = 'lexer_underflow'
            elif isinstance(exc, SyntaxError):
                status = 'syntax_error'
            elif isinstance(exc, AssertionError):
                status = 'assertion_error'
            elif config.language == 'python':
                status = 'parse_error'
            else:
                raise
            diagnostics += (f'{type(exc).__name__}@{getattr(exc, "lineno", None)}',)
        digest = hashlib.sha256(text.encode()).hexdigest()
        mapping = 'exact' if not retry and source.raw_digest == digest else 'unknown'
        return ParseArtifact(source.file_id, source.raw_digest, digest, config, status,
                             diagnostics, mapping, tree)
