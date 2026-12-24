"""单次构建持有原始快照与解析记录。仅在内存中使用。"""
from __future__ import annotations

import ast
import hashlib
import os
import sys
from collections import Counter
from copy import deepcopy
from dataclasses import dataclass, field, replace
from importlib.metadata import version, PackageNotFoundError


def source_path(target, path):
    if not target or os.path.isabs(path):
        return path
    for base in (target, os.path.dirname(target), ""):
        candidate = os.path.join(base, path)
        if os.path.isfile(candidate):
            return candidate
    return os.path.join(target, path)


@dataclass(frozen=True)
class Snapshot:
    file_id: str
    raw_digest: str
    checksum: str
    size: int
    text: str = field(repr=False)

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
        return deepcopy(self._tree)


class ParseContext:
    def __init__(self, target):
        self.target = os.path.abspath(target or '.')
        self._sources = {}
        self._failures = {}
        self._records = {}
        self._artifacts = {}
        self._configs = {}
        self.events = {}
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        self._sources.clear()
        self._failures.clear()
        self._records.clear()
        self._artifacts.clear()
        self.closed = True

    def snapshot(self, path):
        if self.closed:
            raise RuntimeError('构建已结束')
        key = os.path.normcase(os.path.abspath(path))
        if key in self._failures:
            raise OSError(self._failures[key], '原始快照不可用', path)
        if key not in self._sources:
            try:
                with open(path, 'rb') as stream:
                    raw = stream.read()
            except OSError as exc:
                self._failures[key] = exc.errno
                raise
            base = os.path.dirname(self.target) if os.path.isfile(self.target) else self.target
            try:
                file_id = os.path.relpath(path, base)
            except ValueError:  # Windows 跨盘符
                file_id = os.path.abspath(path)
            self._sources[key] = Snapshot(file_id, hashlib.sha256(raw).hexdigest(),
                                          hashlib.md5(raw).hexdigest(), len(raw), raw.decode('utf8', 'ignore'))
        return self._sources[key]

    def size(self, path):
        source = self._sources.get(os.path.normcase(os.path.abspath(path)))
        return source.size if source else os.path.getsize(path)

    def record(self, stage, path, status, reason=None, artifact=None):
        key = (stage, os.path.normcase(os.path.abspath(path)))
        self.events[key] = (status, reason)
        self._artifacts[key] = artifact
        return artifact

    def artifact(self, path, stage) -> ParseArtifact | None:
        """只读该阶段最近一次的解析记录，未取得文本或已经释放时返回空。"""
        return self._artifacts.get((stage, os.path.normcase(os.path.abspath(path))))

    def counts(self, stage):
        return Counter(status for (name, _), (status, _) in self.events.items() if name == stage)

    def parse(self, path, language, *, stage='graph', skip=False, config=None):
        source = self.snapshot(path)
        if language not in self._configs:
            self._configs[language] = default_config(language)
        default = self._configs[language]
        config = config or default
        if (config.language, config.dialect, config.parser, config.options) != (
                language, default.dialect, default.parser, default.options):
            self.record(stage, path, 'failed', 'incompatible_config')
            raise ValueError('语言、方言、解析器或配置不兼容')
        if config.feature_version is not None and language != 'python':
            raise ValueError('该方言不支持 feature_version')
        key = (os.path.normcase(os.path.abspath(path)), source.raw_digest)
        records = self._records.setdefault(key, {})
        reason = None
        if skip:
            result = ParseArtifact(source.file_id, source.raw_digest, None, config, 'unprecom',
                                   ('unprecom',), 'unknown', None)
            return self.record(stage, path, 'skipped', 'unprecom', result)
        if config not in records:
            if records:
                reason = 'configuration_changed'
            records[config] = self._attempt(source, path, config, source.text, ())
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
                tree = ast.parse(text, filename=path, feature_version=config.feature_version)
            else:
                tree = pre.make_parser().parse(text, debug=False, lexer=pre.new_php_lexer(), tracking=True)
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
