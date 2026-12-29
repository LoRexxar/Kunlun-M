"""AST Graph Pipeline — 将 Pretreatment 的 AST 预处理结果构建为统一 IR 图。

调用时机：在 ``ast_object.pre_ast_all()`` 完成之后。
只处理已有 Normalizer 实现的语言，其余语言静默跳过。

用法::

    from core.pretreatment import ast_object
    from core.graph.graph_pipeline import build_ast_graph

    ast_object.init_pre(target_directory, files)
    ast_object.pre_ast_all(main_language)

    graph = build_ast_graph(ast_object, graph_dir="./graph_cache")
"""

from __future__ import annotations

from contextlib import nullcontext
from core.parse_context import ParseContext

import hashlib
import os
import re
import sqlite3
import tempfile
import warnings
from typing import TYPE_CHECKING

from utils.log import logger

if TYPE_CHECKING:
    from core.pretreatment import Pretreatment

__all__ = ["build_ast_graph", "load_cached_graph"]

# 各语言图构建兼容版本：覆盖解析规范化与构图边构建两个阶段。
# 某语言的规范化或边构建输出语义变化时递增该语言版本；展示层改动不递增。
_GRAPH_BUILD_VERSIONS = {
    "php": 50,  # 数组键引号与可选的二进制前缀分离
    "java": 59,
    "javascript": 20,
    "typescript": 27,
    "python": 69,  # 按比较值与短路出口计算读点来源
    "go": 15,
    "c": 12,
    "cpp": 13,
    "ruby": 9,
    "rust": 6,
    "csharp": 7,
    "kotlin": 8,
    "lua": 15,
}
_DEFAULT_GRAPH_BUILD_VERSION = 1
# 跨语言的局部端点校验凭据，与语言输出语义版本分别演进。
_STRUCTURE_VERSION = 1
# 兼容旧属性名，值来自同一份构建兼容版本表。
_PHP_OUTPUT_VERSION = _GRAPH_BUILD_VERSIONS["php"]


def _graph_build_version(language: str) -> int:
    return _GRAPH_BUILD_VERSIONS.get((language or "").lower(),
                                     _DEFAULT_GRAPH_BUILD_VERSION)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _compute_file_hash(filepath: str) -> str:
    """计算文件内容的 MD5 哈希。"""
    h = hashlib.md5()
    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
    except OSError:
        return ""
    return h.hexdigest()


def _try_get_normalizer(language: str):
    """尝试获取语言的 Normalizer 类。

    优先走 registry（``normalizers/__init__.py``），失败则静默返回 None。

    Args:
        language: 语言标识（php / javascript / java / python / go / c）。

    Returns:
        Normalizer **类**（不是实例），或 None。
    """
    try:
        from core.graph.normalizers import get_normalizer
        return get_normalizer(language)
    except (KeyError, ImportError):
        return None


# ---------------------------------------------------------------------------
# Per-language code file extensions (ONLY files that should be AST-parsed)
# .xml, .jar, etc. are intentionally excluded — they are not source code
# ---------------------------------------------------------------------------
# Fix 120: .inc 是遗留 PHP 库扩展——pfSense 整个 include 库（src/etc/inc/*.inc，
# 含 CVE-2026-111215 的 exec sink interfaces.inc:3379）、phpMyAdmin libraries 等
# 都用它；不在扩展集内 = 文件发现层静默丢弃整个库。但 .inc 也被模板系统用作
# HTML 片段（phplist ui/*/footer.inc），故配套内容甄别（见 _INC_PHP_OPEN_RE）。
from tools.languages import _CODE_EXT_MAP, _LANG_ALIASES, normalize_language, ts_grammar, script_skip, dependency_path, SOURCE_LIMIT

# Fix 120: .inc 内容甄别——仅 PHP 开标签（<?php / <?= / <?，容忍 BOM 与前导空白）
# 开头的 .inc 才按 PHP 收录；HTML 模板片段 .inc 跳过（skipped_special）。
_INC_PHP_OPEN_RE = re.compile(r"^(?:\ufeff|\s)*<\?")

_MAX_GRAPH_FILE_SIZE = SOURCE_LIMIT


_SNAPSHOT_EXTENSIONS = _CODE_EXT_MAP['php'] | _CODE_EXT_MAP['python']
_CODE_EXTENSIONS = frozenset().union(*_CODE_EXT_MAP.values())


def _input_manifest(target, files, context):
    """文件节点和摘要使用同一份有序、按物理路径去重的输入。"""
    inputs = [path for _, group in files or () if isinstance(group, dict) for path in group.get('list', ())]
    with nullcontext(context) if context is not None else ParseContext(target) as current:
        if not any(os.path.splitext(p)[1].lower() in _SNAPSHOT_EXTENSIONS for p in inputs):
            if any(os.path.splitext(p)[1].lower() in _CODE_EXTENSIONS for p in inputs):
                # 非试点源码保留首次出现的顺序，顺序也是摘要的一部分。
                paths = dict.fromkeys(current.canonical(target, p) for p in inputs)
                return list(paths)
        paths = current.canonical_many(target, inputs)
    return sorted(paths)


class InputDigest(str):
    """字符串保持旧接口。只有带完整目录的本次凭据允许跨目录版本复用。"""
    def __new__(cls, value, catalog=None, script_units=None):
        result = super().__new__(cls, value)
        result.catalog = catalog
        from tools.input_manifest import script_gaps
        result.script_gaps = None if script_units is None else {
            lang: script_gaps(script_units, {lang}) for lang in ('javascript', 'typescript')
        }
        return result

    def dependency(self, scope):
        if scope not in ('python', 'php') or self.catalog is None:
            return str(self)
        digest = hashlib.sha256()
        for path, (checksum, owner, aliases) in self.catalog.items():
            # 成员及顺序仍影响文件节点。只有确认独立的正文可排除。
            digest.update(os.fsencode(path) + b'\0' + owner.encode() + b'\0')
            if owner in ('shared', scope):
                digest.update(checksum.encode())
        return digest.hexdigest()


def script_scope_matches(graph, languages, digest):
    """先核对本次分片的物理实体和额外覆盖状态，再允许交付旧图。"""
    scripts = {'javascript', 'typescript'}.intersection(languages)
    if not scripts:
        return True
    if not isinstance(digest, InputDigest) or digest.catalog is None or digest.script_gaps is None:
        return False
    scope = graph['scope_evidence'] if 'scope_evidence' in graph.attributes() else None
    files = scope.get('files') if isinstance(scope, dict) else None
    if not isinstance(files, dict):
        return False
    extensions = set().union(*(_CODE_EXT_MAP.get(lang, ()) for lang in languages))
    direct = {path for path in digest.catalog if os.path.splitext(path)[1].lower() in extensions}
    gaps = {path: reason for lang in scripts for path, reason in digest.script_gaps[lang].items()}
    if files.keys() != direct | gaps.keys():
        return False
    for path, reason in gaps.items():
        expected = 'failed' if reason == 'read_error' else 'skipped'
        if files[path].get('status') != expected or files[path].get('reason') != reason:
            return False
    return True


def scan_input_digest(target, files, parse_context=None, *, include_empty=False):
    """一次清单冻结内容，分片另按所属语言和明确共享依赖取摘要。"""
    with nullcontext(parse_context) if parse_context is not None else ParseContext(target) as context:
        manifest = _input_manifest(target, files, context)
        if not manifest and not include_empty:
            return None
        digest = _manifest_digest(manifest, context, files, target)
        if digest is not None:
            context.register_manifest(target, files)
        return digest


def _manifest_digest(manifest, parse_context, files=None, target=None):
    digest = hashlib.sha256()
    catalog = {}
    aliases = {}
    shared = set()
    if parse_context is not None:
        for _, group in files or ():
            if not isinstance(group, dict):
                continue
            for name in group.get('list', ()):
                path = parse_context.canonical(target, name)
                aliases.setdefault(path, []).append(str(name))
                if group.get('shared'):
                    shared.add(path)
    for path in manifest:
        try:
            if parse_context is not None:
                source = parse_context.admitted_snapshot(path, _MAX_GRAPH_FILE_SIZE)
                checksum = source.checksum if source is not None else "oversize"
            elif os.path.getsize(path) > _MAX_GRAPH_FILE_SIZE:
                checksum = "oversize"
            else:
                checksum = _compute_file_hash(path)
        except OSError:
            return None
        if not checksum:
            return None
        ext = os.path.splitext(path)[1].lower()
        owner = 'shared'
        if path not in shared and checksum != 'oversize':
            if ext in ('.txt', '.md'):
                owner = 'directory'
            elif ext in _CODE_EXT_MAP['python']:
                owner = 'python'
            elif ext in _CODE_EXT_MAP['php']:
                owner = 'php'
        if parse_context and path in parse_context.derived:
            from tools.input_manifest import fingerprint
            step = parse_context.derived[path]
            checksum = fingerprint("derived", {k:v for k,v in step.items() if k not in ("text", "source")})
        if parse_context and path in parse_context.script_units:
            from tools.input_manifest import fingerprint
            # 公共摘要只包含原件决定的引用身份和顺序。脚本能力与覆盖策略
            # 由脚本构建版本隔离，完整的逐引用记录仍进入受管清单。
            references = [{k: v for k, v in unit.items()
                           if k not in ('language', 'coverage_language', 'source_line', 'reason')}
                          for unit in parse_context.script_units[path]]
            checksum = fingerprint('script-units', [checksum, references])
        if ext in ('.jar', '.class') and parse_context:
            from tools.input_manifest import fingerprint
            archive = parse_context.archives.get(path, {})
            checksum = fingerprint("archive-v4", [parse_context.snapshot(path).raw_digest,
                                                   archive.get("status"), archive.get("tool"),
                                                   archive.get("reason"), archive.get("entries")])
        catalog[path] = (checksum, owner, tuple(sorted(set(aliases.get(path, ())))))
        digest.update(os.fsencode(path) + b"\0" + checksum.encode("ascii"))
    return InputDigest(digest.hexdigest(), catalog, parse_context.script_units if parse_context else None)


def _language_scope(languages):
    if isinstance(languages, str):
        languages = [languages]
    return ",".join(sorted({_LANG_ALIASES.get(lang.lower(), lang.lower())
                            for lang in languages or [] if lang}))


def parser_identity(language, context=None):
    from core import parse_context
    from dataclasses import asdict
    config = context.config(language) if context else parse_context.default_config(language)
    return dict(asdict(config), normalizer=_graph_build_version(language))


def build_graph_set(scan_id, target, files, languages):
    """独立调用显式声明整套语言，在同一快照内完成后一次替换目录。"""
    import uuid
    from core.graph.graph_io import AstGraphIO
    from core.graph.workspace import ensure_scan_dir
    scopes = [_language_scope([name]) for name in languages]
    if not scopes or len(set(scopes)) != len(scopes) or not all(scopes):
        raise ValueError('独立计划为空或重复')
    owner = uuid.uuid4().hex
    saved = {}
    with ParseContext(target) as context:
        digest = scan_input_digest(target, files, context, include_empty=True)
        if not digest:
            raise ValueError('无法冻结输入')
        for scope in scopes:
            graph = build_ast_graph(files=files, language=[scope], target_directory=target,
                                    parse_context=context)
            if graph_build_issue(graph):
                raise ValueError('独立图不完整')
            saved[scope] = graph
        merged = AstGraphIO.merge(saved) if len(saved)>1 else saved[scopes[0]]
        if graph_build_issue(merged):
            raise ValueError('独立合并不完整')
        for scope, graph in saved.items():
            save_scan_graph(graph, scan_id, target, [scope], digest, len(digest.catalog),
                            roster=sorted(scopes), owner=owner)
        return merged


def save_scan_graph(graph, scan_id, target, languages, digest, file_count, *, roster=None, owner=None):
    from core.graph.workspace import ensure_scan_dir, get_workspace_db
    from core.graph.graph_io import AstGraphIO
    from core.graph.sqlite_index import ScanRecord

    from django.apps import apps
    if apps.ready:
        from web.graph_publication import guard_standalone
        guard_standalone(scan_id)
    # 写完独立图文件后再发布索引，并发读取者可继续读取上一版。
    directory = tempfile.mkdtemp(prefix="part-", dir=ensure_scan_dir(scan_id))
    meta = AstGraphIO(directory).save(graph)
    if roster:
        if graph_build_issue(AstGraphIO(directory).load()):
            raise ValueError('独立图回读不完整')
        meta.update(roster=roster, owner=owner)
    if isinstance(digest, InputDigest) and digest.catalog is not None:
        meta['catalog'] = digest.catalog
        meta['dependency'] = digest.dependency(_language_scope(languages))
    meta['file_nodes'] = graph['file_nodes'] if 'file_nodes' in graph.attributes() else {}
    ScanRecord(get_workspace_db()).publish_graph(
        scan_id, target, _language_scope(languages), digest, directory, meta, file_count)


# tree-sitter module name mapping
_TS_MODULE_MAP = {
    "go": "tree_sitter_go",
    "c": "tree_sitter_c",
    "cpp": "tree_sitter_cpp",
    "c++": "tree_sitter_cpp",
    "ruby": "tree_sitter_ruby",
    "rust": "tree_sitter_rust",
    "typescript": "tree_sitter_typescript",
    "csharp": "tree_sitter_c_sharp",
    "kotlin": "tree_sitter_kotlin",
    "lua": "tree_sitter_lua",
}


# Fix 41: PHP 数据文件识别阈值。
# _DATA_ITEM_RE 匹配 "123=>" / "'k'=>" 形态的数组项；
# _DATA_NOISE_RE 匹配任何带语义的 PHP 代码痕迹（函数/superglobal/控制流）。
_DATA_ITEM_RE = re.compile(r"(?:\d+|'[^']*'|\"[^\"]*\")\s*=>")
_DATA_NOISE_RE = re.compile(
    r"\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES|SESSION|ENV)"
    r"|\bfunction\s+\w+\s*\("
    r"|\b(if|foreach|while|for|switch|return)\s*\("
    r"|\b(mysqli_query|mysql_query|pg_query|sqlite_query|exec|eval)\b"
)
# 数据文件合法携带的纯加载语句（tcpdf 字体表 include 兄弟映射文件）
_DATA_INCLUDE_RE = re.compile(
    r"include\s*\(\s*dirname\s*\(\s*__FILE__\s*\)", re.I)


def _looks_like_php_data_file(content: str) -> bool:
    """识别 PHP 数组形态的数据文件（TCPDF 字体/CID 映射表等）。

    特征：内容几乎全是 ``$x['k'] = array(k=>v, k=>v, ...);`` 的字面量
    映射项，且完全没有函数体 / superglobal / 查询调用 / 控制流。
    这类文件对污点分析零贡献，但会把图撑爆（单文件数万节点）。
    """
    # 去掉 PHP 开闭标签、注释、以及数据文件合法的兄弟文件加载语句
    body = content
    for _pat in (r"<\?php", r"<\?=", r"\?>"):
        body = re.sub(_pat, " ", body)
    body = re.sub(r"//[^\n]*", " ", body)
    body = re.sub(r"#[^\n]*", " ", body)
    body = _DATA_INCLUDE_RE.sub(" ", body)

    # 存在任何污点语义痕迹 → 不是数据文件
    if _DATA_NOISE_RE.search(body):
        return False

    # 数组项计数：至少 200 个 "k=>" 项才算映射表（正常配置文件只有几十项）
    n_items = len(_DATA_ITEM_RE.findall(body))
    if n_items < 200:
        return False

    # 平均每项非空白字符数：真实代码即使 200+ 项也携带长值/逻辑
    # （实测代码侧最小 121）；纯映射表每项 9-19 字符（CJK 码点 5 位数
    # 的 uni2cid=12.5，含字符串键的字体描述表=19）。< 20 视为数据形态。
    non_ws = len(re.sub(r"\s", "", body))
    if non_ws == 0:
        return False
    per_item = non_ws / n_items
    return per_item < 20


def _parse_source(filepath: str, language: str, parse_context=None):
    """Parse a source file into language-specific AST nodes.

    Returns:
        Parsed AST nodes, or None on failure / unsupported language.
    """
    if language in ('python', 'php'):
        with nullcontext(parse_context) if parse_context is not None else ParseContext(None) as context:
            try:
                artifact = context.parse(filepath, language)
                tree = context.deliver('graph', filepath, artifact) if artifact.status == 'ok' else None
                if parse_context is None and language == 'python' and tree is not None:
                    # 单独解析后走旧入口时，随树交付产生时的环境和原文摘要。
                    tree._parse_origin = (artifact.raw_digest, parser_identity(language, context))
                return tree
            except Exception as exc:
                context.record('graph', filepath, 'failed', type(exc).__name__)
                logger.debug('[GraphPipeline] %s: %s', filepath, exc)
                return None

    try:
        with nullcontext(parse_context) if parse_context is not None else ParseContext(None) as context:
            code = context.snapshot(filepath).text
    except OSError as e:
        logger.debug("[GraphPipeline] Parse OSError for %s: %s", filepath, e)
        return None

    logger.debug("[GraphPipeline] _parse_source: %s (%s), code_len=%d", filepath, language, len(code))
    try:
        if language == "java":
            from javalang.parser import Parser
            from javalang.tokenizer import Operator, tokenize

            class ExpressionParser(Parser):
                def parse_expression_3(self):
                    # 依赖在强转分支提前返回，尚未把已消费的外层前缀挂回节点。
                    ops = []
                    while self.tokens.look(len(ops)).value in Operator.PREFIX:
                        ops.append(self.tokens.look(len(ops)).value)
                    expr = super().parse_expression_3()
                    if ops and type(expr).__name__ == "Cast" and not getattr(expr, "prefix_operators", None):
                        expr.prefix_operators = ops
                    return expr

            return ExpressionParser(tokenize(code)).parse()

        elif language == "javascript":
            import esprima
            return esprima.parse(code, {"loc": True, "tolerant": True})

        elif language in _TS_MODULE_MAP:
            return _parse_tree_sitter(code, language, filepath)

    except Exception as e:
        import traceback
        if parse_context is not None and (language in _TS_MODULE_MAP or language == "javascript"):
            line, column = getattr(e, 'lineNumber', None), getattr(e, 'column', None)
            point = [line - 1, column - 1] if line and column else None
            parse_context.parse_diagnostics[filepath] = [
                dict(kind='parse', type=type(e).__name__, message=str(e),
                     range=[point, point] if point else None)]
        logger.debug("[GraphPipeline] Parse error for %s (%s): %s\n%s", filepath, language, e, traceback.format_exc())
        return None

    return None


def _report_parse_coverage(processed_ok: int, failures: dict[str, int], status_counts: dict[str, int]) -> None:
    """只报告本次建图实际使用的入口，预处理全失败时也要保留统计。"""
    label = 'parse failures by language'
    if status_counts:
        label = 'unparsed'
        failures = {k: v for k, v in status_counts.items() if k not in ('ok', 'ok_repaired')}
        processed_ok = sum(status_counts.values()) - sum(failures.values())
        if not failures:
            logger.info("[GraphPipeline] Parse coverage: %d/%d files parsed OK (100%%)", processed_ok, processed_ok)
    if not failures:
        return
    failed = sum(failures.values())
    total = processed_ok + failed
    if total <= 0:
        return
    detail = ', '.join(f'{k}={v}' for k, v in sorted(failures.items()))
    logger.warning(
        "[GraphPipeline] Parse coverage: %d/%d files parsed OK (%.1f%%) — %s: %s",
        processed_ok, total, 100.0 * processed_ok / total, label, detail)


def _parser_version(language):
    from importlib.metadata import PackageNotFoundError, version
    if language == 'javascript':
        import esprima
        return 'esprima@' + '.'.join(map(str, esprima.__version__))
    modules = ('tree_sitter', _TS_MODULE_MAP[language])
    try:
        return '/'.join(name + '@' + version(name) for name in modules)
    except PackageNotFoundError:
        return 'unverified'


def _diagnostics(tree, language):
    """保留可用语法树，另记错误和缺失节点的零基位置。"""
    if language == 'javascript':
        for item in getattr(tree, 'errors', ()) or ():
            point = [item.get('lineNumber', 1)-1, item.get('column', 1)-1]
            yield dict(kind='syntax', message=item.get('message',''), range=[point,point])
        return
    root = tree.root_node
    stack = [root]
    found = False
    while stack:
        node = stack.pop()
        if node.is_missing or node.type == 'ERROR' or node.is_error:
            found = True
            yield dict(kind='missing' if node.is_missing else 'error', type=node.type,
                       range=[list(node.start_point), list(node.end_point)],
                       bytes=[node.start_byte, node.end_byte])
        stack.extend(reversed(node.children))
    if root.has_error and not found:
        yield dict(kind='root_error', type=root.type, range=[list(root.start_point), list(root.end_point)])


def _parse_tree_sitter(code: str, language: str, filepath=""):
    """Parse source with tree-sitter."""
    module_name = _TS_MODULE_MAP.get(language)
    if not module_name:
        return None

    try:
        import importlib
        from tree_sitter import Language, Parser

        ts_mod = importlib.import_module(module_name)
        lang_func = (getattr(ts_mod, 'language_' + ts_grammar(filepath))
                     if language == 'typescript' else ts_mod.language)
        ts_lang = Language(lang_func())
        ts_parser = Parser(ts_lang)
        if language == "typescript":
            from core.graph.typescript import parse_typescript
            return parse_typescript(ts_parser, code.encode("utf8"))
        return ts_parser.parse(bytes(code, "utf8"))
    except ImportError:
        logger.debug("[GraphPipeline] tree-sitter for %s not installed", language)
        return None
    except Exception as e:
        logger.debug("[GraphPipeline] tree-sitter parse error (%s): %s", language, e)
        return None


# ---------------------------------------------------------------------------
# build_ast_graph
# ---------------------------------------------------------------------------

def build_ast_graph(
    pretreatment: "Pretreatment | None" = None,
    files: list | None = None,
    language: list[str] | None = None,
    target_directory: str | None = None,
    graph_dir: str | None = None,
    db_path: str | None = None,
    scan_id: int | str | None = None,
    input_digest: str | None = None,
    parse_context: ParseContext | None = None,
    *, coverage_only=False,
):
    """从 Pretreatment 的 ``pre_result`` 构建 AST 图。

    完整流程：

        1. 遍历 ``pretreatment.pre_result``
        2. 对每个文件检查是否有 Normalizer
        3. 有 → 调用 ``Normalizer().normalize(ast_nodes, filepath)``
        4. 通过 ``AstGraphBuilder`` 组装为 igraph Graph
        5. （可选）保存 ``.graphmlz`` + 更新 SQLite 索引

    When *files* and *language* are provided (new mode), this function iterates
    the file list directly: files matching the language's code extensions are
    AST-parsed and normalized; all others receive a File-only node (no children).
    传入预处理实例时只共享本次构建的解析上下文。

    Args:
        pretreatment: 预处理实例。
        parse_context: 与摘要及预处理共享的任务上下文，由调用者释放。
        graph_dir: 图文件输出目录。提供时保存 ``.graphmlz``。
        db_path: SQLite 数据库路径。提供时更新节点索引和文件哈希。
            未提供但设置了 ``scan_id`` 时，自动使用 workspace 共享 DB。
        scan_id: 扫描任务 ID。提供时把图保存到 ``workspace/<scan_id>/``
            并在 workspace DB 的 ``scans`` 表中登记。

    Returns:
        igraph.Graph 对象。无文件可处理时返回空图。
    """
    prepared = getattr(pretreatment, 'parse_context', None)
    if prepared is not None and parse_context is not None and prepared is not parse_context:
        raise ValueError('预处理和建图必须属于同一构建')
    context = parse_context or prepared
    target = target_directory or getattr(pretreatment, 'target_directory', None)
    with nullcontext(context) if context is not None else ParseContext(target) as current:
        return _build_ast_graph(pretreatment, files, language, target_directory, graph_dir,
                                db_path, scan_id, input_digest, current, coverage_only)


def _build_ast_graph(pretreatment, files, language, target_directory, graph_dir,
                     db_path, scan_id, input_digest, parse_context, coverage_only=False):
    try:
        import igraph as ig
    except ImportError:
        logger.warning("[GraphPipeline] igraph not installed, skip graph building")
        return ig.Graph(directed=True)

    from core.graph.graph_builder import AstGraphBuilder, GraphStructureError

    # 未指定 db_path 但有 scan_id → 使用 workspace 共享 DB
    managed = getattr(parse_context, 'publication', None)
    if coverage_only:
        from web.index.models import current_execution_attempt, TaskInputManifest, ScanTask
        from web.write_batches import BatchConflict
        if (not managed or parse_context.closed or managed[0] != int(scan_id)
                or managed[1] != current_execution_attempt(scan_id)
                or managed[2] != parse_context.manifest_id
                or not ScanTask.objects.filter(pk=scan_id, project_id=managed[3],
                    execution_attempt=managed[1], is_finished=2).exists()
                or not TaskInputManifest.objects.filter(task_id=scan_id, execution_attempt=managed[1],
                    manifest_id=managed[2], receipt__isnull=True).exists()):
            raise BatchConflict('覆盖执行已失效')
    if scan_id and not managed:
        from django.apps import apps
        if apps.ready:
            from web.graph_publication import guard_standalone
            guard_standalone(scan_id)
    if managed:
        db_path = None
    elif db_path is None and scan_id:
        from core.graph.workspace import get_workspace_db
        db_path = get_workspace_db()

    builder = AstGraphBuilder()
    structure_errors = []

    file_nodes = {}

    def append_file(path, result):
        try:
            index = builder._node_offset
            builder.add_file(*result)
            file_nodes[index] = path
        except GraphStructureError as exc:
            structure_errors.append(dict(exc.detail, file=path))
            logger.warning("[GraphPipeline] %s 局部结构错误 %s", path, exc)
            return False
        return True

    # 语言 → Normalizer 缓存，避免反复查询 registry
    normalizer_cache: dict[str, object] = {}

    processed_count = 0
    skipped_no_normalizer = 0
    skipped_empty_ast = 0
    skipped_special = 0
    skipped_large = 0
    file_only_count = 0
    errors = 0
    parse_failures = {}
    parser_versions = {}
    delivery_failures = 0
    notes = []

    def note_repair(path):
        artifact = parse_context.artifact(path, 'graph')
        if artifact is not None and artifact.status == 'pre_only_repair':
            notes.append(dict(file=artifact.file_id, status='ok_repaired',
                              mapping=artifact.mapping, reason=artifact.status))


    status_counts = {}
    # 只有成功加入图的文件才从未完成数中扣除。
    php_incomplete = 0
    applicable = 0
    completed = 0

    records = {}
    manifest = None
    scan_languages = language or (pretreatment.lan if pretreatment else [])
    if files is not None and language:
        # ── New path: iterate files directly, bypass pretreatment ──
        logger.debug("[GraphPipeline] New path: files=%d entries, language=%s", len(files), language)
        normalized_lans = normalize_language(language)
        scan_languages = normalized_lans

        # Build extension → language mapping for quick lookup
        code_ext_to_lang: dict[str, str] = {}
        for lan in normalized_lans:
            norm_cls = normalizer_cache.get(lan)
            if norm_cls is None:
                norm_cls = _try_get_normalizer(lan)
                normalizer_cache[lan] = norm_cls
            for ext in _CODE_EXT_MAP.get(lan, set()):
                code_ext_to_lang[ext] = lan

        manifest = _input_manifest(target_directory, files, parse_context)
        from tools.input_manifest import script_gaps
        gaps = script_gaps(parse_context.script_units, normalized_lans)
        for abs_filepath in manifest:
            if abs_filepath in gaps:
                reason = gaps[abs_filepath]
                status = 'failed' if reason == 'read_error' else 'skipped'
                if status == 'failed':
                    applicable += 1
                records[abs_filepath] = dict(status=status, reason=reason)
                parse_context.record('graph', abs_filepath, status, reason)
                continue
            file_ext = os.path.splitext(abs_filepath)[1].lower()

            detected_lang = code_ext_to_lang.get(file_ext)
            record = {}
            if detected_lang:
                records[abs_filepath] = record
                record.update(status='failed', reason='normalization')

            # 跳过特殊文件（minified / vendor / bundled 等）
            if detected_lang in ('javascript', 'typescript'):
                try:
                    reason = script_skip(abs_filepath, parse_context)
                except OSError:
                    reason = None  # 交给下方统一的原件读取失败处理
                if reason:
                    parse_context.record('graph', abs_filepath, 'skipped', reason)
                    record.update(status='skipped', reason=reason)
                    if reason == 'oversize':
                        skipped_large += 1
                    else:
                        skipped_special += 1
                    continue
            elif dependency_path(abs_filepath):
                parse_context.record('graph', abs_filepath, 'skipped', 'special')
                record.update(status='skipped', reason='special')
                skipped_special += 1
                continue

            # 跳过过大文件（>512KB，通常是 minified/bundled 代码）。
            # Fix 35: 100KB threshold silently skipped large
            # hand-written sources -- c2pa-rs store.rs is 359KB of
            # legitimate Rust and its skip hid the CVE-2026-95634
            # SSRF sink (fetch_remote_manifest) entirely.  Minified
            # bundles are still caught by script_skip above
            # (.min.js / node_modules / jquery); 512KB keeps a guard
            # against generated garbage without dropping real code.
            try:
                # 脚本已由 script_skip 按有效正文检查，不能再按补行后的长度拒绝。
                if (detected_lang not in ('javascript', 'typescript')
                        and parse_context.exceeds_limit(abs_filepath, _MAX_GRAPH_FILE_SIZE)):
                    parse_context.record('graph', abs_filepath, 'skipped', 'oversize')
                    record.update(status='skipped', reason='oversize')
                    skipped_large += 1
                    continue
            except OSError:
                pass

            # 模板正文仅作定位，脚本从本次登记的派生单元读取。
            if file_ext == ".vue":
                file_only_count += 1
                continue

            detected_lang = code_ext_to_lang.get(file_ext)

            try:
                source = parse_context.snapshot(abs_filepath)
            except OSError as exc:
                source = None
                parse_context.record('graph', abs_filepath, 'failed', type(exc).__name__)
            record['digest'] = source.raw_digest if source else None
            content_hash = source.checksum if source else ''

            if detected_lang:
                # Fix 41: PHP 数据文件守卫。TCPDF 等库把字形/CID 映射表存成
                # PHP 数组形态（fonts/uni2cid_*.php、cid0*.php、
                # include/tcpdf_font_data.php：$x['k'] = array(32=>1,33=>2,...)
                # 单文件数万个字面量数组项）。这类文件零污点语义（无函数体、
                # 无 superglobal、无调用点），却把全库图撑到 92.8 万节点 /
                # 114 万边，use builder 单 pass 847s，全库扫描超时
                # （CVE-2026-111990 的 HMS 项目 1750s 超时现场）。跳过之。
                if detected_lang == 'php' and source is not None:
                    prefix = source.source[:262144]
                    if ((file_ext == '.inc' and not _INC_PHP_OPEN_RE.match(prefix))
                            or _looks_like_php_data_file(prefix)):
                        parse_context.record('graph', abs_filepath, 'skipped', 'php_data')
                        record.update(status='skipped', reason='php_data')
                        skipped_special += 1
                        continue

                applicable += 1
                if detected_lang == 'php':
                    php_incomplete += 1
                norm_cls = normalizer_cache[detected_lang]
                if norm_cls is None:
                    skipped_no_normalizer += 1
                    continue
                try:
                    quality = detected_lang in _TS_MODULE_MAP or detected_lang == 'javascript'
                    if quality:
                        if detected_lang not in parser_versions:
                            parser_versions[detected_lang] = _parser_version(detected_lang)
                        record.update(language=detected_lang, parser_version=parser_versions[detected_lang])
                        if detected_lang == 'typescript':
                            record['grammar'] = ts_grammar(abs_filepath)
                    ast_nodes = _parse_source(abs_filepath, detected_lang, parse_context) if source else None
                    if ast_nodes is None:
                        record['reason'] = ('read_error' if source is None and detected_lang in ('php', 'python')
                                            else 'parse')
                        if quality:
                            if source and detected_lang == 'typescript':
                                record['reason'] = 'grammar_unavailable'
                            record['diagnostics'] = parse_context.parse_diagnostics.get(
                                abs_filepath, [dict(kind='parse', type='no_tree', range=None)])
                        parsed = parse_context.artifact(abs_filepath, 'graph')
                        if detected_lang == 'php':
                            note_repair(abs_filepath)
                        if parsed is not None and parsed.status == 'ok':
                            record['reason'] = 'delivery'
                            delivery_failures += 1
                            logger.warning('[GraphPipeline] %s 语法树交付失败', abs_filepath)
                        else:
                            parse_failures[detected_lang] = parse_failures.get(detected_lang, 0) + 1
                        errors += 1
                        continue

                    if quality:
                        diagnostics = list(_diagnostics(ast_nodes, detected_lang))
                        if diagnostics:
                            record.update(reason='recovered', diagnostics=diagnostics)
                            parse_context.record('graph', abs_filepath, 'failed', 'recovered')
                            parse_failures[detected_lang] = parse_failures.get(detected_lang, 0) + 1
                    normalizer = norm_cls()
                    result = normalizer.normalize(ast_nodes, abs_filepath, source.normalizer_text(detected_lang))
                    if result is None:
                        skipped_empty_ast += 1
                        continue

                    if not append_file(abs_filepath, result):
                        record['reason'] = 'structure'
                        errors += 1
                        continue
                    if record.get('diagnostics'):
                        errors += 1
                        continue
                    processed_count += 1
                    record.update(status='success', reason=None)
                    completed += 1
                    if detected_lang == 'php':
                        php_incomplete -= 1

                except Exception as e:
                    import traceback
                    logger.warning(
                        "[GraphPipeline] Failed to normalize %s (%s): %s\n%s",
                        abs_filepath, detected_lang, e, traceback.format_exc(),
                    )
                    errors += 1
            else:
                # Non-code file: File-only node (no AST children)
                file_node = {
                    "label": "File",
                    "name": os.path.basename(abs_filepath),
                    "lineno": 0,
                    "language": "",
                    "attrs": {
                        "location": abs_filepath,
                        "content_hash": content_hash,
                    },
                }
                file_nodes[builder._node_offset] = abs_filepath
                builder.add_file(file_node, [], [])
                file_only_count += 1

    elif pretreatment is not None:
        # ── Legacy path: use pretreatment.pre_result ──
        prepared = pretreatment.pre_result.items()
        verified_trees = {}
        if any(item.get('language') in ('python', 'php') for _, item in prepared):
            prepared = sorted(prepared)
        for filepath, file_data in prepared:
            language = file_data.get("language", "")
            ast_nodes = file_data.get("ast_nodes")

            if language in _CODE_EXT_MAP:
                applicable += 1
            status = file_data.get('parse_status')
            source = None
            if language in ('python', 'php') and getattr(pretreatment, 'parse_context', None) is not None:
                if status != 'read_error':
                    source = parse_context.snapshot(filepath)
                if status == 'read_error':
                    parse_context.record('graph', filepath, 'failed', status)
                elif status != 'unprecom':
                    ast_nodes = _parse_source(filepath, language, parse_context)
                    if status == 'ok_repaired':
                        note_repair(filepath)
                        status = 'pre_only_repair'
                    elif ast_nodes is None and status in ('ok', 'delivery_failed'):
                        status = 'delivery_failed'
                        delivery_failures += 1
                else:
                    parse_context.record('graph', filepath, 'skipped', 'unprecom')
            if language == 'python' and source is None and getattr(ast_nodes, '_parse_origin', None):
                source = parse_context.snapshot(filepath)
                if ast_nodes._parse_origin == (source.raw_digest, parser_identity(language, parse_context)):
                    verified_trees[filepath] = source.checksum
            if language == 'php' and not status:
                status = 'unknown'
            if status:
                status_counts[status] = status_counts.get(status, 0) + 1
            php_ok = language == 'php' and status in ('ok', 'ok_repaired')
            if language == 'php':
                php_incomplete += 1
            if not ast_nodes and not (php_ok and ast_nodes == []):
                if language == 'php' and status != 'unprecom':
                    errors += 1
                else:
                    skipped_empty_ast += 1
                continue

            # 获取 Normalizer 类
            norm_cls = normalizer_cache.get(language)
            if norm_cls is None:
                norm_cls = _try_get_normalizer(language)
                normalizer_cache[language] = norm_cls

            if norm_cls is None:
                skipped_no_normalizer += 1
                continue

            try:
                normalizer = norm_cls()
                # PHP Normalizer 接口: normalize(ast_nodes, file_path, source_content=None)
                if source is not None:
                    source_content = source.normalizer_text(language)
                else:
                    try:
                        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                            source_content = f.read()
                    except Exception:
                        source_content = None
                result = normalizer.normalize(ast_nodes, filepath, source_content)
                if result is None:
                    skipped_empty_ast += 1
                    continue

                if not append_file(filepath, result):
                    errors += 1
                    continue
                processed_count += 1
                if language in _CODE_EXT_MAP and (language != 'php' or php_ok):
                    completed += 1
                if php_ok:
                    php_incomplete -= 1

            except Exception as e:
                import traceback
                logger.warning(
                    "[GraphPipeline] Failed to normalize %s (%s): %s\n%s",
                    filepath, language, e, traceback.format_exc(),
                )
                errors += 1

    graph = builder.build()
    if notes:
        graph['parse_notes'] = notes
    if 'array_data' in graph.vs.attributes():
        from collections import Counter
        from core.graph.semantic_view import php_array
        reasons = Counter()
        for root in graph.vs.select(array_data='items'):
            reason = php_array(graph, root.index).reason
            if reason:
                reasons[reason] += 1
        if reasons:
            graph['semantic_unknowns'] = dict(reasons)
    # 仅构建时写入覆盖凭据，转存旧图不能补签。
    if manifest is not None:
        graph['file_nodes'] = file_nodes
        skipped = len(records) - applicable
        graph['scope_evidence'] = dict(candidate=len(records), selected=applicable, skipped=skipped,
            success=completed, failed=applicable-completed, directory=len(manifest)-len(records),
            files=records)
    if manifest is not None and "java" in normalized_lans:
        archives = {path: parse_context.archives.get(path, dict(status="failed", reason="not_prepared"))
                    for path in manifest if path.lower().endswith((".jar", ".class"))}
        if archives:
            graph["archives"] = archives
            for row in archives.values():
                if any(name not in records for name in row.get("outputs", ())):
                    graph["archive_missing_output"] = True
    graph["applicable_files"] = applicable
    graph["incomplete_files"] = applicable - completed
    if delivery_failures:
        graph["delivery_failed_files"] = delivery_failures
    graph["structure_version"] = _STRUCTURE_VERSION
    graph["structure_errors"] = structure_errors
    graph["edges_complete"] = False
    # 仅新建图标记版本。缓存转存不能给旧图补标，普通 PHP 文件也无需出现特定语法。
    built_languages = sorted({lang for lang, cls in normalizer_cache.items() if cls is not None})
    if manifest is not None and not {'python', 'php'}.intersection(built_languages):
        graph["ordered_manifest"] = True
    if manifest is not None and set(built_languages) - {"python", "php"}:
        graph["input_snapshot_version"] = 1
    if built_languages:
        # 随图持久化每种实际构建语言的版本；读取时逐语言核对，未变更语言互不影响。
        if (manifest is not None or getattr(pretreatment, "parse_context", None) is parse_context
                or (built_languages == ['python'] and verified_trees and len(verified_trees) == applicable
                    and _manifest_digest(sorted(verified_trees), parse_context) == input_digest)):
            graph["parser_identity"] = {lang: parser_identity(lang, parse_context)
                                        for lang in built_languages if lang in ('python', 'php')}
        graph["build_versions"] = {
            lang: _graph_build_version(lang) for lang in built_languages}
    if normalizer_cache.get("php") is not None:
        graph["php_output_version"] = _PHP_OUTPUT_VERSION
        graph["php_incomplete_files"] = php_incomplete

    if 'javascript' in built_languages and parse_context.script_units:
        graph['script_units'] = parse_context.script_units
    if 'javascript' in built_languages and parse_context.derived:
        graph['script_origins'] = {path: step['source'] for path, step in parse_context.derived.items()
                                   if path.endswith('.js')}

    # ── 数据流分析（按语言分别运行） ──
    edge_count_before = graph.ecount()
    try:
        from core.graph.edge_builders import run_all

        detected_languages = [lang for lang, cls in normalizer_cache.items() if cls is not None]
        total_added = 0
        if len(detected_languages) > 1:
            graph = _derive_by_language(graph, detected_languages, file_nodes, run_all)
            total_added = graph.ecount() - edge_count_before
        for lang in detected_languages if len(detected_languages) == 1 else ():
            results = run_all(graph, language=lang)
            added = sum(results.values())
            total_added += added
            logger.info(
                "[GraphPipeline] Edge builders (%s): %s（+ %d edges）",
                lang, results, added,
            )
        logger.info(
            "[GraphPipeline] Edge builders 完成: 总边数 %d → %d（+ %d）",
            edge_count_before, graph.ecount(), total_added,
        )
        graph["edges_complete"] = True
    except Exception as e:
        graph['edge_failure'] = type(e).__name__
        for fact in records.values():
            if fact.get('status') == 'success':
                fact['edge_failure'] = type(e).__name__
        logger.warning("[GraphPipeline] Edge builders 失败，跳过: %s", e)

    _report_parse_coverage(processed_count, parse_failures, status_counts)

    logger.info(
        "[GraphPipeline] Build complete: %d processed, %d file-only, "
        "%d no normalizer, %d empty AST, %d special, %d large, %d errors. "
        "Graph: %d nodes, %d edges",
        processed_count, file_only_count, skipped_no_normalizer, skipped_empty_ast,
        skipped_special, skipped_large, errors,
        graph.vcount(), graph.ecount(),
    )

    # ── 可选持久化 ──

    if graph_dir and (processed_count or structure_errors):
        try:
            from core.graph.graph_io import AstGraphIO
            io = AstGraphIO(graph_dir)
            io.save(graph)
            logger.info("[GraphPipeline] Graph saved to %s", io.graph_path)
        except Exception as e:
            if managed:
                raise
            logger.warning("[GraphPipeline] Failed to save graph: %s", e)

    if db_path and processed_count > 0:
        try:
            from core.graph.sqlite_index import AstNodeIndex, FileHash

            # 确保 workspace 目录存在
            db_dir = os.path.dirname(db_path)
            if db_dir:
                os.makedirs(db_dir, exist_ok=True)

            node_index = AstNodeIndex(db_path)
            node_index.ensure_tables()

            file_hash = FileHash(db_path)
            file_hash.ensure_tables()

            if pretreatment is not None and files is None:
                rejected = {error["file"] for error in structure_errors}
                for filepath, file_data in pretreatment.pre_result.items():
                    if filepath in rejected:
                        continue
                    language = file_data.get("language", "")
                    if language not in ('python', 'php'):
                        continue
                    norm_cls = normalizer_cache.get(language)
                    if norm_cls is None:
                        continue

                    ast_nodes = file_data.get("ast_nodes")
                    if language in ('python', 'php') and getattr(pretreatment, 'parse_context', None) is not None:
                        if file_data.get('parse_status') != 'ok':
                            continue
                        ast_nodes = _parse_source(filepath, language, parse_context)
                    if not ast_nodes:
                        continue

                    try:
                        source = parse_context.snapshot(filepath)
                        result = norm_cls().normalize(ast_nodes, filepath, source.normalizer_text(language))
                        if result is None:
                            continue
                        file_node, nodes, _ = result

                        content_hash = source.checksum
                        file_hash.update_hash(filepath, content_hash, language, scan_id=scan_id or 0)

                        all_index_nodes = [file_node] + nodes
                        node_index.upsert_nodes(filepath, all_index_nodes, scan_id=scan_id or 0)

                    except Exception:
                        continue
            # 新路径的索引更新已在主循环中完成（upsert_nodes + update_hash）

            logger.info("[GraphPipeline] SQLite index updated")

        except Exception as e:
            logger.warning("[GraphPipeline] Failed to update SQLite index: %s", e)

    # 原件不可读时仅保留本次内存中的逐文件覆盖证据。
    if coverage_only and input_digest is None:
        return graph
    # 保存图到 workspace/<scan_id>/
    if (graph.vcount() or structure_errors or manifest is not None) and scan_id:
        try:
            scan_target = target_directory or (pretreatment.target_directory if pretreatment else None)
            if manifest is None and set(built_languages) - {'python', 'php'}:
                # 旧入口只交付树，无法证明它与调用方传入的摘要来自相同字节。
                logger.warning('[GraphPipeline] 旧预处理缺少消费快照，保留内存结果并拒绝发布')
                return graph
            inputs = files or getattr(pretreatment, 'file_list', None)
            if inputs and (manifest is not None or any(lang in ('python', 'php') for lang in built_languages)):
                actual = (_manifest_digest(manifest, parse_context, inputs, scan_target) if manifest is not None
                          else scan_input_digest(scan_target, inputs, parse_context))
                if not actual or (input_digest is not None and actual != input_digest):
                    logger.warning('[GraphPipeline] 输入摘要与快照不一致，拒绝发布，需重新构建')
                    if managed:
                        from web.write_batches import BatchConflict
                        raise BatchConflict('输入摘要与快照不一致')
                    return graph
                input_digest = actual
            elif input_digest is None and files:
                input_digest = scan_input_digest(scan_target, files)
            if managed:
                if input_digest is None:
                    input_digest = scan_input_digest(scan_target, files, parse_context, include_empty=True)
                from web.graph_publication import stage
                # 输入失败仍须交给扫描器形成逐文件失败回执，不能暂存为可发布分片。
                if not coverage_only and graph_build_issue(graph) not in ('archive_incomplete', 'parse_incomplete'):
                    stage(parse_context, scan_id, _language_scope(scan_languages), graph, input_digest)
            else:
                save_scan_graph(graph, scan_id, scan_target, scan_languages, input_digest, processed_count)
        except Exception as e:
            if managed:
                raise
            logger.warning("[GraphPipeline] Failed to save graph: %s", e)

    return graph


def _derive_by_language(graph, languages, roots, run_all):
    """以已归一化的文件为单位隔离构边，目录占位只保留一次。"""
    from core.graph.graph_io import AstGraphIO

    groups = {lang: [] for lang in languages}
    owner = None
    for v in graph.vs:
        if v.index in roots:
            owner = v['language'] or ''
        groups.setdefault(owner or v['language'] or '', []).append(v.index)
    parts = {}
    for lang, indices in groups.items():
        if not indices:
            continue
        part = graph.induced_subgraph(indices)
        for key in part.attributes():
            del part[key]
        part['file_nodes'] = {i: roots[j] for i, j in enumerate(indices) if j in roots}
        if lang:
            run_all(part, language=lang)
        parts[lang] = part
    if not parts:
        return graph
    result = AstGraphIO.merge(parts)
    # 此处只合并结构，覆盖统计仍来自原先的一次遍历。
    del result['shard_attributes']
    for key in graph.attributes():
        if key != 'file_nodes':
            result[key] = graph[key]
    return result


def get_source_registries() -> dict:
    """已弃用，保留一个兼容周期。每次返回独立空字典，不提供构建状态。"""
    warnings.warn("get_source_registries 已弃用，仅返回独立空字典",
                  DeprecationWarning, stacklevel=2)
    return {}


# ---------------------------------------------------------------------------
# load_cached_graph
# ---------------------------------------------------------------------------

def graph_shape(graph):
    if graph is None:
        return 'unavailable'
    if graph.ecount():
        if 'label' not in graph.es.attributes() or not all(graph.es['label']):
            return 'damaged'
        return 'connected'
    if not graph.vcount():
        return 'empty'
    return ('files' if 'label' in graph.vs.attributes() and
            all(label in ('file','File') for label in graph.vs['label']) else 'edgeless')


def graph_build_issue(graph, *, details=None):
    """检查实际构建记录，历史查看不受限制。"""
    if graph is None:
        return "build_failed"
    attrs = graph.attributes()
    if graph_shape(graph) == 'damaged':
        if details is not None:
            details['structure_errors'] = [{'field': 'edge.label', 'reason': 'missing'}]
        return 'structure_invalid'
    for key in ("applicable_files", "incomplete_files"):
        if key not in attrs or type(graph[key]) is not int or graph[key] < 0:
            return "graph_coverage_unknown"
    if "structure_errors" in attrs and graph["structure_errors"]:
        if details is not None:
            details["structure_errors"] = graph["structure_errors"]
        return "structure_invalid"
    if "delivery_failed_files" in attrs and graph["delivery_failed_files"]:
        return "delivery_failed"
    if "archives" in attrs:
        from tools.receipt_evidence import archive_delivered
        if "archive_missing_output" in attrs or not all(map(archive_delivered, graph["archives"].values())):
            return "archive_incomplete"
    if graph["incomplete_files"]:
        return "parse_incomplete"
    if "edges_complete" not in attrs or graph["edges_complete"] is not True:
        return "edges_incomplete"
    if ("structure_version" not in attrs or type(graph["structure_version"]) is not int
            or graph["structure_version"] != _STRUCTURE_VERSION
            or "structure_errors" not in attrs or graph["structure_errors"] != []):
        return "structure_unverified"
    versions = graph["build_versions"] if "build_versions" in attrs else {}
    if isinstance(versions, dict):
        quality = set(versions).intersection(set(_TS_MODULE_MAP) | {'javascript'})
        if quality and graph['applicable_files']:
            scope = graph['scope_evidence'] if 'scope_evidence' in attrs else {}
            files = scope.get('files') if isinstance(scope, dict) else None
            if not isinstance(files, dict) or not files:
                return 'parser_unverified'
            for lang in quality:
                # 混合图按分片存档，独立分片按物理路径存档。
                rows = files.get(lang, files)
                version = _parser_version(lang)
                for name, row in rows.items():
                    if os.path.splitext(name)[1].lower() not in _CODE_EXT_MAP[lang]:
                        continue
                    if row.get('status') != 'success':
                        continue
                    if row.get('language') != lang or row.get('parser_version') in (None, 'unverified'):
                        return 'parser_unverified'
                    if lang == 'typescript' and row.get('grammar') != ts_grammar(name):
                        return 'parser_changed'
                    if row['parser_version'] != version:
                        return 'parser_changed'
    if isinstance(versions, dict) and any(lang in versions for lang in ("python", "php")):
        from core.graph.semantic_contract import stored_errors
        errors = stored_errors(graph)
        if errors:
            if details is not None:
                details["structure_errors"] = errors
            return "structure_invalid"
    return None


def _legacy_order_proven(graph):
    """旧摘要按有序集合计算。多文件旧分片须以子节点路径证明次序与唯一性。"""
    if 'label' not in graph.vs.attributes():
        return True
    files = [v for v in graph.vs if v['label'] in ('file', 'File')]
    if len(files) < 2:
        return True
    if 'file_path' not in graph.vs.attributes():
        return False
    previous = None
    for file in files:
        paths = {v['file_path'] for v in file.successors() if v['file_path']}
        if len(paths) != 1:
            return False
        path = paths.pop()
        if os.path.basename(path) != file['name'] or (previous is not None and path <= previous):
            return False
        previous = path
    return True


def load_cached_graph(target: str, language=None, input_digest=None) -> tuple["igraph.Graph | None", dict]:
    """尝试从 workspace 中加载同一 target 的缓存图。

    查找逻辑：
      1. 查 workspace kunlun.db 的 scans 表，找 target 匹配的最新记录
      2. 按语言核对输入摘要，加载图并校验内容哈希、PHP 输出语义版本和解析完整性
      3. 未指定语言时，多分片要求逐片提供摘要，单片同样要求本次清单摘要
      4. 全部通过 → 返回加载的图 + 缓存元信息
      5. 任一不通过 → 返回 (None, info_dict)

    Args:
        target: 扫描目标路径。

    Returns:
        (graph, info) 元组：
          - graph: igraph.Graph 对象；缓存失效时为 ``None``。
          - info: 缓存元信息 dict，包含 scan_id / target / node_count / edge_count /
            created_at / reason（失效原因，命中缓存时为 None）。
    """
    try:
        import igraph as ig
    except ImportError:
        return None, {}

    from core.graph.workspace import get_workspace_db
    from core.graph.graph_io import AstGraphIO
    from core.graph.sqlite_index import ScanRecord

    db_path = get_workspace_db()
    if not os.path.isfile(db_path):
        logger.debug("[GraphPipeline] No workspace DB, skip cache loading")
        return None, {"reason": "no_workspace_db"}

    # 1. 查 scans 表找同 target 的最新记录
    sr = ScanRecord(db_path)
    scope = _language_scope(language)
    record = sr.get_by_target(target, scope or None)
    if not record:
        return None, {"reason": "no_record"}

    info = {
        "scan_id": record.get("id"),
        "target": record.get("target"),
        "node_count": record.get("node_count"),
        "edge_count": record.get("edge_count"),
        "created_at": record.get("created_at"),
        "language": record.get("language"),
        "reason": None,
    }

    graph_path = record.get("graph_path")
    if not graph_path or not os.path.isfile(graph_path):
        info["reason"] = "file_missing"
        return None, info

    # 2. 加载图（AstGraphIO.load 会验证 content_hash）
    graph_dir = os.path.dirname(graph_path)
    gio = AstGraphIO(graph_dir)
    if not scope and graph_path == gio.index_path:
        generation = gio.generation()
        with sqlite3.connect(graph_path) as conn:
            parts = dict(conn.execute('SELECT scope,digest FROM parts'))
        if len(parts) == 1 and input_digest is not None:
            name = next(iter(parts))
            if isinstance(input_digest, dict):
                if set(input_digest) != {name}:
                    return None, dict(info, reason='unverified_scope')
                input_digest = input_digest[name]
            if not name:
                return None, dict(info, reason='unverified_scope')
            hit, detail = load_cached_graph(target, name, input_digest)
            if detail.get('scan_id', info['scan_id']) != info['scan_id'] or generation != gio.generation():
                return None, dict(info, reason='generation_changed')
            return hit, detail
        if len(parts) > 1:
            if not isinstance(input_digest, dict) or set(parts) != set(input_digest):
                # 历史组合图保留具体版本诊断，索引内的旧摘要不能充当当前输入。
                if 'php' in parts:
                    _, detail = load_cached_graph(target, 'php', parts['php'])
                    if detail.get('reason') == 'php_output_version_changed':
                        return None, detail
                return None, dict(info, reason='unverified_scope')
            if len(set(parts.values())) == 1 and len(set(input_digest.values())) > 1:
                return None, dict(info, reason='scope_or_inputs_changed')
            for name in parts:
                part_graph, detail = load_cached_graph(target, name, input_digest[name])
                if part_graph is None or detail.get('scan_id') != info['scan_id']:
                    return None, dict(info, reason=detail.get('reason') or 'scope_or_inputs_changed')
            merged = gio.load()
            if generation != gio.generation() or merged is None:
                return None, dict(info, reason='generation_changed')
            issue = graph_build_issue(merged, details=info)
            if issue:
                return None, dict(info, reason=issue)
            return merged, info
    else:
        parts = {}
    if scope:
        # 老任务可能已经把其他语言图登记成当前语言，供查看但不复用。
        if graph_path != gio.index_path or not input_digest:
            return None, {"reason": "unverified_scope"}
        with sqlite3.connect(gio.index_path) as conn:
            # 依赖与目录必须共同指向这次发布，不使用旧索引中未关联代次的依赖。
            columns = {c[1] for c in conn.execute('PRAGMA table_info(dependencies)')}
            if 'directory' in columns:
                part = conn.execute("""
                    SELECT p.directory,p.file_count,p.node_count,p.edge_count,p.digest,d.dependency
                    FROM parts p LEFT JOIN dependencies d USING(scope,directory) WHERE p.scope=?
                """, (scope,)).fetchone()
            else:
                part = conn.execute("""
                    SELECT directory,file_count,node_count,edge_count,digest,NULL
                    FROM parts WHERE scope=?
                """, (scope,)).fetchone()
            if part:
                if part[5] and isinstance(input_digest, InputDigest) and input_digest.catalog is not None:
                    valid = part[5] == input_digest.dependency(scope)
                else:
                    valid = part[4] == input_digest
                if not valid:
                    return None, dict(info, reason='scope_or_inputs_changed')
        if part is None:
            return None, {"reason": "scope_or_inputs_changed"}
        gio = AstGraphIO(os.path.join(graph_dir, part[0]))
        info.update(language=scope, file_count=part[1], node_count=part[2], edge_count=part[3])
    graph = gio.load()
    if graph is None:
        info["reason"] = "hash_mismatch"
        return None, info

    # 只限制复用，不影响 AstGraphIO 对历史任务图的直接读取。
    graph_attrs = graph.attributes()
    build_versions = graph["build_versions"] if "build_versions" in graph_attrs else None
    if not isinstance(build_versions, dict):
        build_versions = None
    languages = {
        lang.strip().lower()
        for lang in (scope or info["language"] or "").split(",")
        if lang.strip()
    }
    if not scope and "language" in graph.vs.attributes():
        languages.update(lang.lower() for lang in graph.vs["language"] if lang)
    if not languages and build_versions:
        languages = set(build_versions)
    if not languages and "php_output_version" in graph_attrs:
        languages = {"php"}
    for lang in sorted(languages):
        expected = _graph_build_version(lang)
        if lang == "php":
            # 别名与语种版本表必须共同证明写入格式。历史产物仍可独立查看。
            legacy = graph["php_output_version"] if "php_output_version" in graph_attrs else None
            actual = build_versions.get(lang) if build_versions is not None else None
            if type(legacy) is not int or type(actual) is not int or legacy != expected or actual != expected:
                info.update(reason="php_output_version_changed", expected_version=expected,
                            actual_version=actual, php_output_version=legacy)
                return None, info
        else:
            actual = build_versions.get(lang) if build_versions is not None else None
            if type(actual) is not int or actual != expected:
                # 默认版本也需要写入凭据。缺表时保留已有的覆盖或结构缺证原因。
                issue = graph_build_issue(graph, details=info) if build_versions is None else None
                info.update(expected_version=expected, actual_version=actual,
                            language=lang, reason=issue or "build_version_changed")
                return None, info

    reason = graph_build_issue(graph, details=info)
    if reason in ("structure_invalid", "delivery_failed"):
        info["reason"] = reason
        return None, info

    if "php" in languages:
        # 旧版图仍可直接查看。输入摘要和输出版本都不能证明解析完整。
        incomplete = graph["php_incomplete_files"] if "php_incomplete_files" in graph_attrs else None
        if type(incomplete) is not int or incomplete < 0:
            info["reason"] = "php_coverage_unknown"
            return None, info
        info["php_incomplete_files"] = incomplete
        if incomplete:
            info["reason"] = "php_incomplete"
            return None, info

    if reason:
        info["reason"] = reason
        return None, info
    # 只拒用实际选件与现行目录边界冲突的旧分片。脚本另有文件名排除规则。
    non_scripts = languages - {"javascript", "typescript"}
    if non_scripts and "scope_evidence" in graph_attrs:
        extensions = {ext for lang in non_scripts for ext in _CODE_EXT_MAP.get(lang, ())}
        for path, record in graph["scope_evidence"]["files"].items():
            if os.path.splitext(path)[1].lower() not in extensions:
                continue
            if (record.get("reason") == "special") != dependency_path(path):
                return None, dict(info, reason="selection_changed")
    if not script_scope_matches(graph, languages, input_digest):
        return None, dict(info, reason='script_scope_changed')
    # 旧版非试点解析器会重新打开磁盘文件，输入摘要不能证明实际消费的字节。
    if (languages - {'python', 'php'} and graph['applicable_files']
            and ('input_snapshot_version' not in graph_attrs or type(graph['input_snapshot_version']) is not int
                 or graph['input_snapshot_version'] != 1)):
        info['reason'] = 'input_snapshot_unverified'
        return None, info
    if (not languages.intersection(('python', 'php'))
            and not ('ordered_manifest' in graph_attrs and graph['ordered_manifest'] is True)
            and not _legacy_order_proven(graph)):
        info['reason'] = 'input_order_unverified'
        return None, info
    for lang in languages.intersection(('python', 'php')):
        evidence = graph['parser_identity'] if 'parser_identity' in graph_attrs else None
        if not isinstance(evidence, dict) or not evidence.get(lang):
            return None, dict(info, reason='parser_unverified')
        if evidence[lang] != parser_identity(lang):
            return None, dict(info, reason='parser_changed')
    if scope:
        return graph, info
    if not parts:
        return None, dict(info, reason='unverified_scope')
    # 历史哈希集合无法证明本轮没有新增文件。版本与结构诊断仍优先保留。
    return None, dict(info, reason='input_unverified')
