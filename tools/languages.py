"""图入口的语言、文件归属与规则目录。后缀只参与分类，不改物理路径。"""
import os
import re
from typing import NamedTuple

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
    "c++": "cpp", "c#": "csharp", "node": "javascript", "nodejs": "javascript",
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


# HTML 经典脚本的 MIME 类型。模块仍交给解析器，不能把语法失败当成数据块。
_SCRIPT_TYPES = {
    '', 'module', 'application/ecmascript', 'application/javascript', 'application/x-ecmascript',
    'application/x-javascript', 'text/ecmascript', 'text/javascript', 'text/jscript', 'text/livescript',
    'text/x-ecmascript', 'text/x-javascript', *(f'text/javascript1.{i}' for i in range(6)),
}


DERIVED = {'java': {'.jar', '.class'}, 'javascript': {'.html', '.vue'}}
DIRECT = {ext: key for key, extensions in _CODE_EXT_MAP.items() for ext in extensions}
RULES = {'cpp': ('c',), 'javascript': ('javascript', 'nodejs')}
UNSUPPORTED = {'.sol', '.jsx', '.mjs', '.cjs'}


def normalize_language(names):
    if isinstance(names, str):
        names = names.split(',')
    return list(dict.fromkeys(language_key(name) for name in names if name.strip()))


def rule_directories(names):
    return list(dict.fromkeys(['base'] + [directory for key in names
                                         for directory in RULES.get(key, (key,))]))


def script_type(tag):
    return tag.get('type', '').partition(';')[0].strip().lower()


def page_units(page, vue):
    """发现与派生复用候选，保留原标签顺序。外链只判断地址，不检查文件是否存在。"""
    from urllib.parse import unquote, urlsplit

    for index, tag in enumerate(page.find_all('script')):
        mime = script_type(tag)
        if mime not in _SCRIPT_TYPES:
            continue
        if tag.has_attr('src'):
            try:
                uri = urlsplit(tag['src'].strip())
            except ValueError:
                continue
            if not uri.scheme and not uri.netloc and uri.path:
                yield index, tag, mime, 'external', unquote(uri.path)
        else:
            body = str(tag.string or '')
            if body.strip():
                yield index, tag, mime, 'script', body
    if vue:
        for index, tag in enumerate(page.find_all(attrs={'v-html': True})):
            if tag['v-html'].strip():
                yield index, tag, '', 'template', tag['v-html']


class PageInput(NamedTuple):
    index: int
    line: int
    column: int
    mime: str
    kind: str
    value: str
    language: str | None
    read_error: bool


def page_inputs(context, origin):
    """同一原件只解析一次页面，外链按物理目标归属，保留每个标签位置。"""
    from bs4 import BeautifulSoup
    if origin not in context.page_inputs:
        soup = BeautifulSoup(context.snapshot(origin).source, 'html.parser')
        inputs = []
        for index, tag, mime, kind, value in page_units(soup, origin.lower().endswith('.vue')):
            language = 'javascript'
            read_error = False
            if kind == 'external':
                base = context.logical_root if value.startswith('/') else os.path.dirname(origin)
                value = context.canonical(context.target, os.path.join(base, value.lstrip('/')))
                # 先固定原件读态，缺件优先于语法缺口。快照和失败均由上下文复用。
                try:
                    context.admitted_snapshot(value, SOURCE_LIMIT)
                except OSError:
                    read_error = True
                ext = os.path.splitext(value)[1].lower()
                language = DIRECT.get(ext)
                if language not in ('javascript', 'typescript'):
                    language = None
            inputs.append(PageInput(index, tag.sourceline, tag.sourcepos, mime, kind, value, language, read_error))
        context.page_inputs[origin] = inputs
    return context.page_inputs[origin]


def has_script(code, vue):
    from bs4 import BeautifulSoup
    return next(page_units(BeautifulSoup(code, 'html.parser'), vue), None) is not None


def ts_grammar(path):
    return 'tsx' if os.path.splitext(path)[1].lower() == '.tsx' else 'typescript'


SOURCE_LIMIT = 512 * 1024


def dependency_path(path):
    """按完整目录段识别依赖，文件名与相邻目录不参与。"""
    return any(part in ("node_modules", "bower_components")
               for part in path.replace("\\", "/").lower().split("/")[:-1])


def script_skip(path, context):
    """只用显式排除名、容量和文本密度判定，不按行数排除。"""
    filename = path.replace('\\', '/').lower().rsplit('/', 1)[-1]
    if (filename.endswith(('.min.js', '.min.ts', '.min.tsx'))
            or dependency_path(path)
            or re.fullmatch(r'jquery(?:-[0-9]+(?:\.[0-9]+)*)?\.js', filename)):
        return 'special'
    source = context.admitted_snapshot(path, SOURCE_LIMIT)
    # 页面派生时每个定位行只补一个 ASCII 换行。保留正文自己的换行与原件摘要。
    padding = context.derived.get(path, {}).get('generated_start', 1) - 1
    if source is None or source.size - padding > SOURCE_LIMIT:
        return 'oversize'
    sample = source.source[padding:padding + 10240]
    if len(sample) > 500 * (sample.count('\n') + 1):
        return 'compact'
    return None
