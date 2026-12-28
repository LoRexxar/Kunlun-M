# -*- coding: utf-8 -*-

"""
    scanner
    ~~~~~~~

    扫描调度与任务管理

    :author:    Feei <feei@feei.cn>
    :homepage:  https://github.com/wufeifei/cobra
    :license:   MIT, see LICENSE for more details.
    :copyright: Copyright (c) 2017 Feei. All rights reserved
"""
import json
import os
import re
import asyncio
import traceback
import portalocker

from core.rule import Rule
from core.matcher import VulnerabilityMatcher as Core
# ── Legacy engine imports (only used by oldscan/scan_single/SingleRule below) ──
from core.rule_generator import NewCore
from core.core_engine.php.parser import find_sinks as php_find_sinks
from core.core_engine.python.parser import find_sinks as python_find_sinks
from core.core_engine.java.parser import find_sinks as java_find_sinks
from core.core_engine.javascript.parser import find_sinks as js_find_sinks
from core.core_engine.go.parser import find_sinks as go_find_sinks
from core.core_engine.c.parser import find_sinks as c_find_sinks
try:
    from core.core_engine.typescript.parser import find_sinks as ts_find_sinks
except ImportError:
    ts_find_sinks = None
from Kunlun_M import const
from Kunlun_M.const import VulnerabilityResult
from utils.utils import show_context, quiet_context
from utils.file import FileParseAll, file_list_parse
from utils.log import logger

# Fix 58b (observability): dead-code gate skip counters per process.
# [0] = taint-arg sinks skipped by the main gate, [1] = presence sinks.
_DEAD_CODE_SKIP_COUNTS = [0, 0]


def _has_source_receiver(graph, call_vid, registries):
    """按调用点的语言和文件作用域判断接收者是否为输入源。"""
    from utils.igraph_compat import _vattr

    call = graph.vs[call_vid]
    language = str(_vattr(call, "language", "") or "").lower()
    lookup = getattr(registries.get(language), "is_source_member", None)
    if lookup is None:
        return False
    call_name = _vattr(call, "name", "") or ""
    file_path = _vattr(call, "file_path", "") or _vattr(call, "path", "")

    def is_source(name):
        if language == "php" and file_path:
            return lookup(name, file_path)
        return lookup(name)

    for edge in graph.es.select(_target=call_vid, label="dfg"):
        receiver = graph.vs[edge.source]
        name = _vattr(receiver, "name", "")
        if not name or _vattr(receiver, "label", "") != "identifier":
            continue
        chain = name
        current = receiver.index
        for _ in range(10):
            members = graph.es.select(_target=current, label="member")
            if not members:
                break
            current = members[0].source
            prefix = _vattr(graph.vs[current], "name", "")
            if not prefix:
                break
            chain = f"{prefix}.{chain}"
        if call_name.startswith(chain + ".") and (is_source(chain) or is_source(name)):
            return True
    return False


def _report_dead_code_skips() -> None:
    taint_skips, presence_skips = _DEAD_CODE_SKIP_COUNTS
    if taint_skips or presence_skips:
        logger.info(
            "[SCAN] Dead-code gate: skipped %d taint-arg sinks + %d "
            "presence sinks in uncalled PHP functions", taint_skips, presence_skips)
        _DEAD_CODE_SKIP_COUNTS[0] = 0
        _DEAD_CODE_SKIP_COUNTS[1] = 0
from utils.status import get_scan_id

from Kunlun_M.settings import RUNNING_PATH
from web.index.models import ScanResultTask, NewEvilFunc
from web.result_chains import ChainWriter
from web.write_batches import graph_batch_key, producing
from web.result_occurrences import persist_results
from web.index.models import check_update_or_new_scanresult, TaskResultStage


class Running:
    def __init__(self, sid):
        self.sid = sid

    def init_list(self, data=None):
        """
        Initialize asid_list file.
        :param data: list or a string
        :return:
        """
        file_path = os.path.join(RUNNING_PATH, '{sid}_list'.format(sid=self.sid))
        if not os.path.exists(file_path):
            if isinstance(data, list):
                with open(file_path, 'w') as f:
                    portalocker.lock(f, portalocker.LOCK_EX)
                    f.write(json.dumps({
                        'sids': {},
                        'total_target_num': len(data),
                    }))
            else:
                with open(file_path, 'w') as f:
                    portalocker.lock(f, portalocker.LOCK_EX)
                    f.write(json.dumps({
                        'sids': {},
                        'total_target_num': 1,
                    }))

    def list(self, data=None):
        file_path = os.path.join(RUNNING_PATH, '{sid}_list'.format(sid=self.sid))
        if data is None:
            with open(file_path, 'r') as f:
                portalocker.lock(f, portalocker.LOCK_EX)
                result = f.readline()
                return json.loads(result)
        else:
            with open(file_path, 'r+') as f:
                portalocker.lock(f, portalocker.LOCK_EX)
                result = f.read()
                if result == '':
                    result = {'sids': {}}
                else:
                    result = json.loads(result)
                result['sids'][data[0]] = data[1]
                f.seek(0)
                f.truncate()
                f.write(json.dumps(result))

    def status(self, data=None):
        file_path = os.path.join(RUNNING_PATH, '{sid}_status'.format(sid=self.sid))
        if data is None:
            with open(file_path) as f:
                portalocker.lock(f, portalocker.LOCK_EX)
                result = f.readline()
            return json.loads(result)
        else:
            data = json.dumps(data)
            with open(file_path, 'w') as f:
                portalocker.lock(f, portalocker.LOCK_EX)
                f.writelines(data)

    def data(self, data=None):

        file_path = os.path.abspath(RUNNING_PATH + '/{sid}_data'.format(sid=self.sid))

        if data is None:
            with open(file_path) as f:
                portalocker.lock(f, portalocker.LOCK_EX)
                result = f.readline()
            return json.loads(result)
        else:
            data = json.dumps(data, sort_keys=True)
            with open(file_path, 'w+') as f:
                portalocker.lock(f, portalocker.LOCK_EX)
                f.writelines(data)

    def is_file(self, is_data=False):
        if is_data:
            ext = 'data'
        else:
            ext = 'status'
        file_path = os.path.join(RUNNING_PATH, '{sid}_{ext}'.format(sid=self.sid, ext=ext))
        return os.path.isfile(file_path)


def score2level(score):
    level_score = {
        'CRITICAL': [9, 10],
        'HIGH': [6, 7, 8],
        'MEDIUM': [3, 4, 5],
        'LOW': [1, 2]
    }
    score = int(score)
    level = None
    for l in level_score:
        if score in level_score[l]:
            level = l
    if level is None:
        return 'Unknown'
    else:
        if score < 10:
            score_full = '0{s}'.format(s=score)
        else:
            score_full = score

        a = '{s}{e}'.format(s=score * '■', e=(10 - score) * '□')
        return '{l}-{s}: {ast}'.format(l=level[:1], s=score_full, ast=a)


# ══════════════════════════════════════════════════════════════
#  LEGACY ENGINE — oldscan / scan_single / SingleRule / NewCore
#  These functions are no longer called by the graph-based scan()
#  pipeline. Retained for backward compatibility only. DO NOT use
#  in new code. Will be removed in a future cleanup pass.
# ══════════════════════════════════════════════════════════════

# ── Sink argument-role tables (Fix 63d: hoisted from the sink loop) ──────
# Format-string functions: only the format string argument is dangerous if
# user-controlled (format string vulnerability).  Value arguments (%s
# expansion) are NOT dangerous regardless of controllability.
#   printf(fmt, ...)       → arg 0 is format string
#   fprintf(fp, fmt, ...)  → arg 1 is format string
#   sprintf(dst, fmt, ...) → arg 1 is format string
#   snprintf(dst, sz, fmt, ...) → arg 2 is format string
# Fix 70b: PHP/JS printf family puts the format string in arg 0 (no dst
# buffer) -- C-layout indexes ("sprintf": 1) check a VALUE arg there and
# skip the real taint carriers (Craft CMS CVE-2026-115934 sprintf-SQL
# sentinel was silenced by exactly that).  Resolved per-language at the
# call site below.
_FMT_SINK_FMT_INDEX = {
    "printf": 0, "vprintf": 0,
    "fprintf": 1, "vfprintf": 1,
    "sprintf": 1, "vsprintf": 1,
    "snprintf": 2, "vsnprintf": 2,
}
_FMT_SINK_FMT_INDEX_PHPJS = {"sprintf": 0, "vsprintf": 0, "fprintf": 0,
                              "vfprintf": 0, "snprintf": 1, "vsnprintf": 1}

# Path-only sinks: only the path argument is dangerous for Path Traversal
# (CVI-1017).  The content/data argument is user input but does not control
# WHERE the file is written.
#   file_put_contents(path, data)  → arg 0 is path
_PATH_SINK_INDEX = {
    "file_put_contents": 0,
    # Django/Flask redirect: only first arg is the URL target.
    # Subsequent args are URL reverse parameters.
    "redirect": 0,
    "HttpResponseRedirect": 0,
    "RedirectResponse": 0,
    # Java Files.write(path, content): only arg0 (path)
    # is relevant to Path Traversal. Content (arg1) is
    # user data but does not control WHERE it's written.
    "files.write": 0,
    # Java Files.copy(source, target): target is arg1.
    # Source is a file path (read) not write destination.
    "files.copy": 1,
    # Java Files.move(source, target): target is arg1.
    "files.move": 1,
    # Fix 191b (CVE-2025-67325): upload-destination wrappers — the DESTINATION
    # path argument is the unrestricted-upload surface (CVI 1016); the source
    # argument is the server-generated tmp path (or a GD resource) and must
    # never fire the sink.  PrestaShop ImageManager (classes/ImageManager.php
    # @ QloApps 1.7.0): resize($src_file, $dst_file, ...) :142, cut($src_file,
    # $dst_file, ...) :436, thumbnail($image, $cache_image, ...) :49 (writes
    # _PS_TMP_IMG_DIR_.$cache_image), write($type, $resource, $filename) :514.
    "imagemanager.resize": 1,
    "imagemanager.cut": 1,
    "imagemanager.thumbnail": 1,
    "imagemanager.write": 2,
    # move_uploaded_file($from, $to): arg1 is the destination path — the
    # canonical unrestricted-upload shape ``move_uploaded_file($tmp, $dir .
    # $_FILES['f']['name'])`` was invisible before Fix 191c/191b (BOTH
    # $_FILES members are non-sources; no path-only context ever activated
    # the client-filename source).  arg0 is the server tmp path.
    "move_uploaded_file": 1,
    # Fix 218: PHP 流句柄写入 fwrite($handle, $data) / fputs 同构。arg0 是
    # 句柄（fopen/popen 的产物），arg1 是内容——"写什么"不改变"写到哪"。
    # pfSense auth.inc 的 fwrite(popen($cmd,'w'), $_POST 派生内容) 是 483 条
    # 1017 FP 的根因（内容污点被当成路径污点）；句柄本身来自带污点 fopen 路径
    # 时污点在 arg0，照报（库内 20 条 TP 的形态，实测保真）。
    "fwrite": 0,
    "fputs": 0,
}

# Fix 167e (CVE-2026-32871 FastMCP): SSRF URL-position sinks.  The
# httpx Request-family takes the raw URL plus STRUCTURED kwargs
# (params/headers/json/content) that the client itself percent-encodes
# into the query/body — only the URL argument is the SSRF/path-
# traversal surface.  Without this, FastMCP's fixed 3.2.0 tree kept
# reporting httpx.Request via the (legitimately tainted but encoded)
# params/headers kwargs — the fix commit only encodes PATH params
# because query/header params are httpx-encoded by construction.
#   httpx.Request(method, url, ...) / httpx.request(method, url) → 1
#   httpx.get(url, ...) → 0
# (kw-form rescue: an arg explicitly bound to the ``url`` keyword is
# always the URL surface regardless of enumeration position.)
_URL_SINK_INDEX = {
    "httpx.request": 1,
    "httpx.get": 0,
    "httpx.post": 0,
    "httpx.put": 0,
    "httpx.delete": 0,
    "httpx.head": 0,
    "httpx.patch": 0,
    "httpx.options": 0,
}

# Fix 106 (CVE-2026-126482): OpenEMR SQL wrapper family (declared in
# rules/tamper/php/openemr.py EXTRA_SINKS).  Only the QUERY-TEXT arg
# (arg 0) is the injection surface; the array arg at position 1 is the
# BOUND-PARAMETER list — tainted values there are bound as parameters,
# never interpolated.  Without this, the Fix 86 second-order DB sources
# (sqlQuery returns are sources) made every wrapper call with a DB-read
# binding value report SQLi (SLEOB.php:259 FP — query const, all values
# bound with ?).
_SQL_QUERY_TEXT_SINK_INDEX = {
    "sqlquery": 0,
    "sqlstatement": 0,
    "sqlstatementnolog": 0,
    "sqlinsert": 0,
    # Fix 111 (CVE-2026-126480): QueryUtils static wrapper — arg0 is the
    # query TEXT, arg1 is the bound-parameter array (values bound via ?,
    # never interpolated).  Without the restriction the tainted request
    # VALUES in the bound array would report SQLi at every wrapper call.
    "sqlstatementthrowexception": 0,
    # Fix 115c (CVE-2026-126478): QueryUtils::fetchRecords — same semantics
    # (arg0 = query TEXT built by the caller, arg1 = bound-parameter array).
    # SyndromicsurveillanceTable::fetch_result builds "AND c.id IN (" .
    # implode(',', $code_selected) . ")" from the form_icd_codes[] POST
    # array and executes via fetchRecords.
    "fetchrecords": 0,
    # Fix 113b (CVE-2026-126480): CDR-engine delegation wrappers — arg0 is the
    # query text passed through from callers; the body itself is judged
    # at each caller (registered sinks).  Presence here also puts them in
    # _SQL_WRAPPER_FUNC_NAMES so their internal delegation calls demote.
    "sqlstatementcdrengine": 0,
    "sqlquerycdrengine": 0,
    # Fix 151 (CVE-2026-69134): SuiteCRM/SugarCRM DBManager::limitQuery(
    # $sql, $start, $count, ...) — arg0 is the query TEXT (the injection
    # surface); $start/$count are LIMIT/OFFSET numerics that the callee
    # int-casts before splicing (MysqlManager.php:268-269
    # `$start = (int)$start; $count = (int)$count;` @ SuiteCRM 7.15.1).
    # On unresolved callees (byte-faithful repro corpora without
    # include/database/) the numeric args looked interpolable and RPC
    # entry params reached them: SugarWebServiceImpl.php:1065
    # limitQuery($main_query, $offset, ...) and the die-message variant
    # SugarBean.php:4599 limitQuery($query, 0, 1, false, "... $id ...")
    # both fired although no attacker text ever enters the SQL string.
    # Declaring the query-text arg keeps every arg0-tainted row (the
    # whole get_list $order_by family at :4533/:4544 et al. verified
    # unchanged).  Only the suitecrm tamper EXTRA_SINK declares
    # ->limitQuery(, so the scope is framework-gated by sink matching.
    "limitquery": 0,
}

# Fix 113 (CVE-2026-126480): the SQL wrapper FUNCTION family.  A query-text
# sink called from INSIDE one of these wrappers is a pure delegation
# (sql.inc.php: sqlStatement($statement) { return
# QueryUtils::sqlStatementThrowException($statement, ...); }) — the wrapper's
# arg0 is an entry parameter whose taint arrives from CALLERS, and every
# caller is itself judged at its own sink line (the whole family is
# registered as sinks).  Reporting the wrapper body too is the same
# structural FP family as Fix 71c (osticket mysqli.php db_query).
_SQL_WRAPPER_FUNC_NAMES = frozenset(_SQL_QUERY_TEXT_SINK_INDEX)


def _pathlib_binding(graph, node):
    """只接受文件内唯一的直接导入。遇到参数、重绑定或无法解释的引用时保留。"""
    from core.graph.knowledge_bridge import _graph_indexes
    from utils.igraph_compat import _vattr

    path = _vattr(node, 'file_path', '')
    if not path:
        return False
    indexes = _graph_indexes(graph)
    if 'pathlib_imports' not in indexes:
        imports, ambiguous = {}, set()
        for v in graph.vs:
            fp = _vattr(v, 'file_path', '')
            kind, name = _vattr(v, 'type', ''), _vattr(v, 'name', '') or ''
            if kind in ('from_import', 'import'):
                if name == 'from pathlib import Path' and fp not in imports:
                    imports[fp] = _vattr(v, 'lineno', 0)
                elif 'Path' in name or '*' in name:
                    ambiguous.add(fp)
            elif name == 'Path' and kind != 'call' and _vattr(v, 'lineno', 0):
                if kind == 'variable' and any(
                        _vattr(graph.vs[e.source], 'type', '') in ('call', 'from_import')
                        and _vattr(e, 'role', '') != 'arg'
                        for e in graph.es.select(_target=v.index, label='ast')):
                    continue
                ambiguous.add(fp)
        indexes['pathlib_imports'] = {f: n for f, n in imports.items() if f not in ambiguous}
    return 0 < indexes['pathlib_imports'].get(path, 0) < _vattr(node, 'lineno', 0)


def _adjacent_python_rhs(graph, call_vid, node, *, allow_loop=False):
    """只接受函数体的直接赋值，循环内还须排除迭代间重绑定。"""
    from utils.igraph_compat import _vattr

    def incoming(vid, label, role=None):
        return [e.source for e in graph.es[graph.incident(vid, mode='in')]
                if e['label'] == label and (role is None or _vattr(e, 'role', '') == role)]

    def children(vid):
        return [e.target for e in graph.es[graph.incident(vid, mode='out')]
                if e['label'] in ('ast', 'own')]

    defs = incoming(node.index, 'dfg')
    if len(defs) != 1:
        return None
    lhs = graph.vs[defs[0]]
    assigns = incoming(lhs.index, 'ast', 'lhs')
    if (len(assigns) != 1 or _vattr(lhs, 'name', '') != _vattr(node, 'name', '')
            or _vattr(lhs, 'type', '') != 'variable'):
        return None
    assign = graph.vs[assigns[0]]
    owner = incoming(assign.index, 'own')
    if (len(owner) != 1
            or _vattr(graph.vs[owner[0]], 'label', '') != 'function'
            or _vattr(assign, 'type', '') != 'assign'):
        return None
    call_owner = incoming(call_vid, 'own')
    if call_owner == owner:
        if _vattr(assign, 'lineno', 0) + 1 != _vattr(node, 'lineno', 0):
            return None
    elif (allow_loop and len(call_owner) == 1
          and _vattr(graph.vs[call_owner[0]], 'type', '') == 'for'
          and incoming(call_owner[0], 'own') == owner):
        # 直接相邻的 for 体内只能有当前一次同名引用，包括循环头和后续语句。
        start = _vattr(assign, 'lineno', 0)
        stop = _vattr(graph.vs[call_owner[0]], 'lineno', 0)
        if not 0 < start < stop or any(
                start < _vattr(graph.vs[v], 'lineno', 0) < stop for v in children(owner[0])):
            return None
        todo, seen = list(call_owner), set()
        while todo:
            vid = todo.pop()
            if vid in seen:
                continue
            seen.add(vid)
            if vid != node.index and _vattr(graph.vs[vid], 'name', '') == node['name']:
                return None
            todo.extend(children(vid))
        if node.index not in seen:
            return None
    else:
        return None
    rhs = [e.target for e in graph.es.select(_source=assign.index, label='ast')
           if _vattr(e, 'role', '') == 'rhs']
    if len(rhs) != 1 or incoming(lhs.index, 'dfg') != rhs:
        return None
    return graph.vs[rhs[0]]


def _fixed_path_receiver(graph, call_vid):
    """从写入接收者逐段验证 pathlib.Path，拒绝动态根目录和动态路径段。"""
    from utils.igraph_compat import _vattr

    def children(vid, role):
        return [graph.vs[e.target] for e in graph.es[graph.incident(vid, mode='out')]
                if e['label'] == 'ast' and _vattr(e, 'role', '') == role]

    def literal(v):
        # 插值字符串也可能带 const/string 标签。
        return (_vattr(v, 'label', '') == 'const' and _vattr(v, 'type', '') == 'string'
                and str(_vattr(v, 'name', '')).startswith(("'", '"')))

    receivers = children(call_vid, 'receiver')
    if len(receivers) != 1:
        return False
    node = receivers[0]
    statement = call_vid
    seen = set()
    while node.index not in seen:
        seen.add(node.index)
        if _vattr(node, 'type', '') == 'variable':
            node = _adjacent_python_rhs(graph, statement, node)
            if node is None:
                return False
            # 继续解析赋值右侧时，下一层定义必须与该赋值相邻。
            parents = [e.source for e in graph.es[graph.incident(node.index, mode='in')]
                       if e['label'] == 'ast' and _vattr(e, 'role', '') == 'rhs']
            if len(parents) != 1:
                return False
            statement = parents[0]
            continue
        if _vattr(node, 'type', '') == 'binary_op' and _vattr(node, 'name', '') == '/':
            left, right = children(node.index, 'left'), children(node.index, 'right')
            if len(left) != 1 or len(right) != 1 or not literal(right[0]):
                return False
            node = left[0]
            continue
        if _vattr(node, 'path_arg_kind', '') != 'literal_strings':
            return False
        if _vattr(node, 'type', '') == 'method_call' and _vattr(node, 'name', '') == 'joinpath':
            parents = children(node.index, 'receiver')
            if len(parents) != 1:
                return False
            node = parents[0]
            continue
        if _vattr(node, 'type', '') != 'call' or _vattr(node, 'name', '') != 'Path':
            return False
        args = children(node.index, 'arg')
        return bool(args) and _pathlib_binding(graph, node) and all(map(literal, args))
    return False


def _curl_payload_option(graph, vid, args, svid):
    """仅在直接调用、实参顺序和选项常量均明确时区分数据与目标地址。"""
    from utils.igraph_compat import _vattr

    if str(svid) != '1001' or len(args) != 3:
        return False
    call = graph.vs[vid]
    if _vattr(call, 'type', '') != 'call' or _vattr(call, 'name', '') != 'curl_setopt':
        return False
    edges = [e for e in graph.es[graph.incident(vid, mode='out')]
             if e['label'] == 'ast' and _vattr(e, 'role', '') == 'arg']
    if len(edges) != 3 or any(
            e.target != args[i] or str(_vattr(e, 'arg_index', '')) != str(i)
            or _vattr(e, 'keyword', '') for i, e in enumerate(edges)):
        return False
    opt = graph.vs[args[1]]
    return (_vattr(opt, 'type', '') in ('constant', 'const')
            and _vattr(opt, 'name', '') in (
                'CURLOPT_POSTFIELDS', 'CURLOPT_USERPWD', 'CURLOPT_PROXYUSERPWD', 'CURLOPT_COOKIE'))


def _template_arg_index(lang, svid, name, argc):
    """仅对有明确限定名、规则和参数个数的模板接口选择求值参数。"""
    if lang != 'java' or str(svid) != '6073':
        return None
    if name == 'macroscreenrenderer.executemacro' and argc in (2, 3):
        return 1  # 输出流、宏文本或宏名、可选数据模型
    if name == 'freemarkerworker.rendertemplate' and argc == 3:
        return 0  # 模板、上下文、输出流
    if name in ('flexiblestringexpander.expandstring', 'groovyutil.eval') and argc == 2:
        return 0  # 模板或表达式、求值上下文
    return None


def _match_sink_arg_index(table, sink_name_lower):
    """Return the dangerous-argument index for sink_name_lower from table,
    or -1 when the sink (by bare name or .-qualified tail) is absent."""
    for _fn, _idx in table.items():
        if sink_name_lower == _fn or sink_name_lower.endswith("." + _fn):
            return _idx
    return -1


def _match_bind_arg_skip(table, sink_name_lower):
    """Fix 169f (CVE-2024-44065): union of bound-parameter arg positions the
    detected framework tamper declared for this sink (BIND_ARGS, keyed by
    normalised sink name; exact or .-qualified tail like the table above)."""
    _out: set = set()
    if not table or not sink_name_lower:
        return _out
    for _fn, _idxs in table.items():
        if sink_name_lower == _fn or sink_name_lower.endswith("." + _fn):
            _out.update(_idxs)
    return _out


def _mybatis_dollar_arg_positions(graph, sink_vid, info, nargs, target_directory=None):
    """Fix 172 (CVE-2024-57521 RuoYi): arg positions a MyBatis mapper call
    interpolates through ``${}``.

    ``info`` comes from ``mybatis_mapper.discover_mybatis_dollar_statements``
    (tokens = the ``${...}`` roots of the statement).  The positions are
    resolved against the mapper INTERFACE method the call site binds to
    (use-edge function node): its ordered ``parameter`` children give the
    actual Java parameter names, the declaration source line gives the
    ``@Param("x")`` names.  Resolution order per token root:
    ``@Param`` name → actual parameter name (MyBatis >=3.4.1
    ``useActualParamName``) → ``param<N>`` (1-based legacy alias) → the
    sole parameter when the method has exactly one (``${value}``,
    ``${_parameter}``, or any property path of the single object param,
    e.g. RuoYi ``${params.dataScope}`` on a ``SysRole`` argument).
    Returns a sorted position list, or None when the mapping is unknown
    (multi-param method with an unmapped root) — the caller then walks
    every argument as before instead of guessing."""
    from utils.igraph_compat import _vattr
    if not info or nargs <= 0:
        return None
    fn_vid = None
    try:
        for _e in graph.es.select(_source=sink_vid, label="use"):
            if _vattr(graph.vs[_e.target], "label", "") == "function":
                fn_vid = _e.target
                break
    except Exception:
        fn_vid = None
    if fn_vid is None:
        return None
    params = []  # [(index, java_param_name)]
    try:
        for _e in graph.es.select(_source=fn_vid, label="own"):
            if _vattr(graph.vs[_e.target], "label", "") == "parameter":
                try:
                    _pi = int(_vattr(_e, "index"))
                except Exception:
                    _pi = len(params)
                params.append((_pi, str(_vattr(graph.vs[_e.target], "name", "") or "")))
    except Exception:
        params = []
    params.sort()
    if not params:
        return None
    # @Param("x") names in declaration order (interface source line).
    at_param_names = []
    try:
        _fp = str(_vattr(graph.vs[fn_vid], "file_path", "") or "")
        if _fp and not os.path.isabs(_fp) and target_directory:
            _fp = os.path.join(target_directory, _fp)
        _ln = int(_vattr(graph.vs[fn_vid], "lineno", 0) or 0)
        if _fp and os.path.isfile(_fp) and _ln > 0:
            with open(_fp, "r", encoding="utf-8", errors="ignore") as _sf:
                _decl = "".join(
                    _line for _i, _line in enumerate(_sf, 1)
                    if _ln <= _i <= _ln + 4)
            _decl = _decl.split("{", 1)[0]
            at_param_names = re.findall(
                r'@Param\(\s*(?:"([^"]+)"|value\s*=\s*"([^"]+)")\s*\)', _decl)
            at_param_names = [(a or b) for a, b in at_param_names]
    except Exception:
        at_param_names = []
    by_name = {}
    for _pos, (_pi, _pn) in enumerate(params):
        if _pn:
            by_name.setdefault(_pn, _pi)
        if _pos < len(at_param_names):
            by_name.setdefault(at_param_names[_pos], _pi)
    positions = set()
    for _tok in info.get("tokens") or []:
        _root = str(_tok).split(".", 1)[0].strip()
        if not _root:
            continue
        if _root in by_name:
            positions.add(by_name[_root])
            continue
        _pm = re.fullmatch(r"param(\d+)", _root)
        if _pm:
            _legacy = int(_pm.group(1)) - 1
            if 0 <= _legacy < len(params):
                positions.add(params[_legacy][0])
                continue
        if len(params) == 1:
            # Sole parameter: ${value}/${_parameter}/actual name/property
            # path of the object argument all denote it.
            positions.add(params[0][0])
            continue
        # Multi-param method whose ${} root names neither a @Param nor an
        # actual parameter (bean property of an object argument, or the
        # ${value}/${_parameter} alias) — unmapped, do not guess.
        return None
    positions = sorted(p for p in positions if 0 <= p < nargs)
    return positions or None


def _get_rule_sink_names(rule) -> list[str]:
    """Extract cleaned sink names from a rule object.

    Handles the fact that DB vul_function is stored as a *string*
    representation of a list (e.g. "['exec', 'query']") rather than
    an actual list.  Falls back to the rule's ``match`` field and runs
    it through ``parse_sink_names`` to strip regex noise.
    """
    from core.utils import parse_sink_names
    raw = getattr(rule, 'vul_function', None)
    if not raw:
        raw = getattr(rule, 'match', None)
    if not raw:
        return []
    # DB stores list as string — parse it back
    if isinstance(raw, str):
        raw_stripped = raw.strip()
        if raw_stripped.startswith('['):
            try:
                import ast as _ast
                parsed = _ast.literal_eval(raw_stripped)
                if isinstance(parsed, list):
                    raw = parsed
                else:
                    raw = raw_stripped
            except Exception:
                raw = raw_stripped
        else:
            raw = raw_stripped
    if isinstance(raw, list):
        join_str = '|'.join(str(x) for x in raw if x)
    else:
        join_str = str(raw)
    if not join_str:
        return []
    result: list[str] = []
    for sn in parse_sink_names(join_str):
        if sn.class_:
            # 前缀标志 (a:, r:) 保持冒号分隔，非前缀用点分隔
            if sn.class_.endswith(':'):
                name_str = f"{sn.class_}{sn.method}"
            else:
                name_str = f"{sn.class_}.{sn.method}"
        else:
            name_str = sn.method
        # 清理但保留 a: 和 r: 前缀中的冒号
        if name_str.startswith(('a:', 'r:')):
            cleaned = re.sub(r'[^a-zA-Z0-9_.:]', '', name_str)
        else:
            cleaned = re.sub(r'[^a-zA-Z0-9_.]', '', name_str)
        if cleaned:
            result.append(cleaned)
    return result


def _presence_allowed(rule, sink_name):
    """仅判断已匹配规则能否凭调用出现报告，调用方另核实净化与来源。"""
    if getattr(rule, 'require_taint', True) is not False:
        return False
    full = str(sink_name or '').lower().replace('::', '.')
    bare = full.rsplit('.', 1)[-1]
    # Fix 213：显式白名单优先，防止单个库接口放宽整个规则。
    allowed = getattr(rule, 'presence_sinks', None)
    if allowed:
        names = {str(name).lower() for name in allowed}
        if full not in names and bare not in names:
            return False
    # Fix 53b/60：短名须由方法表提名，完整限定名允许规则直接提名。
    methods = getattr(rule, 'method_sinks', None)
    if not methods:
        return True
    methods = {str(name).lower() for name in methods}
    nominated = {str(name).lower().replace('::', '.') for name in _get_rule_sink_names(rule)}
    return bare in methods or ('.' in full and (full in nominated or full in methods))


def _match_rules_for_sink(sink_name, lang_rule_list, _get_rule_sink_names):
    """Collect every rule matching this sink.

    Two passes: exact (bare/qualified name in the rule sink list, or the
    rule's receiver-agnostic method_sinks), then suffix/fallback — only for
    short-name sinks, since qualified-name sinks already matched in the
    exact pass.  The caller tries each matched rule's main() in order;
    first to pass gets to report.
    """
    matched_rules = []
    sn_lower = sink_name.lower().replace("::", ".")
    _sn_bare = sn_lower.rsplit(".", 1)[-1]
    for pass_name in ("exact", "suffix"):
        for rule in lang_rule_list:
            # Rule-declared method sinks (receiver-agnostic,
            # mirrors find_sinks Path C): bare method name match.
            _rms = [str(_x).lower() for _x in (getattr(rule, 'method_sinks', None) or [])]
            if _rms and _sn_bare in _rms:
                matched_rules.append(rule)
                continue
            # Fix 71b: generic PHP DB execution methods (->query/->exec) are
            # rule-driven probes injected into find_sinks (Fix 71) — bind them
            # back to the SQLi rule family here, same as tamper method_sinks
            # but for the framework-independent PDO/mysqli layer.
            if (pass_name == "exact" and _sn_bare in ("query", "exec")
                    and str(getattr(rule, 'svid', '')) in ('1005', '1006')):
                matched_rules.append(rule)
                continue
            rule_sink_names = _get_rule_sink_names(rule)
            if not rule_sink_names:
                continue
            rsn = [n.lower() for n in rule_sink_names]
            if pass_name == "exact":
                # Exact match or qualified-name match
                if sn_lower in rsn:
                    matched_rules.append(rule)
                    continue
                if "." in sn_lower and any("." in n and sn_lower == n for n in rsn):
                    matched_rules.append(rule)
                    continue
            else:
                # Suffix/fallback match — only for short-name sinks
                # (qualified-name sinks already matched in exact pass)
                if "." in sn_lower:
                    continue
                if any(sn_lower.endswith("." + n) or n.endswith("." + sn_lower) for n in rsn):
                    matched_rules.append(rule)
                    continue
        if matched_rules:
            break  # exact pass found matches, skip suffix pass
    return matched_rules


def scan_single(target_directory, single_rule, files=None, language=None, tamper_name=None, is_unconfirm=False,
                newcore_function_list=None):
    raise RuntimeError(
        "scan_single() is DEPRECATED. All scans must use the graph-based scan() engine. "
        "This legacy regex-based engine is no longer callable.")
    try:
        return SingleRule(target_directory, single_rule, files, language, tamper_name, is_unconfirm,
                          newcore_function_list).process()
    except Exception:
        raise


def _confirm_cache(info):
    print(
        f"\n[Cache] 发现已扫描过的图缓存 (scan #{info['scan_id']}, "
        f"{info['node_count']} nodes, {info['edge_count']} edges, "
        f"{info['created_at']})"
    )
    try:
        choice = input("       加载缓存? [Y/n] ").strip().lower()
    except EOFError:
        choice = ''
    return choice not in ('n', 'no')


def _managed_cache(context, language, digest, auto_yes):
    from web.graph_publication import cached
    return cached(context, language, digest, approve=None if auto_yes else _confirm_cache)


def _select_cached_graph(graph, info, auto_yes):
    """候选图通过校验且实际采用后才记录来源。"""
    if graph is None or info.get('reason'):
        detail = (f"，PHP 未完成文件数={info['php_incomplete_files']}"
                  if info.get('reason') == 'php_incomplete' else '')
        logger.info('[SCAN] [GRAPH] 重建图，原因=%s%s',
                    info.get('reason') or 'cache_unavailable', detail)
        return None
    if not auto_yes and not _confirm_cache(info):
        logger.info('[SCAN] [GRAPH] 重建图，原因=user_declined')
        return None
    logger.info('[SCAN] [GRAPH] 已采用图缓存，来源任务=%s，语言=%s',
                info['scan_id'], info['language'])
    return graph


def _persist_graph_results(a_sid, target_directory, language, find_vulnerabilities,
                           quiet_context, occurrence_vertices, source_files, sources=None):
    """单个语种分片的持久化入口。"""
    persist_results(a_sid, target_directory, find_vulnerabilities, ChainWriter(a_sid, quiet_context),
                    vertices=occurrence_vertices, source_files=source_files, sources=sources, batch_key=graph_batch_key(language),
                    save_result=check_update_or_new_scanresult)


@producing
def scan(target_directory, a_sid=None, s_sid=None, special_rules=None, language=None, framework=None, file_count=0,
         extension_count=0, files=None, tamper_name=None, is_unconfirm=False, no_cache=False, auto_yes=False, input_digest=None,
         php_entry_file=None, parse_context=None):
    """Graph-based scan — AST 图扫描引擎入口"""
    from tools.languages import normalize_language, language_key
    language = normalize_language(language or [])
    r = Rule(language)
    rules = r.rules(special_rules)
    find_vulnerabilities = []
    occurrence_vertices = {}
    from Kunlun_M.const import ReceiptDecision
    decisions = {}
    source_files = files

    if len(rules) == 0:
        logger.critical('no rules!')
        return False
    logger.info('[PUSH] {rc} Rules'.format(rc=len(rules)))

    # 预加载框架 tamper EXTRA_SINKS 并注入为虚拟规则
    # （从 oldscan 移植，适配 graph scan 的 rules dict 格式）
    _framework_method_sinks: set[str] = set()  # short method names for find_sinks Path C
    _framework_static_sinks: set[str] = set()  # Fix 112: Class::method tails for find_sinks Path B
    # Fix 169f (CVE-2024-44065): bound-parameter arg positions declared by the
    # detected framework's tamper (BIND_ARGS), keyed by normalised sink name.
    _framework_bind_arg_skip: dict[str, set] = {}
    # Fix 183 (CVE-2025-55343 Quipux): DB-probe method names declared by the
    # detected framework/library tamper (DB_PROBE_METHODS), per language.
    # These join the Fix 71 {'query','exec'} generic-DB probe set, so a
    # library's SQL-executing API (ADODB ADOConnection::Execute/GetAll/...)
    # gets the same 71e/84 in-function gate + 71c/149d origin gate + 71h
    # exclusive SQLi binding instead of a receiver-agnostic EXTRA_SINK.
    _framework_db_probe_methods: dict[str, set] = {}
    if language and target_directory:
        try:
            from rules.tamper._loader import detect_frameworks, merge_framework_config, load_base_config
            from utils.api import VirtualRule
            import types as _types
            _languages_for_tamper = language if isinstance(language, list) else [language]
            for _lang in _languages_for_tamper:
                _lang_lower = _lang.lower() if isinstance(_lang, str) else str(_lang).lower()
                _detected = detect_frameworks(_lang_lower, target_directory)
                if _detected:
                    _repair_tmp, _controlled_tmp = load_base_config(_lang_lower)
                    for _fw_mod in _detected:
                        _extra = merge_framework_config(_repair_tmp, _controlled_tmp, _fw_mod)
                        try:
                            for _bk, _bidx in (getattr(_fw_mod, 'BIND_ARGS', None) or {}).items():
                                _framework_bind_arg_skip.setdefault(
                                    str(_bk).lower(), set()).update(
                                        int(_x) for _x in (_bidx or ()))
                        except Exception as _bke:
                            logger.debug('[SCAN] tamper BIND_ARGS load failed: {e}'.format(e=_bke))
                        try:
                            for _pm in (getattr(_fw_mod, 'DB_PROBE_METHODS', None) or []):
                                _pms = str(_pm).strip().lower()
                                if _pms:
                                    _framework_db_probe_methods.setdefault(_lang_lower, set()).add(_pms)
                        except Exception as _pme:
                            logger.debug('[SCAN] tamper DB_PROBE_METHODS load failed: {e}'.format(e=_pme))
                        if _framework_db_probe_methods.get(_lang_lower):
                            logger.info('[TAMPER] {} DB_PROBE_METHODS: {}'.format(
                                getattr(_fw_mod, 'FRAMEWORK_NAME', '?'),
                                sorted(_framework_db_probe_methods[_lang_lower])))
                        # Fix 108 (CVE-2026-126482): merge_framework_config
                        # also folds the framework's FILTER_FUNCTIONS into
                        # _repair_tmp, but the dict used to be discarded after
                        # mining EXTRA_SINKS — so on the graph scan path the
                        # analyzer's repair registry never saw framework
                        # repair functions (OpenEMR text/attr/js_escape/xlt...
                        # kept reporting XSS).  Load the merged dict into the
                        # shared L1 registry (idempotent union) before any
                        # analysis runs.
                        try:
                            from core.filter_functions import load_builtin as _load_repair_l1
                            # Fix 183b (CVE-2025-55343 Quipux): this eager load
                            # exists for the FRAMEWORK's FILTER_FUNCTIONS.  It
                            # also puts the whole base table (trim/md5/intval/
                            # get/where/...) into L1 ahead of
                            # build_function_summaries, whose Fix 144c tracer
                            # reads L1 svid-blind and stamps 'safe' every
                            # function whose return calls ANY registered name
                            # (quipux buscar_datos_usuario -> trim($tmp): the
                            # SQLi AND XSS chains through it died the moment a
                            # repair-less library tamper (ADODB, sink-only) was
                            # detected: mini 36 rows -> 9, full tree -3 SQLi).
                            # Non-framework scans never load the base table
                            # eagerly (lazy _get_repair_registry bootstrap
                            # after summaries), so a tamper contributing no
                            # FILTER_FUNCTIONS must not advance that timing.
                            if getattr(_fw_mod, 'FILTER_FUNCTIONS', None):
                                _load_repair_l1(_lang_lower, _repair_tmp)
                        except Exception as _l1e:
                            logger.debug('[SCAN] framework repair L1 load failed: {e}'.format(e=_l1e))
                        if _extra:
                            for _pattern, _svids in _extra.items():
                                _vw_method_sinks = []
                                if '->' in _pattern:
                                    import re as _re
                                    _m = _re.search(r'->(\w+)', _pattern)
                                    if _m:
                                        _vw_method_sinks.append(_m.group(1))
                                # Fix 112 (CVE-2026-126480): static `Class::method`
                                # patterns — bind the bare METHOD name on the
                                # VirtualRule (rule matcher, same as Fix 42e) and
                                # collect the class.method tail for find_sinks
                                # Path B namespace-suffix matching (FQCN call
                                # sites like \OpenEMR\...\QueryUtils::method).
                                # PURE static patterns only: mixed chains
                                # ('\Drupal::database()->query') are owned by
                                # the '->' branch above; extracting their
                                # class::segment would bind bogus method names.
                                if '::' in _pattern and '->' not in _pattern:
                                    import re as _re
                                    _m = _re.search(r'(\w+)::(\w+)', _pattern)
                                    if _m:
                                        _vw_method_sinks.append(_m.group(2))
                                        _framework_static_sinks.add(
                                            "{}.{}".format(_m.group(1), _m.group(2)).lower())
                                for _svid in _svids:
                                    _vw_name = "VW_{}_{}".format(_svid, len(rules))
                                    _vw_class = type(_vw_name, (VirtualRule,), {
                                        '__init__': lambda self, _p=_pattern, _s=_svid, _l=_lang_lower: VirtualRule.__init__(self, _p, _s, _l),
                                        # Fix 42e: find_sinks Path C matches the
                                        # bare method name, but the sink node's
                                        # name is receiver-qualified ("$mainobj.
                                        # SelectAllGridData") and the second-stage
                                        # rule matcher skips qualified names in
                                        # the suffix pass — without this attr the
                                        # VirtualRule never matched its own sink
                                        # and the finding was dropped after taint
                                        # analysis had already proven code=1.
                                        'method_sinks': _vw_method_sinks,
                                    })
                                    _vw_module = _types.ModuleType(_vw_name)
                                    setattr(_vw_module, _vw_name, _vw_class)
                                    rules[_vw_name] = _vw_module
                                    logger.info('[CVI-{cvi}] [VIRTUAL] EXTRA_SINK: {p} (framework: {fw})'.format(
                                        cvi=_svid, p=_pattern, fw=getattr(_fw_mod, 'FRAMEWORK_NAME', '?')))
                                # Collect method-call short names (->method) for
                                # framework-agnostic short-name matching (Path C).
                                if '->' in _pattern:
                                    import re as _re
                                    _m = _re.search(r'->(\w+)', _pattern)
                                    if _m:
                                        _framework_method_sinks.add(_m.group(1).lower())
        except Exception as e:
            logger.warning('[SCAN] tamper extra_sinks loading failed: {e}'.format(e=e))

    # 按语言分组规则
    languages = language if isinstance(language, list) else [language]
    lang_rules = {}
    for rule_key in sorted(rules.keys()):
        rule_cls = getattr(rules[rule_key], rule_key)
        rule = rule_cls()
        if rule.status is False and len(rules) != 1:
            continue
        lang = language_key(rule.language) if rule.language else 'unknown'
        if lang == 'c' and languages == ['cpp']:
            lang = 'cpp'
        if lang not in lang_rules:
            lang_rules[lang] = []
        lang_rules[lang].append(rule)

    # 尝试加载缓存或构建 AST 图
    graph = None
    # ── 非 sink-compatible 规则过滤 ──
    from Kunlun_M.const import mm_framework_dependency as _MM_FW_DEP
    _skip_modes = {'only-regex', 'only-keyword', 'regex-return-regex'}
    _skip_count = 0
    _fw_dep_rules = []
    _file_pattern_rules = []
    for _lang, _rules in lang_rules.items():
        _remaining = []
        for _rule in _rules:
            _mm = getattr(_rule, 'match_mode', '')
            if _mm == _MM_FW_DEP:
                _fw_dep_rules.append(_rule)
                continue
            if _mm == 'file-pattern':
                _file_pattern_rules.append(_rule)
                continue
            if _mm in _skip_modes:
                _skip_count += 1
                logger.info('[CVI-%s] [SKIP] match_mode=%s not supported by graph engine',
                           _rule.svid, _mm)
                continue
            _remaining.append(_rule)
        lang_rules[_lang] = _remaining
    if _skip_count:
        logger.info('[SCAN] Skipped %d non-sink-compatible rules', _skip_count)
    if _fw_dep_rules:
        logger.info('[SCAN] %d framework-dependency rules will be processed separately', len(_fw_dep_rules))
    if _file_pattern_rules:
        logger.info('[SCAN] %d file-pattern rules will be processed separately', len(_file_pattern_rules))

    graph_required = any(lang_rules.values())
    graph_source = 'build'
    cache_source = None
    budget_tripped = False
    analysis_warnings = set()

    from core.graph.graph_pipeline import graph_build_issue, load_cached_graph, scan_input_digest, save_scan_graph
    from contextlib import nullcontext
    from core.parse_context import ParseContext
    # CLI 持有跨语言分片的上下文，单独调用时只保留到取图结束。
    with nullcontext(parse_context) if parse_context is not None else ParseContext(target_directory) as context:
        # 直接入口没有 CLI 的固定快照，不能拿调用前的摘要命中另一份内容。
        languages = [language] if isinstance(language, str) else language or ()
        verify = parse_context is None and files and any(x.lower() in ('python', 'py', 'php') for x in languages)
        if (a_sid or not no_cache) and (input_digest is None or verify):
            input_digest = scan_input_digest(target_directory, files, context)

        from web.write_batches import BatchConflict
        managed = getattr(context, 'publication', None)
        failed = None
        coverage_only = bool(managed and (not graph_required or input_digest is None))
        if coverage_only:
            graph_source = 'memory'
        elif no_cache:
            logger.info('[SCAN] [GRAPH] 重建图，原因=no_cache')
        elif managed:
            candidate, info = _managed_cache(context, languages[0], input_digest, auto_yes)
            if candidate is not None:
                from web.graph_publication import stage
                try:
                    stage(context, a_sid, languages[0], candidate, input_digest, info)
                except BatchConflict:
                    raise
                except Exception as exc:
                    failed = exc
                else:
                    graph = _select_cached_graph(candidate, info, True)
                    graph_source, cache_source = 'cache', info['scan_id']
        else:
            try:
                cached_graph, cache_info = load_cached_graph(target_directory, language, input_digest)
                graph = _select_cached_graph(cached_graph, cache_info, auto_yes)
                if graph is not None:
                    graph_source, cache_source = 'cache', cache_info['scan_id']
                    if a_sid:
                        save_scan_graph(graph, a_sid, target_directory, language, input_digest,
                                        cache_info["file_count"])
            except Exception as e:
                logger.warning('[SCAN] [GRAPH] 独立缓存读取或转存失败 (%s)', type(e).__name__)

        if graph is None and failed is None:
            try:
                from core.graph.graph_pipeline import build_ast_graph
                from Kunlun_M.settings import BASE_DIR
                # db_path 传 None，让 pipeline 根据 scan_id 自动使用 workspace DB
                # 仅在无 scan_id 时 fallback 到主库（保持 analyze 子命令可用）
                db_path = os.path.join(BASE_DIR, 'db', 'kunlun.db') if not a_sid else None
                graph = build_ast_graph(files=files, language=language, target_directory=target_directory,
                                        db_path=db_path, scan_id=a_sid, input_digest=input_digest,
                                        parse_context=context, **({"coverage_only": True} if coverage_only else {}))
                logger.info('[SCAN] [GRAPH] Built graph: %d nodes, %d edges', graph.vcount(), graph.ecount())
            except BatchConflict:
                raise
            except Exception as e:
                if managed:
                    failed = e
                logger.warning('[SCAN] [GRAPH] Build failed: %s', e)

        if failed is not None:
            reason = 'graph_registration_failed:' + type(failed).__name__
            logger.error('[SCAN] %s 语言=%s 执行=%s', reason, languages[0], managed[1])
            if s_sid is not None:
                Running(s_sid).data(dict(code=1002, msg=reason, result=dict(
                    language=languages[0], vulnerabilities=[], coverage=dict(
                        complete=False, graph_required=graph_required, analysis_state='failed',
                        graph_source='failed', graph_issue=reason))))
            return False

        scope = (graph['scope_evidence'] if graph is not None and 'scope_evidence' in graph.attributes()
                 else {})
        sources = context.source_index(source_files, scope.get('files', {}))
    from core.graph.graph_pipeline import graph_shape
    shape = graph_shape(graph)
    # 只读实际采用的图，未记录的语言和目录覆盖均不能由此推断。
    php_incomplete = None
    if graph is not None and 'php_incomplete_files' in graph.attributes():
        count = graph['php_incomplete_files']
        if type(count) is int and count >= 0:
            php_incomplete = count
    graph_state = 'unavailable' if graph is None else ('empty' if graph.vcount() == 0 else 'nonempty')
    if graph_state != 'nonempty':
        logger.warning('[SCAN] [GRAPH] Empty or no graph — sink-based rules skipped')

    # ── Sink-based scan (requires valid graph) ──
    if shape in ('connected', 'edgeless'):
        # ── Taint enrichment ──
        try:
            from core.pretreatment import ast_object
            from core.graph.knowledge_bridge import enrich_taint
            from core.core_engine.trace_cache import TraceCache

            # 语言 → (模块路径, builtin sources 属性名)
            # 对有 _BUILTIN_SOURCE_MEMBERS 的语言，创建轻量 SourceRegistry
            # 对 JS/TS 用 discover_sources（包含框架检测 + AST 遍历）
            _LANG_BUILTIN_SOURCE = {
                'go': ('core.core_engine.go.source_discovery', '_BUILTIN_SOURCE_MEMBERS'),
                'c': ('core.core_engine.c.source_discovery', '_BUILTIN_SOURCE_MEMBERS'),
                'python': ('core.core_engine.python.source_discovery', '_BUILTIN_SOURCE_MEMBERS'),
                'ruby': ('core.core_engine.ruby.source_discovery', '_BUILTIN_SOURCE_MEMBERS'),
                'rust': ('core.core_engine.rust.source_discovery', '_BUILTIN_SOURCE_MEMBERS'),
                'csharp': ('core.core_engine.csharp.source_discovery', '_BUILTIN_SOURCE_MEMBERS'),
                'kotlin': ('core.core_engine.kotlin.source_discovery', '_BUILTIN_SOURCE_MEMBERS'),
                'lua': ('core.core_engine.lua.source_discovery', '_BUILTIN_SOURCE_MEMBERS'),
                'cpp': ('core.core_engine.cpp.source_discovery', '_BUILTIN_SOURCE_MEMBERS'),
                'typescript': ('core.core_engine.typescript.source_discovery', '_BUILTIN_SOURCE_MEMBERS'),
            }
            # 注释：JS/TS 需要全局 ast_object，PHP 的 SourceRegistry 接口不同，需单独处理

            def _make_source_registry(lang):
                """为指定语言创建 source_registry（静态种子 source：builtin + 框架检测）。

                通过 discover_sources(project_dir, None) 获取框架检测 + builtin source，
                传入 tree=None 跳过 AST 遍历（间接 source 由 function_summary 在图上发现）。
                """
                # JS/TS：需要全局 ast_object（含跨文件 import/require 分析）
                if lang in ('javascript', 'typescript'):
                    engine = 'javascript' if lang == 'javascript' else 'typescript'
                    from importlib import import_module
                    mod = import_module(f'core.core_engine.{engine}.source_discovery')
                    return mod.discover_sources(ast_object.target_directory, ast_object)
                # PHP：dataclass，builtin_sources 字段已含 superglobals
                if lang == 'php':
                    from core.core_engine.php.source_discovery import (
                        SourceRegistry as _SR,
                        detect_framework,
                    )
                    _php_sr = _SR()
                    # 检测框架并注入框架 source 配置
                    fw = detect_framework(target_directory)
                    if fw:
                        _php_sr.add_framework(fw)
                    # is_source_member and source_members are already defined
                    # on the SourceRegistry class (populated by add_framework).
                    # No adapter needed — graph_analyzer calls them directly.
                    return _php_sr
                # 其他语言：通过 discover_sources(project_dir, None) 获取框架 + builtin 种子 source
                # 跳过无效的语言标识（如 'base' 等通用规则语言）
                _VALID_DISCOVER_LANGS = {
                    'python', 'java', 'javascript', 'typescript', 'php',
                    'ruby', 'go', 'rust', 'c', 'cpp', 'csharp', 'kotlin', 'lua',
                }
                if lang not in _VALID_DISCOVER_LANGS:
                    return None
                try:
                    from importlib import import_module
                    mod = import_module(f'core.core_engine.{lang}.source_discovery')
                    # Fix 79c (CVE-2026-32613): monorepo-aware registry —
                    # union frameworks of ALL build markers UNDER the scan
                    # root (per-project build.gradle in nested subrepos).
                    # Falls back to plain discover_sources when the module
                    # has no discover_project_sources.
                    _discover_fn = getattr(mod, 'discover_project_sources', None)
                    sr = (_discover_fn(target_directory)
                          if callable(_discover_fn)
                          else mod.discover_sources(target_directory, None))
                    # 接口适配：确保有 is_source_member（Java 没有）
                    if not hasattr(sr, 'is_source_member'):
                        _src_members = sr.source_members if hasattr(sr, 'source_members') else set()
                        _java_prefixes = frozenset({
                            'request', 'req', 'httpRequest', 'httpServletRequest',
                            'servletRequest', 'httpReq',
                        })
                        def _make_ism(members, java_prefixes, lang):
                            def _ism(expr):
                                # Reject expressions containing operators/special chars.
                                # These are not valid source member names (e.g.
                                # "request.META.get() || ''" should not match "request.META").
                                if any(op in expr for op in ('||', '&&', ' and ', ' or ')):
                                    return False
                                for m in members:
                                    if expr == m or expr.startswith(m + '.') or expr.startswith(m + '('):
                                        # Don't let startswith match if expr contains expression chars
                                        # like "request.META.get() || ''"
                                        rest = expr[len(m):] if expr.startswith(m) else ''
                                        if rest and rest[0] == '.' and '(' in rest:
                                            continue  # expr is like "request.META.get(...)" — too broad
                                        return True
                                    # 后缀匹配：request.getParameter → matches getParameter
                                    # example.setOrderByClause → matches setOrderByClause
                                    if '.' in expr and expr.rsplit('.', 1)[-1] == m:
                                        # Java: suffix match alone is too broad.
                                        # url.getParameter should NOT match getParameter
                                        # because 'url' is not a known HTTP request variable.
                                        if lang == 'java':
                                            prefix = expr.rsplit('.', 1)[0]
                                            if prefix not in java_prefixes:
                                                continue
                                        return True
                                return False
                            return _ism
                        sr.is_source_member = _make_ism(_src_members, _java_prefixes, lang)
                    return sr
                except Exception as e:
                    logger.debug('[SCAN] [GRAPH] discover_sources(%s) failed: %s', lang, e)
                    # fallback：仅加载 builtin
                    entry = _LANG_BUILTIN_SOURCE.get(lang)
                    if not entry:
                        return None
                    try:
                        fmod = __import__(entry[0], fromlist=['SourceRegistry', entry[1]])
                        SR = getattr(fmod, 'SourceRegistry', None)
                        BSM = getattr(fmod, entry[1], None)
                        if SR and BSM:
                            sr = SR()
                            for sm in BSM:
                                sr.add_source_member(sm)
                            if lang == "rust":
                                for sm in BSM:
                                    for prefix in ("std::", "std::process::", "std::io::", "std::net::"):
                                        if sm.startswith(prefix):
                                            sr.add_source_member(sm[len(prefix):])
                            return sr
                    except ImportError:
                        pass
                    return None

            # 按语言分别创建 TraceCache 并 enrich
            # Fix 166a (CVE-2026-44181 CI task193): keep each language's
            # registry for the safe-cut gates below — they must consult the
            # CALL's language registry, not the loop-leftover `sr` of
            # whichever language enriched last (in the full-tree multi-lang
            # CI scan that was the go/c registry, so the Fix 99b2/99b3
            # source-receiver veto was blind for python and every
            # request.*.get member-chain source chain died at hop one).
            _lang_regs = {}
            for lang in lang_rules.keys():
                trace_cache = TraceCache(lang)
                sr = _make_source_registry(lang)
                _lang_regs[lang] = sr
                count = enrich_taint(
                    graph, language=lang,
                    trace_cache=trace_cache,
                    source_registry=sr,
                )
                if count:
                    logger.info('[SCAN] [GRAPH] Enriched %d function taint annotations for %s', count, lang)

            # ── 用户自定义函数摘要（DFG 反向追踪 return → parameter） ──
            # 在 enrich_taint 之后运行：读取 builtin 函数的 taint_type 注解，
            # 写入 func_summary_type / func_summary_pt，并同步到 taint 属性，
            # 供 GraphAnalyzer Rule 4c 消费。
            try:
                from core.graph.function_summary import build_function_summaries
                summary_stats = build_function_summaries(
                    graph, languages=list(lang_rules.keys())
                )
                if summary_stats.get("annotated"):
                    logger.info(
                        '[SCAN] [GRAPH] Function summaries: %d annotated (pt=%d, source=%d, safe=%d, literal=%d, unknown=%d)',
                        summary_stats["annotated"],
                        summary_stats.get("passthrough", 0),
                        summary_stats.get("source", 0),
                        summary_stats.get("safe", 0),
                        summary_stats.get("literal", 0),
                        summary_stats.get("unknown", 0),
                    )
            except Exception as e:
                analysis_warnings.add('function_summary')
                logger.warning('[SCAN] [GRAPH] Function summary building failed: %s', e)

            # ── 清理 safe 函数的 DFG passthrough 边 + same 边 ──
            # build_function_summaries 标注了 func_summary_type='safe' 的函数节点。
            # DFG builder 的 step 4 可能为 safe function 参数中的 identifier 创建了
            # same 边（连接到外部同名 source 变量），以及 step 5 可能创建了
            # arg→return 的 passthrough 边。两者都删除。
            try:
                from utils.igraph_compat import _vattr
                from core.graph.node_edge_schema import NodeLabel
                edges_to_delete = []
                # Build a set of safe function vids
                safe_func_vids = set()
                for v in graph.vs:
                    if (_vattr(v, "label", "") == NodeLabel.FUNCTION.value
                            and _vattr(v, "func_summary_type", "") == "safe"):
                        safe_func_vids.add(v.index)
                if safe_func_vids:
                    # Fix 97 (CVE-2026-29080): 收集每个调用的全部 use 目标
                    # 再判定。duck-typing 多目标虚分发（use.py Fix 97）让
                    # 一个调用点挂多条 use 边；旧的"任一目标 safe 即删该
                    # 调用入边"会把还有非 safe 候选（真实运行时目标）的
                    # 调用错杀——rucio 全量复扫 7002 检出因此归零（删边
                    # 14830→20990）。过近似语义下：全部目标 safe 才 safe。
                    call_use_targets: dict[int, set[int]] = {}
                    for e in graph.es.select(label="use"):
                        call_use_targets.setdefault(e.source, set()).add(e.target)
                    # Find call nodes that use these functions
                    # use edge direction: source=call_vid, target=func_vid
                    safe_call_vids = set()
                    for call_vid, tgts in call_use_targets.items():
                        # Fix 97 (CVE-2026-29080): python duck-typing
                        # multi-target dispatch (use.py Fix 97) binds several
                        # candidate callees to one call site — under that
                        # regime a call is only provably safe when EVERY
                        # candidate is safe.  Other languages keep the
                        # calibrated any-safe cut: their multi-bind is a
                        # bare-name index artefact, and switching it to
                        # all-safe exploded osticket +260 XSS FPs (every
                        # sanitizer sharing a name with one unsafe def
                        # stopped cutting).
                        # Fix 166a (CVE-2026-44181 CI task193): scope BOTH
                        # gates to the CALL node's own language.  The
                        # function-level `language` is the scan's --language
                        # argument — 'all' in every multi-language scan — so
                        # `_py97` was False there and python calls were cut
                        # under the aggressive ANY-safe rule (one safe
                        # same-named use target suffices) even though the
                        # Fix 97 calibration for python is ALL-safe.  With
                        # the full ci_cases tree (19 java + php `get` defs
                        # stamping the jupyter handlers' python `get` defs
                        # safe via the shared summary walk), every python
                        # request.*.get call lost its receiver DFG edge and
                        # the 5 core python CI expectations went missing
                        # (task192/193, deterministic under seed 0; python-
                        # only / subset scans stayed green because their
                        # summaries never stamped the `get` defs safe).
                        _cl166a = str(_vattr(graph.vs[call_vid], "language", "") or "").lower()
                        _py97 = (_cl166a == "python")
                        _all_safe = bool(tgts) and tgts.issubset(safe_func_vids)
                        _any_safe = any(t in safe_func_vids for t in tgts)
                        if not (_all_safe if _py97 else _any_safe):
                            # Fix 97: python 侧存在非 safe（含未知/外部占位）
                            # 候选时保守保留该调用的全部 DFG 入边。
                            continue
                        # Fix 81 (CVE-2026-32613): never cut DFG edges
                        # into a call that carries its OWN builtin
                        # passthrough annotation (java catalog: toString
                        # etc.) — the use edge binds by bare name to an
                        # unrelated same-name safe def (hijack), and
                        # cutting here starves the backward BFS.
                        _cv = graph.vs[call_vid]
                        if (_vattr(_cv, "taint_type", "") == "passthrough"
                                and (_vattr(_cv, "taint_passthrough", None) or [])):
                            continue
                        # Fix 99b2 (CVE-2026-29080): source-receiver veto —
                        # NEVER cut DFG edges into a source-container accessor
                        # call (`request.args.get('k')`).  The use edge binds
                        # the bare method name to an unrelated same-name safe
                        # def (bare-name hijack); cutting the receiver dfg edge
                        # here blinds every later member-chain source rule
                        # (analyzer Fix 93/99) and the chain dies at hop one.
                        # Fix 99b3 (CVE-2026-29080 gates): receiver-only.  The
                        # b2 form vetoed on ANY dfg-fed identifier whose member
                        # chain hit a source member — including plain ARGUMENTS
                        # (`Format::display($_POST['x'])`: the $_POST subscript
                        # dim is an arg, not a receiver), which un-cut every
                        # sanitizer call site with a superglobal argument and
                        # added ~250 XSS rows on osticket (27361 → 7014 DFG
                        # edges cut).  The chain must be the RECEIVER prefix
                        # of the call's qualified name (`request.args.get` ←
                        # receiver `request.args`); an argument chain
                        # (`$_POST.x` vs call `Format.display`) never matches.
                        # Fix 166a (CVE-2026-44181): consult the CALL's
                        # language registry (`_lang_regs`), not the enrich
                        # loop's leftover `sr` — in a multi-language scan the
                        # leftover belongs to the last-enriched language
                        # (go/c here) and `is_source_member('request.GET')`
                        # was always False, so the veto never fired.
                        if _has_source_receiver(graph, call_vid, _lang_regs):
                            continue
                        safe_call_vids.add(call_vid)
                        # Delete DFG edges from call args to call_vid (passthrough)
                        for dfg_e in graph.es.select(_target=call_vid, label="dfg"):
                            edges_to_delete.append(dfg_e.index)
                    
                    # Also delete same-edges from external variables to
                    # identifiers nested inside safe call arguments.
                    # Collect all AST descendants of safe call nodes.
                    safe_call_descendants = set()
                    for call_vid in safe_call_vids:
                        # BFS through AST children
                        queue = [call_vid]
                        while queue:
                            cv = queue.pop(0)
                            for ae in graph.es.select(_source=cv, label="ast"):
                                if ae.target not in safe_call_descendants:
                                    safe_call_descendants.add(ae.target)
                                    queue.append(ae.target)
                    
                    # Delete DFG edges targeting these descendants.
                    # Fix 34d: restrict to type='same' edges (the original
                    # intent: same-name links to external variables).  The
                    # previous blanket delete also removed source dfg edges
                    # (e.g. $_POST['branch'] -> call-argument identifiers
                    # at the CALL SITE of a safe function), severing the
                    # arg -> param handoff and hiding SQL injection in
                    # CVE-2026-108970 (register() judged 'safe' because
                    # its return is a bool, while $branch flows into
                    # addNewUser's INSERT).
                    # Fix 34d-final: rule 2 disabled entirely.  The
                    # same-edge rationale is already covered by rule 1
                    # (arg->call passthrough delete): once the passthrough
                    # is gone, pb reaching a safe call's args terminates at
                    # the call node itself.  Keeping rule 2 active also
                    # deleted source edges ($_POST['branch'] -> call
                    # argument, type='same') at the CALL SITE, severing the
                    # arg->param handoff for taint that flows THROUGH the
                    # callee into its own sinks (register -> addNewUser
                    # INSERT, CVE-2026-108970).
                    
                    if os.environ.get('KM_SAFE_NO_DELETE'):
                        # Fix 61b experiment arm: keep edges (marking semantics)
                        logger.info('[SCAN] [GRAPH] Fix 61b experiment: kept %d DFG edges (KM_SAFE_NO_DELETE)', len(edges_to_delete))
                        edges_to_delete = []
                    if edges_to_delete:
                        # Fix 61b (observability, marking-vs-deleting input):
                        # record the semantic coordinates of every deleted
                        # edge BEFORE removal — sink-side node, its file/line,
                        # and the safe call it flowed into.  Dump on demand
                        # via KM_SAFE_EDGE_DUMP=<path>; counts always logged.
                        _dump_path = os.environ.get('KM_SAFE_EDGE_DUMP')
                        _detail = []
                        if _dump_path:
                            for _ei in edges_to_delete:
                                try:
                                    _e = graph.es[_ei]
                                    _sv, _tv = graph.vs[_e.source], graph.vs[_e.target]
                                    _detail.append({
                                        'edge': _ei, 'label': _e['label'],
                                        'src': {'vid': _e.source, 'name': _vattr(_sv, 'name', ''),
                                                'file': _vattr(_sv, 'file_path', ''), 'line': _vattr(_sv, 'lineno', 0)},
                                        'dst': {'vid': _e.target, 'name': _vattr(_tv, 'name', ''),
                                                'file': _vattr(_tv, 'file_path', ''), 'line': _vattr(_tv, 'lineno', 0)},
                                    })
                                except Exception:
                                    pass
                            try:
                                import json as _json
                                with open(_dump_path, 'a', encoding='utf-8') as _f:
                                    _json.dump(_detail, _f, ensure_ascii=False)
                                    _f.write('\n')
                            except Exception:
                                pass
                        graph.delete_edges(edges_to_delete)
                        logger.info('[SCAN] [GRAPH] Removed %d DFG edges from safe function calls', len(edges_to_delete))
            except Exception as e:
                analysis_warnings.add('dfg_cleanup')
                logger.warning('[SCAN] [GRAPH] Safe function DFG cleanup failed: %s', e)
        except Exception as e:
            analysis_warnings.add('taint_enrichment')
            logger.warning('[SCAN] [GRAPH] Taint enrichment failed: %s', e)


        # 对每种语言使用 GraphAnalyzer 扫描
        from core.graph.graph_analyzer import GraphAnalyzer
        from core.graph.graph_analyzer import _FORMAT_STRING_SANITIZERS, AnalysisResult
        from core.utils import parse_sink_names
        from Kunlun_M.const import VulnerabilityResult
        from utils.igraph_compat import _vattr

        def _get_rule_sink_names_list(rule):
            """Return raw SinkName list from a rule (for LEGACY oldscan path)."""
            raw = getattr(rule, 'vul_function', None)
            if not raw:
                return None
            if isinstance(raw, str) and raw.strip().startswith('['):
                try:
                    import ast as _ast
                    parsed = _ast.literal_eval(raw.strip())
                    if isinstance(parsed, list) and parsed:
                        return parse_sink_names('|'.join(str(x) for x in parsed))
                except Exception:
                    pass
            if isinstance(raw, list) and raw:
                return parse_sink_names('|'.join(str(x) for x in raw))
            return None


        def _sink_has_method_sink_rule(sink, rule_list):
            """True if any rule declares this sink's bare method name in
            method_sinks (receiver-agnostic, require_taint opt-in)."""
            _nm = (sink.get('name', '') or '').lower().replace("::", ".")
            if not _nm:
                return False
            _bare = _nm.rsplit(".", 1)[-1]
            for _r in rule_list:
                _rms = [str(_x).lower() for _x in (getattr(_r, 'method_sinks', None) or [])]
                if _bare in _rms:
                    return True
            return False

        def _sink_is_arg_only_taint(sink, rule_list):
            """Fix 178b (CVE-2026-133637, Apache Struts S2-081): True when EVERY
            rule whose qualified sink name ends in this call's bare method
            name declares ``arg_only_taint = True`` — the RECEIVER of the call
            is never the tainted party for that vulnerability, so the whole-node
            receiver fallback must not run for this sink.

            Live case: ``TextProvider.getText(key)`` (OGNL evaluation happens
            on the key / default-message text; the TextProvider handle is
            framework infrastructure).  On the FIXED tree the key is
            ``violation.getMessageTemplate()`` (inconclusive), the arg walk
            finds nothing, and the receiver fallback walks the fluent back-edge
            (dfg call→receiver emitted for ``validatorContext.addActionError(
            message)``) into an unresolved-call passthrough → "return of
            source-summary function 'resolveMessage'" → the fixed tree reported
            through a channel unrelated to the sink argument.  Opt-in per rule,
            default off: sinks no rule opts in for keep the legacy behavior."""
            _nm = (sink.get('name', '') or '').lower().replace("::", ".")
            if not _nm or "." not in _nm:
                return False
            _bare = _nm.rsplit(".", 1)[-1]
            _owners = []
            for _r in rule_list:
                for _vf in (getattr(_r, 'vul_function', None) or []):
                    _vfs = str(_vf).lower()
                    if "." in _vfs and _vfs.rsplit(".", 1)[-1] == _bare:
                        _owners.append(_r)
                        break
            if not _owners:
                return False
            return all(getattr(_r, 'arg_only_taint', False) is True for _r in _owners)

        for lang, lang_rule_list in lang_rules.items():
            # Rule-declared method-call sinks: short names that must match
            # ANY receiver (Path C in find_sinks).  Must run BEFORE the
            # GraphAnalyzer is constructed below so the set is complete
            # when find_sinks executes.  Library code like OAuth2
            # "session.fetch_token(token_url=...)" has no user-defined
            # function node for use-edge fullname resolution, so qualified
            # matching can never hit -- the rule author opts in by listing
            # the bare method name.
            for rule in lang_rule_list:
                try:
                    for _ms in (getattr(rule, 'method_sinks', None) or []):
                        if _ms:
                            _framework_method_sinks.add(str(_ms).lower())
                except Exception:
                    continue
            # Fix 71: PDO/mysqli generic DB execution methods.  These are the
            # framework-INDEPENDENT PHP database layer — ->query()/->exec()
            # execute raw SQL strings regardless of any framework detection,
            # so they must not depend on a wordpress/laravel tamper hit.
            # Rule-driven probe: only when a SQLi rule (1005/1006 family) is
            # in play, mirroring the Fix 70 sprintf sentinel gating.  PB taint
            # analysis on the SQL string arg filters safe call sites
            # (constant queries, prepared+bound usage).
            _sqli_rules_present = any(
                str(getattr(rule, 'svid', '')) in ('1005', '1006')
                for rule in lang_rule_list)
            # Fix 183 (CVE-2025-55343 Quipux): union in the detected
            # library tamper's DB_PROBE_METHODS (ADODB ADOConnection
            # Execute/GetAll/...), marker-gated so non-ADODB projects keep
            # the exact Fix 71 set (PDOStatement::execute never probes).
            _db_probe_methods = ({'query', 'exec'}
                                 | set(_framework_db_probe_methods.get(lang, set()))
                                 ) if (lang == 'php' and _sqli_rules_present) else set()
            try:
                analyzer = GraphAnalyzer(graph, language=lang, source_registry=_make_source_registry(lang),
                                         php_entry_file=php_entry_file,
                                         framework_method_sinks=_framework_method_sinks,
                                         db_probe_methods=_db_probe_methods,
                                         framework_static_sinks=_framework_static_sinks)
            except Exception:
                analysis_warnings.add('analyzer_init')
                logger.exception('[SCAN] %s 分析阶段异常（analyzer_init）', lang)
                continue

            # Fix 172 (CVE-2024-57521 RuoYi): MyBatis mapper ${} statements
            # nominate the mapper INTERFACE method as a CVI 6071 sink.  The
            # graph has the interface method node (GenTableMapper.createTable
            # + ordered parameter children) but nothing about the XML, so
            # `genTableMapper.createTable(sql)` -> <update>${sql}</update>
            # was never a sink.  Discovery is structural (expat over the
            # mapper XML); the names join the 6071 rule's vul_function so
            # find_sinks Path B (use-edge fullname, case-insensitive) and
            # the rule-attribution pass see them like any rule-declared
            # sink.  No MyBatis XML in the target => empty => zero effect.
            _mybatis_dollar = {}
            if lang == 'java' and target_directory:
                try:
                    from core.core_engine.java.mybatis_mapper import (
                        discover_mybatis_dollar_statements as _mb_discover,
                    )
                    _mybatis_dollar = _mb_discover(target_directory)
                except Exception as _mbe:
                    logger.debug('[SCAN] mybatis mapper discovery failed: {e}'.format(e=_mbe))
                    _mybatis_dollar = {}
                if _mybatis_dollar:
                    # Sink names are receiver-qualified by the CALL SITE
                    # (``genTableMapper.createTable`` — receiver variable,
                    # lowercased by the scanner) while discovery keys the
                    # FQ ``namespace.id``; index the simple
                    # ``<SimpleClass>.<id>`` form too so the gate can fire.
                    _mybatis_simple = {
                        str(_i['simple']).lower(): _i for _i in _mybatis_dollar.values()}
                    for rule in lang_rule_list:
                        if str(getattr(rule, 'svid', '')) != '6071':
                            continue
                        _vf = [str(_x) for _x in (getattr(rule, 'vul_function', None) or [])]
                        for _info in _mybatis_dollar.values():
                            if _info['simple'] not in _vf:
                                _vf.append(_info['simple'])
                        rule.vul_function = _vf
                    logger.info('[SCAN] [GRAPH] MyBatis ${} statements: %d mapper methods nominated (CVI 6071): %s',
                                len(_mybatis_dollar),
                                ', '.join(i['simple'] for i in _mybatis_dollar.values()))

            # 收集该语言所有规则的 sink 函数名
            all_sink_names = []
            for rule in lang_rule_list:
                try:
                    for name_str in _get_rule_sink_names(rule):
                        all_sink_names.append(name_str)
                except Exception:
                    pass

            if not all_sink_names:
                continue

            all_sink_names = list(set(all_sink_names))  # 70j reverted: sorted() itself flipped azuracast
            # Fix 70: SQLi rules request the sprintf sentinel probe.  The
            # regex-mode SQLi rules (1005/1006) match DB API names only;
            # the sprintf SQL-template shape (Craft CMS CVE-2026-115934)
            # is detected by find_sinks Path E, which fires on the
            # 'sprintf' probe name and self-filters by template content.
            if lang == 'php':
                _sql_rule_ids = set()
                for rule in lang_rule_list:
                    _rid = getattr(rule, 'svid', None)
                    if _rid is not None:
                        _sql_rule_ids.add(str(_rid))
                # Fix 70h: the sprintf-SQL sentinel does NOT join the shared
                # sink loop — sink-set membership changed loop ordering and
                # flipped unrelated echo-sink verdicts (azuracast anchor).
                # Path E runs as a separate pass on a separate analyzer
                # (see _sprintf_sql pass below), fully isolated.
                _sprintf_sql_probe = bool(_sql_rule_ids & {'1005', '1006'})
                # Fix 114b: URL-attribute escape sentinel — fires only when
                # an XSS-family rule (1000 / 10002) is present.  Same Fix 70k
                # doctrine: separate pass, separate analyzer, post-loop.
                _url_attr_probe = bool(_sql_rule_ids & {'1000', '10002'})
            _sprintf_sql_probe = locals().get('_sprintf_sql_probe', False)
            _url_attr_probe = locals().get('_url_attr_probe', False)
            logger.info('[SCAN] [GRAPH] Looking for %d sink patterns in %s', len(all_sink_names), lang)
            try:
                sinks = analyzer.find_sinks(sink_names=all_sink_names)
            except Exception:
                analysis_warnings.add('analysis_start')
                logger.exception('[SCAN] %s 分析阶段异常（analysis_start）', lang)
                continue
            # Fix 70i: sprintf-SQL sentinel pass, isolated analyzer (no
            # shared decision cache with the main loop; ordering can never
            # influence other sinks).  Fires only when SQLi rules exist.
            _sprintf_extra = []
            _probe_an = None
            if lang == 'php' and _sprintf_sql_probe:
                # Fix 70p: the sentinel analyzer carries NO framework
                # method sinks — Path C short-name matching on it turned
                # CodeIgniter dynamic callbacks ($this->CI->$rule($postdata,
                # $param)) into wp-sink-name hits and leaked FP findings
                # through the sentinel sub-pass (Form_validation:526/567).
                _probe_an = GraphAnalyzer(graph, language=lang,
                                          source_registry=_make_source_registry(lang),
                                          framework_method_sinks=set())
                # Fix 70m: discovery deferred to AFTER the main loop — a
                # pre-loop find_sinks on this second analyzer flipped anchor
                # verdicts through some residual graph/cache state coupling;
                # post-loop there is no window left to influence.
                pass
            # Sentinel sinks join the loop AFTER the main find_sinks result;
            # the isolated probe analyzer already produced their taint
            # context, and the loop body only reads sink fields (name/vid/
            # arg_vids/rule_hint) plus the MAIN analyzer for PB — for the
            # sentinel rows we override that below via _probe_an handoff.
            # Fix 70k: sentinel sinks do NOT join the shared loop at all.
            # Even with isolated PB, sharing the loop body let their presence
            # flip same-file echo verdicts (azuracast +6/-2 deterministically).
            # They are fully processed by the isolated sentinel sub-pass below.
            # (kept as no-op: _sprintf_extra consumed by the sub-pass)
            logger.info('[SCAN] [GRAPH] Found %d potential sinks in %s', len(sinks), lang)

            _sink_seen = 0
            for sink in sinks:
                _sink_seen += 1
                if os.environ.get("KM_DBG_SINKS"):
                    _kdv = sink.get('vid')
                    try:
                        _kfp = _vattr(graph.vs[_kdv], 'file_path', '')
                        _kln = _vattr(graph.vs[_kdv], 'lineno', '')
                    except Exception:
                        _kfp = _kln = '?'
                    print(f"[KDS] sink#{_sink_seen} name={sink.get('name')!r} "
                          f"vid={_kdv} type={sink.get('type')} "
                          f"hint={sink.get('rule_hint')} loc={_kfp}:{_kln}")
                # Fix 129 (CVE-2026-111217): per-sink PB work budget reset —
                # see GraphAnalyzer._PB_WORK_BUDGET.  The probe analyzer
                # (sentinel/CVI probes) gets the same reset when present.
                _pb_prev = getattr(analyzer, "_pb_work_count", 0)
                # 重置前保留上一轮触发事实，最后一轮在释放前读取。
                budget_tripped |= getattr(analyzer, '_pb_budget_tripped', False) is True
                analyzer._pb_work_count = 0
                analyzer._pb_budget_tripped = False
                if _sink_seen % 250 == 1:
                    # Fix 88-obs: taint-loop memory telemetry — RSS+VmSwap
                    # sampled every 250 sinks. The OpenEMR 1.6M-node corpus
                    # OOMed the host at 7.6GB during this loop (task 5834);
                    # RSS-only gauges go blind once the kernel swaps the
                    # process out, so both counters are logged.
                    # Fix 129: pb=<last sink's parameters_back invocations>
                    # exposes pathological sinks without per-sink logging.
                    try:
                        _vm = {}
                        with open('/proc/self/status') as _sf:
                            for _sl in _sf:
                                if _sl.startswith(('VmRSS:', 'VmSwap:')):
                                    _k, _v = _sl.split(':')
                                    _vm[_k] = int(_v.split()[0]) // 1024
                        logger.info('[SCAN] [GRAPH] sink-loop mem %d/%d rss=%dMB swap=%dMB pb=%d',
                                    _sink_seen, len(sinks),
                                    _vm.get('VmRSS', -1), _vm.get('VmSwap', -1),
                                    _pb_prev)
                    except Exception:
                        pass
                try:
                    _sn = sink.get('name', '')
                    # ════════ sink-loop segment 1/6: ADMISSION ════════
                    # (call-type check · Fix 25 dead-code · Fix 30 framework
                    #  entries · closure refs · callable-only table · arg_vids)
                    # Skip sinks that are not actual call nodes
                    # (e.g. identifier nodes that leaked into results)
                    _stype = sink.get('type', '')
                    if _stype and _stype not in ('call', 'method_call', 'static_call', 'new'):
                        # Fix 49e: DOM property-assignment sinks (Vue v-html
                        # synthesized as __vue_vhtml__.innerHTML = expr; raw
                        # element.innerHTML = expr) are type='assign', not
                        # calls.  Allow the HTML-injection property names.
                        _sn_tail = str(_sn).rsplit('.', 1)[-1].lower()
                        # Fix 50: React JSX 属性 sink(dangerouslySetInnerHTML
                        # ={{__html: expr}})由 find_sinks Round 2b 产出,
                        # type='jsx_attribute'。语义等价 innerHTML 赋值。
                        # Fix 73: PHP include/require 语言构造 sink（find_sinks
                        # Round 3 产出的 import 节点，type 即关键字本身）。
                        # CVE-2026-71550 SuiteCRM: require_once 拼接路径包含
                        # 被此门静默吞掉（sink 找到了但 type 不在白名单）。
                        if not ((_stype == 'assign' and _sn_tail in (
                                'innerhtml', 'outerhtml', 'insertadjacenthtml'))
                                or (_stype == 'jsx_attribute' and _sn_tail == 'dangerouslysetinnerhtml')
                                or _stype in ('include', 'require',
                                              'include_once', 'require_once')):
                            continue
                    # Fix 25: sinks inside a never-called function are dead
                    # code — the function body only executes if something
                    # invokes it, and the call graph says nothing does.
                    # Previously this check ran only for no-arg sinks, so
                    # taintable-arg sinks (curl_setopt, file_put_contents...)
                    # inside dead helper functions were still reported with
                    # the function parameters as hypothetical sources.
                    # Fix 30: PHP-only.  Container-managed entry methods in
                    # other languages legitimately have no call-graph
                    # in-edges: Java servlet doGet()/doPost() are invoked
                    # by the servlet container, JS express route callbacks
                    # by the framework — skipping them as "dead" broke
                    # every non-PHP case (cmd_inject.java CVI-6003,
                    # cmd_inject_node.js CVI-3100).  PHP has no container
                    # entry methods (each request enters a top-level
                    # script), so the helper-function heuristic is sound
                    # only there.
                    if lang == "php":
                        _dead_func_vid = None
                        for _doe in analyzer.graph.es.select(
                                _target=sink.get('vid'), label="own"):
                            if _vattr(analyzer.graph.vs[_doe.source],
                                      "label") == "function":
                                _dead_func_vid = _doe.source
                                break
                        # Fix 42d: class METHODS are exempt from the dead-code
                        # skip.  PHP dispatches methods through strings and
                        # framework routing far more often than direct calls:
                        # WP REST registers callbacks as [$this, "method"],
                        # call_user_func([$obj, "name"]), magic __call, trait
                        # composition... none of which produce cg in-edges.
                        # Treating such methods as dead code suppressed real
                        # sinks (CVE-2026-110895: ApbdWpsAPI_Ticket::
                        # notifications() reaches ORDER BY injection via REST
                        # dispatch invisible to the call graph).  Global
                        # functions (fullname without '.') keep the strict
                        # check — they are only reachable via direct calls.
                        # Fix 59: CLOSURES passed as values are exempt too —
                        # they are framework dispatch entries, the PHP analog
                        # of Java servlet doGet (Fix 30).  A route closure
                        # `$app->get('/x', function(){...})` is referenced by
                        # the call node (ast in-edge from `operator get`) and
                        # invoked by the router at request time — the absence
                        # of a cg in-edge is the NORM for closures, not a
                        # death signal.  Verified blind before this fix: a
                        # `system($_GET['cmd'])` inside a Slim route closure
                        # produced 0 findings (AzuraCast follow-up: 177
                        # uncalled closures, 35 in api_station.php alone).
                        _fn_type_attr = (_dead_func_vid and _vattr(
                            analyzer.graph.vs[_dead_func_vid], "type", "")) or ""
                        _is_closure = (_fn_type_attr == "lambda"
                                       or "<Closure>" in ((_dead_func_vid and _vattr(
                                           analyzer.graph.vs[_dead_func_vid], "name", "")) or ""))
                        _closure_referenced = _is_closure and any(
                            True for _ in analyzer.graph.es.select(
                                _target=_dead_func_vid, label="ast"))
                        if _closure_referenced:
                            pass  # closure passed as a value → framework entry
                        else:
                            _fn_fullname = (_dead_func_vid and _vattr(
                                analyzer.graph.vs[_dead_func_vid],
                                "fullname", "")) or ""
                            _fn_type = (_dead_func_vid and _vattr(
                                analyzer.graph.vs[_dead_func_vid],
                                "type", "")) or ""
                            _is_class_method = ("." in _fn_fullname
                                                or "::" in _fn_fullname
                                                or _fn_type == "method")
                            if (_dead_func_vid is not None and not _is_class_method
                                    and not any(
                                        True for _ in analyzer.graph.es.select(
                                            _target=_dead_func_vid, label="cg"))):
                                # Fix 58b (observability): count dead-code skips
                                # per scan — quantifies how much the gate removes
                                # (input for the opt-in/marking decision) without
                                # changing behavior.
                                _DEAD_CODE_SKIP_COUNTS[0] += 1
                                logger.debug(
                                    "sink '%s' skipped: owning function vid=%d "
                                    "has no callers (dead code)",
                                    _sn, _dead_func_vid)
                                continue
                    # 对 sink 的每个参数做污点回溯（去重 + 跳过 function/callee 节点）
                    # Fix 73b/73c: PHP include/require 语言构造 sink 的起源闸——
                    # 只报直连请求源（superglobal/framework source）的链；
                    # 入口参数中介（库工厂形态）与 unresolved-call passthrough
                    # 幻影链（osticket pear/Mail.php:79、class.plugin.php:289，
                    # 单文件隔离扫描 0 检出实证）一律降级 unconfirmed。
                    _is_import_sink = (lang == 'php' and _stype in (
                        'include', 'require', 'include_once', 'require_once'))

                    def _import_gate(r_):
                        if not _is_import_sink:
                            return False
                        _rr = str(getattr(r_, 'reason', '')).lower()
                        if not ('superglobal' in _rr or 'framework source' in _rr):
                            return True   # no request-origin claim → downgrade
                        # Fix 73c path-evidence check: reason strings alone can
                        # claim a superglobal that the walk never touches.
                        # Phantom form A (offline): path holds NO request node
                        # at all (Mail.php:79 → $driver/strtolower, reason
                        # still says $_POST).  Phantom form B (live scan):
                        # path is a single ORPHAN $_POST node in an unrelated
                        # file (ajax.users.php:199) with no connecting hops.
                        # Real chains (scp/settings.php:56) walk ≥2 hops AND
                        # pass through an actual $_ request-source node.
                        _pv_list = list(getattr(r_, 'path', None) or [])
                        if len(_pv_list) < 2:
                            return True
                        # cheap prefix scan across the whole path
                        for _pv in _pv_list:
                            if str(_vattr(graph.vs[_pv], 'name', '') or '').strip().startswith('$_'):
                                return False
                        # engine-native source check on the TERMINAL node only
                        # (the walk ends at the source side; mid-path nodes are
                        # never the origin claim, and the member-chain walk is
                        # too costly to run per node on large graphs)
                        try:
                            _tv = _pv_list[-1]
                            _tn = str(_vattr(graph.vs[_tv], 'name', '') or '').strip()
                            if analyzer._is_source_variable(_tn):
                                return False
                            if analyzer._is_source_via_member_chain(_tv, _tn):
                                return False
                        except Exception:
                            pass
                        return True

                    def _db_probe_request_origin(r_):
                        """Fix 149d (CVE-2026-63214): Fix 71's generic-DB-probe
                        origin gate keyed on the literal word "superglobal"
                        appearing in the PB reason -- a reason-STRING test on
                        an engine-authored origin claim.  Legitimate request
                        origins phrased differently got demoted to
                        unconfirmed and the row silently dropped: 149b's
                        framework RPC entry parameters (legacy REST dispatch
                        carries $_REQUEST['rest_data'] into every public
                        service method) say "framework RPC entry parameter",
                        and the demotion left result=None all the way into
                        the chain-builder (scanner 'NoneType' has no
                        attribute 'path' -- row lost, not just misreported).
                        Semantic form: pass when the verdict's own
                        chain/path carries request-origin EVIDENCE -- a
                        superglobal-named node, an engine-native source
                        variable, or an RPC entry-method parameter node --
                        or the reason still says superglobal (legacy
                        wording preserved)."""
                        _rr = str(getattr(r_, "reason", "")).lower()
                        if "superglobal" in _rr:
                            return True
                        # Fix 169e (CVE-2024-44065): a framework request-source
                        # accessor verdict ($this->input->post() → 'input.post')
                        # is engine-authored request-origin evidence, same as
                        # the RPC/soap entry-parameter forms below.  Its chain
                        # step says so; the path node itself is the CALL
                        # operator, so the name tests below cannot see it.
                        for _c in (getattr(r_, "chain", None) or []):
                            try:
                                if (isinstance(_c, dict)
                                        and str(_c.get("step", "")).startswith(
                                            "framework_source")):
                                    return True
                            except Exception:
                                pass
                        _cand = []
                        _chn = getattr(r_, "chain", None) or []
                        for _c in _chn:
                            try:
                                if isinstance(_c, dict) and _c.get("vid") is not None:
                                    _cand.append(_c["vid"])
                            except Exception:
                                pass
                        _cand.extend(list(getattr(r_, "path", None) or [])[-4:])
                        for _pvid in _cand:
                            try:
                                _nv = graph.vs[_pvid]
                            except Exception:
                                continue
                            _nm = str(_vattr(_nv, "name", "") or "").strip()
                            if _nm.startswith("$_"):
                                return True
                            try:
                                if _nm and analyzer._is_source_variable(_nm):
                                    return True
                            except Exception:
                                pass
                            try:
                                if analyzer._is_rpc_entry_method_param(_pvid):
                                    return True
                            except Exception:
                                pass
                            try:
                                # Fix 152 (CVE-2026-97377): nusoap-registered
                                # function params are request origin too.
                                if analyzer._soap_registered_function_param(_pvid):
                                    return True
                            except Exception:
                                pass
                        return False

                    arg_vids = list(dict.fromkeys(sink.get('arg_vids', [])))
                    any_arg_repaired = False
                    # call_user_func / call_user_func_array: RCE 风险仅存在于
                    # 第一个参数（callable）可控的情况。数据参数即使可控也
                    # 不构成 RCE——危险的是攻击者能控制调用哪个函数。
                    _CALLABLE_ONLY_SINK = {
                        "call_user_func", "call_user_func_array",
                        "array_map", "array_filter", "array_walk",
                        "array_reduce", "array_walk_recursive",
                        "usort", "uasort", "uksort",
                    }
                    sink_name_lower = sink.get("name", "").lower()
                    # Fix 70d: sentinel sinks (sprintf-SQL Path E) carry a
                    # rule_hint svid — bind directly to that rule instead
                    # of name matching (no rule lists 'sprintf').
                    _hint_rule = None
                    if sink.get("rule_hint"):
                        for _r in lang_rule_list:
                            if str(getattr(_r, 'svid', '')) == str(sink.get("rule_hint")):
                                _hint_rule = _r
                                break
                    callable_only = sink_name_lower in _CALLABLE_ONLY_SINK
                    # Fix 172 (CVE-2024-57521 RuoYi): MyBatis ${} gate — only
                    # the parameters the mapper statement interpolates are
                    # the SQL surface; the other arguments are #{} binds.
                    # The CVI 6071 main() veto (arg0 const) then sees the
                    # ${} argument first, like every apply()/last() sink.
                    # Sink names are receiver-qualified by the call site
                    # (``genTableMapper.createTable`` → lowercased), which is
                    # the ``<SimpleClass>.<id>`` index; the fully-qualified
                    # ``namespace.id`` keys are kept as a fallback for
                    # FQ-qualified call sites.
                    _mb_info = (_mybatis_simple.get(sink_name_lower)
                                or _mybatis_dollar.get(sink_name_lower)) if _mybatis_dollar else None
                    if _mb_info is not None:
                        _mb_pos = _mybatis_dollar_arg_positions(
                            graph, sink.get('vid'), _mb_info,
                            len(arg_vids), target_directory)
                        if _mb_pos is not None:
                            arg_vids = [_av for _i, _av in enumerate(arg_vids)
                                        if _i in _mb_pos]
                    # Format-string functions: only the format string argument
                    # is dangerous if user-controlled (format string vulnerability).
                    # Value arguments (%s expansion) are NOT dangerous regardless
                    # of controllability.
                    #   printf(fmt, ...)       → arg 0 is format string
                    #   fprintf(fp, fmt, ...)  → arg 1 is format string
                    #   sprintf(dst, fmt, ...) → arg 1 is format string
                    #   snprintf(dst, sz, fmt, ...) → arg 2 is format string
                    # ════════ sink-loop segment 2/6: ARG-ROLE CONFIG ════════
                    # (fmt-only / path-only dangerous-arg indexes — tables
                    #  hoisted to module level in Fix 63d)
                    _fmt_tbl = _FMT_SINK_FMT_INDEX
                    if str(lang).lower() in ('php', 'javascript', 'typescript'):
                        _fmt_tbl = {**_FMT_SINK_FMT_INDEX, **_FMT_SINK_FMT_INDEX_PHPJS}
                    fmt_only_idx = _match_sink_arg_index(
                        _fmt_tbl, sink_name_lower)

                    # Path-only sinks: only the path argument is dangerous for
                    # Path Traversal (CVI-1017). The content/data argument is
                    # user input but does not control WHERE the file is written.
                    #   file_put_contents(path, data)  → arg 0 is path
                    path_only_idx = _match_sink_arg_index(
                        _PATH_SINK_INDEX, sink_name_lower)
                    # Fix 106: SQL wrapper family — only the query-text arg
                    # is the injection surface (bound-parameter arrays are
                    # not interpolable).
                    query_only_idx = _match_sink_arg_index(
                        _SQL_QUERY_TEXT_SINK_INDEX, sink_name_lower)
                    # Fix 169f (CVE-2024-44065): framework-declared bound-
                    # parameter args (CI db->query($sql, $binds) arg1).
                    _bind_skip_idxs = _match_bind_arg_skip(
                        _framework_bind_arg_skip, sink_name_lower)
                    # Fix 167e (CVE-2026-32871 FastMCP): URL-position sinks —
                    # only the URL argument is the SSRF/path-traversal
                    # surface.  params/headers/json/content kwargs are
                    # percent-encoded into the query/body by the client
                    # itself (httpx by construction), so a tainted
                    # non-URL arg must NOT fire the sink: FastMCP's fixed
                    # 3.2.0 tree kept reporting httpx.Request through the
                    # decode-hijacked ``content`` kwarg (graph forensics
                    # task 8518: dfg edge decode@pagination.py:28 ->
                    # content@director.py:95, bare-name method hijack) even
                    # though quote() had neutralized the URL.  kw-form
                    # rescue: an arg explicitly bound to the ``url``
                    # keyword is always the URL surface regardless of
                    # enumeration position.
                    url_only_idx = _match_sink_arg_index(
                        _URL_SINK_INDEX, sink_name_lower)
                    _url_kw_vids = set()
                    if url_only_idx >= 0:
                        try:
                            for _ue167e in graph.es.select(
                                    _source=sink.get('vid'), label='ast'):
                                if (_vattr(_ue167e, 'role', '') == 'arg'
                                        and _vattr(_ue167e, 'keyword', '') == 'url'):
                                    _url_kw_vids.add(_ue167e.target)
                        except Exception:
                            _url_kw_vids = set()
                    # Fix 113: is this sink call INSIDE a SQL wrapper function?
                    # (delegation bodies — safety is decided at each caller,
                    # which is itself a registered sink line)
                    _ql_in_wrapper = False
                    if query_only_idx >= 0:
                        _ow113 = sink.get('vid')
                        for _ in range(24):
                            _ins113 = None
                            for _e113 in graph.es.select(_target=_ow113, label="own"):
                                _ins113 = _e113.source
                                break
                            if _ins113 is None:
                                break
                            _ow113 = _ins113
                            if _vattr(graph.vs[_ow113], "label") in ("function", "method"):
                                _fn113 = str(_vattr(graph.vs[_ow113], "name", "")).lower()
                                _ql_in_wrapper = (_fn113.rsplit("::", 1)[-1]
                                                  in _SQL_WRAPPER_FUNC_NAMES)
                                break
                    found_controllable = False
                    found_unconfirmed = False
                    result = None
                    unconfirmed_result = None
                    selected_pending = False
                    # ════════ sink-loop segment 3/6: ARG BACKTRACE ════════
                    # (repair context · receiver resolution · per-arg
                    #  parameters_back — the 500-line hot semantic core;
                    #  see also graph_analyzer.parameters_back)

                    # Fix 48j: per-svid repair context for the GRAPH path.
                    # Resolve the sink name against lang_rule_list right
                    # here (the AST-path matched_rules variable doesn't
                    # exist in this loop).  Exactly one candidate svid →
                    # taint analysis runs under that svid so registry
                    # bindings decide repair semantics (strip_tags no
                    # longer kills SQLi).  Multiple/no candidates keep
                    # svid-blind legacy behavior.
                    _g_sink_svids = set()
                    try:
                        _sn_bare_g = sink_name_lower.replace("::", ".").rsplit(".", 1)[-1]
                        for _gr in lang_rule_list:
                            # Fix 187 (CVE-2026-111223): the config-injection
                            # rule nominates the SAME sinks as CVI_1017
                            # (file_put_contents/fwrite/fputs).  It must not
                            # join the per-svid candidate set: a second
                            # nominator flips _active_svid to None
                            # (candidate mode = svid-blind taint walk with
                            # ADDITIVE repairs), which silently downgraded
                            # two baseline path-traversal chains
                            # (pfSense certs.inc:2650, config.lib.inc:249 —
                            # 1017 rows present in the baseline arm, absent
                            # in the Fix-184 arm with no 6087 replacement).
                            # The rule still wins at rule-match time.
                            if getattr(_gr, 'config_injection', False) is True:
                                continue
                            _gms = [str(_x).lower() for _x in (getattr(_gr, 'method_sinks', None) or [])]
                            if _gms and _sn_bare_g in _gms:
                                _g_sink_svids.add(_gr.svid)
                                continue
                            for _gn in _get_rule_sink_names(_gr):
                                _gn_l = str(_gn).lower()
                                if (_gn_l == sink_name_lower
                                        or _gn_l.endswith("." + _sn_bare_g)
                                        or _gn_l == _sn_bare_g):
                                    _g_sink_svids.add(_gr.svid)
                                    break
                    except Exception:
                        pass
                    _active_svid = next(iter(_g_sink_svids)) if len(_g_sink_svids) == 1 else None
                    # Fix 169b2 (CVE-2024-44065): hand the whole candidate set
                    # to the analyzer — PHP echo/print are claimed by CVI_1000
                    # AND the legacy CVI_10002, so _active_svid was None for
                    # every PHP echo sink and the per-svid registry (Fix 69
                    # sanitize_text_field / Fix 169b xss_clean bindings) was
                    # never consulted at the most common XSS sink.  The
                    # registry only ADDS repairs in candidate mode (see
                    # GraphAnalyzer._registry_safe_for_sink).
                    analyzer._set_sink_svid(
                        _active_svid,
                        _g_sink_svids if len(_g_sink_svids) > 1 else None)
                    # Fix 187 (CVE-2026-111223): PHP file-write sink whose
                    # target is a daemon/system config file -> the CONTENT
                    # arg (index 1) is the injection surface (CWE-74) and the
                    # hit binds to the config-injection rule (attribute
                    # ``config_injection``).  file_put_contents: predicate on
                    # the path arg; fwrite/fputs: on the fopen() that defined
                    # the handle (no path at the sink).
                    _cfg_content_idx = -1
                    _cfg_content_hit = False
                    # Fix 187b (CVE-2026-111219): fwrite/fputs handle form —
                    # arg0 is the file HANDLE, not a path; its PB passthrough
                    # through the fopen() path is a heuristic that must not
                    # pre-empt the content-arg check (see the deferral below).
                    # Fix 221: Fix 218 后 fwrite/fputs 在 _PATH_SINK_INDEX 有了
                    # arg0 条目（path_only_idx == 0），原 `path_only_idx < 0`
                    # 守卫把 187b 绑定整条分支变成死码——6087 句柄形态检出被
                    # 意外杀死。绑定判据只依赖句柄目标，与 path_only_idx 无关，
                    # 守卫删除。
                    _cfg_handle_form = False
                    if (lang == 'php' and len(arg_vids) >= 2
                            and sink_name_lower == 'file_put_contents'
                            and path_only_idx == 0
                            and analyzer._php_daemon_config_target_in_subtree(arg_vids[0])):
                        _cfg_content_idx = 1
                    elif (lang == 'php' and len(arg_vids) >= 2
                            and sink_name_lower in ('fwrite', 'fputs')
                            and analyzer._php_write_handle_daemon_config(arg_vids[0])):
                        _cfg_content_idx = 1
                        _cfg_handle_form = True
                    # 模板上下文和输出流不参与模板文本的污点判断。
                    template_idx = _template_arg_index(
                        lang, _active_svid, sink_name_lower, len(arg_vids))
                    if template_idx is not None:
                        # 无参数节点时引擎会补入数据流前驱，前驱序号不代表实参位置。
                        ast_args = [e.target for e in analyzer._edge_out(sink['vid'], 'ast')
                                    if _vattr(e, 'role', '') == 'arg']
                        if ast_args != arg_vids:
                            template_idx = None
                    for i, arg_vid in enumerate(arg_vids):
                        if template_idx is not None and i != template_idx:
                            continue
                        if (i == 2 and lang == 'php' and sink_name_lower == 'curl_setopt'
                                and _curl_payload_option(graph, sink['vid'], arg_vids, _active_svid)):
                            continue
                        # Fix 23: curl_setopt(CURLOPT_URL, $url) — when the
                        # owning call is identified and the URL's defining
                        # concat has a literal scheme://host leftmost leaf,
                        # taint can only reach the query component; skip the
                        # SSRF verdict for this argument.
                        if (sink_name_lower == "curl_setopt" and i == 2
                                and analyzer._fixed_host_url_guard(
                                    sink.get('vid'))):
                            any_arg_repaired = True
                            continue
                        # Fix 23-ext: header('Location: scheme://host...')
                        # with the host pinned inside the same literal is
                        # not an open redirect (only query/path tainted).
                        if (sink_name_lower == "header" and i == 0
                                and analyzer._fixed_host_location_guard(
                                    sink.get('vid'))):
                            any_arg_repaired = True
                            continue
                        # Format-string sinks: only check the format string argument.
                        # Value arguments (printf %s values) are not dangerous.
                        # Fix 70c exception: PHP sprintf with a CONSTANT SQL-ish
                        # template ("= '%s'", MATCH...AGAINST('%s'...)) is the
                        # SQL literal-concat shape (Craft CVE-2026-115934) — the
                        # VALUE args are the injection carriers, so they must be
                        # checked even though this is a "format sink".
                        if fmt_only_idx >= 0 and i != fmt_only_idx:
                            if not (lang == 'php' and sink_name_lower == 'sprintf'
                                    and analyzer._sprintf_sql_template_guard(
                                        sink.get('vid'))):
                                continue
                        # Path-only sinks (file_put_contents): only check the
                        # path argument. Content data does not cause Path Traversal.
                        # Fix 77: EXCEPTION — when the path side is a literal
                        # PHP file (const leaf ending .php, possibly inside a
                        # concat like dirname(...).'/lib/userdata.inc.php'),
                        # attacker-controlled CONTENT is code/config injection
                        # into an executable file (CVE-2026-41229: froxlor
                        # writes API params into lib/userdata.inc.php). The
                        # content arg must be traced in that case.
                        if (path_only_idx >= 0 and i != path_only_idx
                                and not (lang == 'php'
                                         and sink_name_lower in ('file_put_contents',
                                                                 # Fix 221: 句柄形态
                                                                 # （fwrite/fputs）内容参
                                                 # 同样要放行给 _cfg_content_idx
                                                 # 绑定（Fix 187b），否则 6087
                                                 # 提名链死在本闸。
                                                                 'fwrite', 'fputs')
                                         and i == 1
                                         and path_only_idx < len(arg_vids)
                                         and (analyzer._php_exec_target_in_subtree(
                                                  arg_vids[path_only_idx])
                                              # Fix 187: daemon config target —
                                              # content is the CWE-74 surface.
                                              or _cfg_content_idx == 1))):
                            continue
                        # Fix 106 (CVE-2026-126482): OpenEMR SQL wrapper
                        # family — only the query-text arg can inject; the
                        # array arg is the bound-parameter list (SLEOB:259
                        # FP: const query, all values bound with ?).
                        if query_only_idx >= 0 and i != query_only_idx:
                            if os.environ.get("KM_DBG_QO"):
                                print(f"[qo-skip] {sink_name_lower} i={i} qoi={query_only_idx} vid={sink.get('vid')}")
                            continue
                        # Fix 169f (CVE-2024-44065): a bound-parameter arg declared
                        # by the sink's framework tamper is escaped by the driver
                        # before the statement is assembled — not an injection
                        # surface.  Unlike query_only (Fix 106, query-text-table
                        # sinks) this does not touch receiver tracing or wrapper
                        # demotion: only the declared positions are skipped.
                        if i in _bind_skip_idxs:
                            continue
                        # Fix 167e (CVE-2026-32871 FastMCP): URL-position
                        # gate — walk only the URL arg of httpx.* sinks
                        # (params/headers/json/content are client-encoded,
                        # not the SSRF surface).  The kw-form rescue set
                        # keeps any arg explicitly bound to the ``url``
                        # keyword walkable regardless of its enumeration
                        # position.
                        if (url_only_idx >= 0 and i != url_only_idx
                                and arg_vid not in _url_kw_vids):
                            continue
                        if os.environ.get("KM_DBG_QO"):
                            print(f"[qo-run] {sink_name_lower} i={i} qoi={query_only_idx} vid={sink.get('vid')}")
                        arg_label = _vattr(graph.vs[arg_vid], 'label', '')
                        if arg_label == 'function':
                            continue
                        # call_user_func/call_user_func_array: 只检查 callable 参数（第一个）
                        # 数据参数（第二个及以后）不构成 RCE 风险
                        if callable_only and i > 0:
                            continue
                        # If arg is an operator (e.g. new InputSource(...)),
                        # recursively trace sub-args for controllable data
                        if arg_label == 'operator':
                            # Fix 191c (CVE-2025-67325): the path argument of a
                            # php path-only (upload-destination) sink may be an
                            # operator (``$dir . $name`` with $name =
                            # $_FILES['f']['name']) — every parameters_back on
                            # its sub-args runs under the upload-dst context so
                            # the client filename is a source there (and only
                            # there).
                            _up191_op = (path_only_idx >= 0 and i == path_only_idx
                                         and lang == 'php')

                            def _pb191(_v):
                                if _up191_op:
                                    analyzer._upload_dst_arg_depth += 1
                                try:
                                    return analyzer.parameters_back(_v)
                                finally:
                                    if _up191_op:
                                        analyzer._upload_dst_arg_depth -= 1

                            def _deep_trace_args(op_vid, depth=0, max_depth=3):
                                """Recursively trace operator sub-args for controllable data."""
                                if depth >= max_depth:
                                    return None, None
                                # Fix 47: a flat chain of binary_op '.' (SQL
                                # concat) is a linear sequence, not nested
                                # structure — depth exists to cap exponential
                                # call nesting.  String-concat operators do
                                # not consume depth budget.
                                _is_concat_op = (
                                    _vattr(graph.vs[op_vid], "type", "") == "binary_op"
                                    and _vattr(graph.vs[op_vid], "name", "") == ".")
                                # Fix 49f-v2: for a JS/TS member-chain
                                # operator (name is a dotted path like
                                # 'settings.dataset.name'), the chain's base
                                # identifier is the data origin.  Consume the
                                # enrich_taint file-scoped source annotation
                                # (Vue props / axios bindings) BEFORE anything
                                # else — ast leaf operands (the property
                                # identifier 'name') never carry it.
                                _opn49 = str(_vattr(graph.vs[op_vid], "name", ""))
                                if "." in _opn49:
                                    _mc49 = op_vid
                                    for _ in range(10):
                                        _mins49 = [
                                            e for e in graph.es.select(
                                                _target=_mc49, label="member")
                                        ]
                                        if not _mins49:
                                            break
                                        _mc49 = _mins49[0].source
                                        _mv49 = graph.vs[_mc49]
                                        if _vattr(_mv49, "label", "") == "identifier":
                                            _bn49 = _vattr(_mv49, "name", "")
                                            _bt49 = _vattr(_mv49, "taint_type", "")
                                            if _bn49 and _bt49 == "source":
                                                from core.graph.graph_analyzer import AnalysisResult as _AR
                                                return _AR(
                                                    code=1,
                                                    reason=f"annotated source variable '{_bn49}' (member-chain base, file-scoped)",
                                                    chain=[{"step": "annotated_source",
                                                            "vid": _mc49, "name": _bn49,
                                                            "code": 1}],
                                                    path=[op_vid, _mc49]), None
                                            break
                                # Check if this operator is a repair function —
                                # if so, its output is safe, return repaired.
                                _callee = analyzer._resolve_callee_name(op_vid)
                                if _callee and analyzer._is_repair_function(_callee):
                                    from core.graph.graph_analyzer import AnalysisResult as _AR
                                    return _AR(
                                        code=2, reason=f"nested repair '{_callee}'",
                                        chain=[{"step": "repair", "vid": op_vid,
                                                "name": _callee, "code": 2}],
                                        path=[op_vid]), None
                                # Check knowledge_bridge taint_type="safe" annotation.
                                # Catches framework sanitizers (e.g. WordPress esc_attr,
                                # esc_html) that builtin_knowledge marks safe=True
                                # but are not in the hardcoded _REPAIR_FUNCTIONS set.
                                if _vattr(graph.vs[op_vid], "taint_type", "") == "safe":
                                    # Fix 48k: enrich-time safe marks are
                                    # svid-blind; the per-svid registry veto
                                    # (48f) applies here too — a function the
                                    # registry knows but doesn't bind to the
                                    # current sink svid is NOT safe here.
                                    _nk_clean = ""
                                    if _callee:
                                        _nk_clean = _callee.lstrip("\\").replace("::", ".")
                                        if "." in _nk_clean:
                                            _nk_clean = _nk_clean.rsplit(".", 1)[-1]
                                    _nk_veto = (_nk_clean
                                                and analyzer._sink_svid is not None
                                                and analyzer._registry_safe_for_sink(_nk_clean) is False)
                                    if not _nk_veto:
                                        from core.graph.graph_analyzer import AnalysisResult as _AR
                                        return _AR(
                                            code=2, reason=f"nested safe '{_callee or ''}'",
                                            chain=[{"step": "safe", "vid": op_vid,
                                                    "name": _callee or '', "code": 2}],
                                            path=[op_vid]), None
                                # Check func_summary_type via _is_safe_function_call.
                                # Catches user-defined safe functions (e.g. adminer's
                                # myescape, checkbox, html_select) that are marked safe
                                # by build_function_summaries but not by enrich_taint.
                                if analyzer._is_safe_function_call(op_vid):
                                    from core.graph.graph_analyzer import AnalysisResult as _AR
                                    return _AR(
                                        code=2, reason=f"nested safe-fn '{_callee or ''}'",
                                        chain=[{"step": "safe_fn", "vid": op_vid,
                                                "name": _callee or '', "code": 2}],
                                        path=[op_vid]), None
                                # Fix 14: PHP type cast sanitization.
                                # (int), (float), (bool), (array) casts destroy string
                                # content, making XSS/SQLi/injection impossible.
                                if (_vattr(graph.vs[op_vid], "type", "") == "type_cast"
                                        and _vattr(graph.vs[op_vid], "name", "")
                                        in ("int", "integer", "float", "double", "real",
                                            "bool", "boolean", "array", "object")):
                                    _cast_name = _vattr(graph.vs[op_vid], "name", "")
                                    from core.graph.graph_analyzer import AnalysisResult as _AR
                                    return _AR(
                                        code=2,
                                        reason=f"type cast '{_cast_name}'",
                                        chain=[{"step": "safe", "vid": op_vid,
                                                "name": _cast_name, "code": 2}],
                                        path=[op_vid]), None
                                # Format-string sanitizers: sprintf('%d', $x) with a
                                # constant numeric-only format destroys string payload.
                                # Do NOT descend into its sub-args — the result carries
                                # only digits.  %s/%f formats still descend (taint passes).
                                if _callee and _callee in _FORMAT_STRING_SANITIZERS:
                                    _ffmt = analyzer._format_string_arg0(op_vid)
                                    if _ffmt is not None and not re.search(
                                            r"%[-+ 0#]*[.]?\d*[sfeEgGu]", _ffmt):
                                        from core.graph.graph_analyzer import AnalysisResult as _AR
                                        return _AR(
                                            code=2,
                                            reason=f"format-string sanitizer '{_callee}({_ffmt!r})' — numeric-only format",
                                            chain=[{"step": "format_sanitizer", "vid": op_vid,
                                                    "name": _callee, "code": 2}],
                                            path=[op_vid]), None
                                # If this method_call's function def is an
                                # empty shell (unresolved external/framework
                                # method), don't recurse into sub-args — the
                                # return value doesn't inherit arg taint.
                                # This mirrors Rule 4d-2 in parameters_back.
                                # Check ALL use-edge targets: only block if
                                # NONE of them has params or returns (i.e.
                                # all are empty placeholders).

                                # builtin_knowledge passthrough filter:
                                # If the callee has a passthrough entry, only
                                # trace sub-args whose arg_index is in the list.
                                # This prevents false taint from non-data args
                                # (e.g. apply_filters hook name in arg0).
                                # Fix 93c (CVE-2026-29080): builtin_knowledge
                                # entries describe FUNCTION call forms
                                # (builtin format(value, spec) passes only
                                # arg0).  A method_call whose bare method name
                                # collides ('...'.format(a, b, c)) is a
                                # DIFFERENT function — str.format embeds ALL
                                # args into the result.  Applying the function
                                # entry's passthrough to the method form
                                # silently killed taint at arg1+ (rucio
                                # FilterEngine text(json_exists...format(key,
                                # value))).  Mirror Rule 2b (graph_analyzer):
                                # BK passthrough only gates plain 'call' ops.
                                _bk_passthrough_idxs = None
                                if _callee and _vattr(graph.vs[op_vid], "type", "") == "call":
                                    try:
                                        _bk = analyzer._load_builtin_knowledge(analyzer.language)
                                        if _bk and _callee in _bk:
                                            _bk_entry = _bk[_callee]
                                            if isinstance(_bk_entry, dict) and not _bk_entry.get("safe"):
                                                _bk_passthrough_idxs = set(_bk_entry.get("passthrough", []))
                                    except Exception:
                                        pass

                                # Fix 67c: framework source-member method call —
                                # e.g. symfony 1.x $form['x']->getValue() where the
                                # form is bound to request params ($form->bind(
                                # $request->getParameter(...))).  The callee has no
                                # local definition (empty-shell use targets), but the
                                # SourceRegistry knows the dotted chain
                                # ($form.getValue / request.getParameter) is a
                                # user-input producer.  Consume BEFORE the
                                # empty-shell bailout so framework sources win.
                                if _callee:
                                    _obj67 = None
                                    for _me in graph.es.select(_target=op_vid, label="member"):
                                        _ov67 = graph.vs[_me.source]
                                        if _vattr(_ov67, "label", "") in ("identifier", "parameter"):
                                            _obj67 = _vattr(_ov67, "name", "")
                                            break
                                    for _cand67 in filter(None, (
                                            f"{_obj67}.{_callee}" if _obj67 else None,
                                            f"${_obj67}.{_callee}" if _obj67 and not _obj67.startswith('$') else None,
                                            _callee.lstrip('$'))):
                                        try:
                                            if (analyzer._source_registry is not None
                                                    and analyzer._source_registry.is_source_member(_cand67)):
                                                from core.graph.graph_analyzer import AnalysisResult as _AR
                                                return _AR(
                                                    code=1,
                                                    reason=f"framework source member '{_cand67}' (Fix 67c)",
                                                    chain=[{"step": "framework_source_member",
                                                            "vid": op_vid, "name": _cand67, "code": 1}],
                                                    path=[op_vid]), None
                                        except Exception:
                                            pass
                                # Fix 80b (CVE-2026-32613): consume the call
                                # node's OWN knowledge_bridge annotation
                                # BEFORE the empty-shell bailout below.  An
                                # unresolved external method annotated
                                # receiver-passthrough (e.g. `e.getValue()`
                                # with receiver declared Map.Entry — kork
                                # ExpressionTransform.evaluateValue feeding
                                # SpEL parseExpression) returns a value
                                # derived from its receiver: trace the dfg
                                # receiver edge.  Without this the empty-
                                # shell check saw a use-edge to a stub
                                # function and returned code=3 first,
                                # killing the chain at the very node the
                                # enrichment had just resolved.
                                if _vattr(graph.vs[op_vid], "taint_receiver_pt", False):
                                    for _re80b in graph.es.select(_target=op_vid, label="dfg"):
                                        _rv80b = graph.vs[_re80b.source]
                                        if _vattr(_rv80b, "label", "") in ("identifier", "parameter"):
                                            _sr80b = _pb191(_re80b.source)
                                            if _sr80b is not None and _sr80b.is_controllable:
                                                return _sr80b, None
                                _tp80b = _vattr(graph.vs[op_vid], "taint_passthrough", []) or []
                                # Fix 93d (CVE-2026-29080): 'all'（无界元数
                                # 透传，str.format 内插全部实参）必须与索引
                                # 透传一样在本 pre-bailout 块消费——下方的
                                # 空壳 bailout（unresolved method, code=3）
                                # 会先杀链，而 builtin 知识注记本身就是该
                                # 调用的解析结果，"unresolved" 判定对它不
                                # 成立。93c 曾把 'all' 排除出本块指望下方
                                # 通用路径，实测通用路径在空壳门后，整链
                                # 灭活（probe4 g0/g1/g2 全 0 检出）。
                                _tp80b_all = "all" in _tp80b
                                if _tp80b and (_tp80b_all or any(isinstance(_i, int) for _i in _tp80b)):
                                    _tp80b_idx = set(int(i) for i in _tp80b if isinstance(i, int))
                                    _ac80b = 0
                                    for _ae80b in graph.es.select(_source=op_vid, label="ast"):
                                        if _vattr(_ae80b, "role") != "arg":
                                            continue
                                        _ix80b = _vattr(_ae80b, "arg_index", None)
                                        _ai80b = int(_ix80b) if _ix80b is not None else _ac80b
                                        _ac80b += 1
                                        if not _tp80b_all and _ai80b not in _tp80b_idx:
                                            continue
                                        _an80b = graph.vs[_ae80b.target]
                                        if _vattr(_an80b, "label", "") == "operator":
                                            _r80b, _ = _deep_trace_args(_ae80b.target, depth + 1, max_depth)
                                            if _r80b is not None and _r80b.is_controllable:
                                                return _r80b, None
                                        else:
                                            _sr80b = _pb191(_ae80b.target)
                                            if _sr80b is not None and _sr80b.is_controllable:
                                                return _sr80b, None
                                _all_use_targets_empty = True
                                for _ue in graph.es.select(_source=op_vid, label="use"):
                                    _fv = graph.vs[_ue.target]
                                    if _vattr(_fv, "label") != "function":
                                        continue
                                    _fv_taint = _vattr(_fv, "taint_type", "")
                                    if _fv_taint:
                                        _all_use_targets_empty = False
                                        break
                                    _fv_params = sum(1 for _pe in graph.es.select(_source=_ue.target, label="own")
                                                     if _vattr(graph.vs[_pe.target], "label") == "parameter")
                                    _fv_returns = sum(1 for _pe in graph.es.select(_source=_ue.target, label="own")
                                                      if _vattr(graph.vs[_pe.target], "label") == "return")
                                    if _fv_params > 0 or _fv_returns > 0:
                                        _all_use_targets_empty = False
                                        break
                                if _all_use_targets_empty:
                                    # Verify there was at least one function use-edge
                                    _has_func_use = any(
                                        _vattr(graph.vs[_ue.target], "label") == "function"
                                        for _ue in graph.es.select(_source=op_vid, label="use")
                                    )
                                    if _has_func_use:
                                        from core.graph.graph_analyzer import AnalysisResult as _AR
                                        return _AR(
                                            code=3, reason=f"unresolved method '{_callee or ''}' in deep_trace",
                                            chain=[{"step": "unresolved_method", "vid": op_vid,
                                                    "name": _callee or "", "code": 3}],
                                            path=[op_vid]), None
                                sub_arg_vids = [
                                    e.target for e in graph.es.select(_source=op_vid, label="ast")
                                    if _vattr(e, "role") in ("arg", "left", "right")
                                    and (_bk_passthrough_idxs is None
                                         or _vattr(e, "role") != "arg"
                                         or _vattr(e, "arg_index", None) is None
                                         or _vattr(e, "arg_index", None) in _bk_passthrough_idxs)
                                ]
                                if not sub_arg_vids:
                                    # Fix 49f: JS/TS member-chain operator (e.g.
                                    # 'settings.dataset.name' as a synthesized
                                    # v-html RHS) has no AST arg children — its
                                    # value flows from the chain's base
                                    # identifier.  Walk incoming member edges to
                                    # the base and consume enrich_taint's
                                    # file-scoped source annotation (Vue props).
                                    _mc49 = op_vid
                                    for _ in range(10):
                                        _mins49 = [
                                            e for e in graph.es.select(
                                                _target=_mc49, label="member")
                                        ]
                                        if not _mins49:
                                            break
                                        _mc49 = _mins49[0].source
                                        _mv49 = graph.vs[_mc49]
                                        if _vattr(_mv49, "label", "") == "identifier":
                                            _bn49 = _vattr(_mv49, "name", "")
                                            _bt49 = _vattr(_mv49, "taint_type", "")
                                            if _bn49 and _bt49 == "source":
                                                from core.graph.graph_analyzer import AnalysisResult as _AR
                                                return _AR(
                                                    code=1,
                                                    reason=f"annotated source variable '{_bn49}' (member-chain base, file-scoped)",
                                                    chain=[{"step": "annotated_source",
                                                            "vid": _mc49, "name": _bn49,
                                                            "code": 1}],
                                                    path=[op_vid, _mc49]), None
                                            break
                                    # No AST children — try DFG sources as fallback.
                                    # This handles cases where the normalizer
                                    # connects operator operands via DFG edges
                                    # instead of AST edges (e.g. PHP string concat).
                                    sub_arg_vids = [
                                        e.source for e in graph.es.select(_target=op_vid, label="dfg")
                                        if _vattr(graph.vs[e.source], "label") != "function"
                                        # Fix 198b (CVE-2026-45744 Termix): the INDEX of a
                                        # TypeScript `obj[key]` only selects a value of
                                        # obj; it is not a value source of the lookup
                                        # result (`exec(table[id])` with `id` from
                                        # req.params is a constant table row).
                                        and e.source not in analyzer._ts_subscript_index_vids(op_vid)
                                    ]
                                checked_any = False
                                u = None
                                for sub_vid in sub_arg_vids:
                                    checked_any = True
                                    sub_label = _vattr(graph.vs[sub_vid], 'label', '')
                                    if sub_label == 'identifier':
                                        # Skip variables already marked safe by sanitizer propagation
                                        if _vattr(graph.vs[sub_vid], "taint_type", "") == "safe":
                                            # Fix 48l: same registry veto as 48e —
                                            # the safe mark was propagated from the
                                            # assigning sanitizer; when the registry
                                            # knows that function but doesn't bind
                                            # it to the current sink svid, keep
                                            # tracing this variable instead of
                                            # skipping it.
                                            _l_veto = False
                                            if analyzer._sink_svid is not None:
                                                _l_rhs = analyzer._find_assign_rhs_call(sub_vid)
                                                _l_callee = (analyzer._resolve_callee_name(_l_rhs)
                                                             if _l_rhs is not None else "")
                                                if _l_callee:
                                                    _l_clean = _l_callee.lstrip("\\").replace("::", ".")
                                                    if "." in _l_clean:
                                                        _l_clean = _l_clean.rsplit(".", 1)[-1]
                                                    _l_veto = (analyzer._registry_safe_for_sink(_l_clean)
                                                               is False)
                                            if not _l_veto:
                                                continue
                                    if sub_label == 'function':
                                        # Check if this function is a sanitizer (taint_type="safe")
                                        _sub_callee = analyzer._resolve_callee_name(sub_vid)
                                        _sub_taint = _vattr(graph.vs[sub_vid], "taint_type", "")
                                        if _sub_taint == "safe":
                                            continue  # sanitized, skip this sub-arg
                                        if _sub_callee and analyzer._is_repair_function(_sub_callee):
                                            continue  # repair function, skip this sub-arg
                                        continue
                                    u = None
                                    if sub_label == 'operator':
                                        # Fix 47: concat chains stay at the
                                        # same depth (see comment above).
                                        _sub_depth = depth if _is_concat_op else depth + 1
                                        r, u = _deep_trace_args(sub_vid, _sub_depth, max_depth)
                                        if r is not None:
                                            if r.is_controllable:
                                                return r, u
                                            continue
                                    else:
                                        # Check if this identifier is an assign
                                        # LHS whose RHS is a repair function.
                                        # If so, the variable is sanitized.
                                        _rhs_call = analyzer._find_assign_rhs_call(sub_vid)
                                        if _rhs_call is not None:
                                            _rhs_callee = analyzer._resolve_callee_name(_rhs_call)
                                            if _rhs_callee and analyzer._is_repair_function(_rhs_callee):
                                                from core.graph.graph_analyzer import AnalysisResult as _AR
                                                return _AR(
                                                    code=2, reason=f"assign RHS repair '{_rhs_callee}'",
                                                    chain=[{"step": "repair", "vid": _rhs_call,
                                                            "name": _rhs_callee, "code": 2}],
                                                    path=[_rhs_call]), None
                                        sr = _pb191(sub_vid)
                                        if sr is not None and sr.is_controllable:
                                            return sr, None
                                        if sr is not None and not sr.is_uncontrollable and u is None:
                                            u = sr
                                # If any sub-arg was inconclusive (not safe,
                                # not controllable), the operator is not
                                # definitively safe — return inconclusive
                                # rather than marking it safe.
                                if u is not None:
                                    return u, u
                                if checked_any:
                                    from core.graph.graph_analyzer import AnalysisResult as _AR
                                    return _AR(
                                        code=2, reason="all sub-args safe",
                                        chain=[{"step": "safe", "vid": op_vid,
                                                "name": "", "code": 2}],
                                        path=[op_vid]), None
                                return None, None

                            r, u = _deep_trace_args(arg_vid)
                            # Fix 203b (CVE-2026-129841 OFBiz portal-page
                            # EL injection): a java receiver-call operator
                            # arg (``portalPage.getString(...)``) carries
                            # its taint on the RECEIVER, not on its
                            # sub-args.  _deep_trace_args descends only
                            # into sub-args (string constants here) and
                            # concludes code=2 "all sub-args safe", which
                            # skips the authoritative parameters_back
                            # below — the whole ctor-wrapped entity-record
                            # flow (Fix 203a ctor arg binding → Fix 202
                            # entity-record source) was invisible to the
                            # sink loop (mini probe OB202P=0, 0 rows).
                            # Run PB on the operator vid itself: PB pops
                            # the op, walks the receiver dfg in-edge (the
                            # Fix 193a channel) and resolves the Fix 202
                            # entity-record source.  Narrow gates: java
                            # only (php/python/js concat and binary
                            # chains keep the deep-trace semantics),
                            # receiver-call operator types only, and the
                            # verdict is consumed only when controllable
                            # — a non-controllable PB falls through to
                            # the pre-existing deep-trace verdict, so
                            # this branch can only ADD findings.
                            if (lang == 'java'
                                    and (
                                        _vattr(graph.vs[arg_vid], 'type', '') in (
                                            'method_call', 'static_call')
                                        # Fix 203b GT#2: the entity-read
                                        # idiom wraps the accessor in a
                                        # ``(String)`` reference cast — the
                                        # java normalizer emits it as a
                                        # type_cast operator (lineno 0)
                                        # whose dfg source is the wrapped
                                        # call.  Reference casts preserve
                                        # taint; primitive casts
                                        # ((int)/(long)/...) destroy the
                                        # payload and stay excluded.
                                        or (_vattr(graph.vs[arg_vid], 'type', '') == 'type_cast'
                                            and str(_vattr(graph.vs[arg_vid], 'name', '')).strip('()').lower() == 'string'))
                                    and not (r is not None and r.is_controllable)):
                                _r203b = analyzer.parameters_back(arg_vid)
                                if (_r203b is not None
                                        and _r203b.is_controllable):
                                    if _import_gate(_r203b):
                                        if not found_unconfirmed:
                                            found_unconfirmed = True
                                            unconfirmed_result = _r203b
                                        continue
                                    found_controllable = True
                                    result = _r203b
                                    if i == _cfg_content_idx:
                                        _cfg_content_hit = True
                                    elif _cfg_handle_form and i == 0:
                                        # Fix 187b parity: keep looping so
                                        # the content arg is still evaluated.
                                        continue
                                    break
                            if r is not None:
                                if r.is_controllable:
                                    if _import_gate(r):
                                        if not found_unconfirmed:
                                            found_unconfirmed = True
                                            unconfirmed_result = r
                                        continue
                                    found_controllable = True
                                    result = r
                                    if i == _cfg_content_idx:
                                        _cfg_content_hit = True
                                    elif _cfg_handle_form and i == 0:
                                        # Fix 187b: found_controllable/result already
                                        # hold the handle hit (the 1017 fallback);
                                        # keep looping so the content arg (i == 1)
                                        # is still evaluated for the CWE-74 binding.
                                        continue
                                    break
                                # Repair/safe result — sanitizer found, this arg is safe.
                                # code=3 (inconclusive, e.g. `a ?? b` binary_op whose
                                # sub-args trace to unsourced fields) is NOT a repair:
                                # treating it as one set any_arg_repaired and the
                                # L1196 method_sinks gate dropped presence-reporting
                                # sinks entirely (CVE-2026-21858: copyBinaryFile).
                                if getattr(r, 'code', 0) == 3:
                                    if not found_unconfirmed:
                                        found_unconfirmed = True
                                        unconfirmed_result = r
                                    # Fix 99 (CVE-2026-29080): code=3 is
                                    # INCONCLUSIVE, not safe — deep trace
                                    # failing to resolve a builtin method
                                    # ('...'.format / dict.get) must not veto
                                    # the authoritative parameters_back below.
                                    # The old `continue` here skipped PB for
                                    # the whole arg, dropping sinks whose PB
                                    # verdict is code=1 (offline PB on the
                                    # same graph proved controllable).
                                    # Fall through: PB runs; if PB also
                                    # fails, unconfirmed_result (set above)
                                    # still governs the fallback path.
                                    # (do NOT set any_arg_repaired — see
                                    # CVE-2026-21858 comment above)
                                    continue
                                any_arg_repaired = True
                                continue
                        # Fix 70i: sentinel rows analyze on the ISOLATED probe
                        # analyzer — the main analyzer's decision cache must
                        # never see sentinel taint traces (ordering again).
                        # Fix 70i: sentinel rows analyze on the ISOLATED probe
                        # analyzer — the main analyzer's decision cache must
                        # never see sentinel taint traces (ordering again).
                        # (71g tried extending this to db-probe sinks too, but
                        # the probe analyzer is only built in the sprintf
                        # sentinel context — everywhere else it is None and PB
                        # collapsed to zero findings.  Reverted.)
                        _pb_an = _probe_an if (sink.get('rule_hint') and lang == 'php') else analyzer
                        # Fix 191c (CVE-2025-67325): while walking the
                        # DESTINATION-path argument of an upload sink
                        # (path-only index), $_FILES[...]['name'] — the
                        # client-supplied original filename — is the CWE-434
                        # source (the extension the attacker picked is what
                        # lands under the web root).  Everywhere else it
                        # stays the server-non-source it always was
                        # (graph_analyzer._FILES_NON_SOURCE_MEMBERS).
                        _up191 = (path_only_idx >= 0 and i == path_only_idx
                                  and lang == 'php')
                        if _up191:
                            _pb_an._upload_dst_arg_depth += 1
                        try:
                            r = _pb_an.parameters_back(arg_vid)
                        finally:
                            if _up191:
                                _pb_an._upload_dst_arg_depth -= 1
                        if r is not None:
                            if r.is_controllable:
                                # callable_only sink: 检查 callable 参数是否有 null/空
                                # 默认值。null 不是有效 callable，空数组 [] 也不是。
                                # 有这些默认值意味着调用者可以不传参（安全）。
                                if callable_only and i == 0:
                                    # 从 arg 节点回溯到 parameter 声明节点
                                    # 检查 default_value（arg 可能是 identifier 使用处，
                                    # 不是 parameter 声明处）
                                    _dv = _vattr(graph.vs[arg_vid], 'default_value', '')
                                    if not _dv:
                                        # parameter 通过 dfg 边指向 identifier（source→target）
                                        # 所以从 arg 的 incoming dfg 边找 parameter
                                        for _e in graph.es.select(_target=arg_vid):
                                            _el = _vattr(_e, 'label', '')
                                            if _el == 'dfg':
                                                _sv = graph.vs[_e.source]
                                                if _vattr(_sv, 'label') == 'parameter':
                                                    _dv = _vattr(_sv, 'default_value', '')
                                                    break
                                    if _dv and ('null' in _dv or 'Array([])' in _dv):
                                        # callable 有安全默认值，视为 inconclusive
                                        found_unconfirmed = True
                                        unconfirmed_result = r
                                        continue
                                # Fix 71c: rule-driven generic-DB probes
                                # (->query/->exec, Fix 71) require a
                                # SUPERGLOBAL-origin chain.  DB wrapper
                                # entry params (db_query($query) passing
                                # straight to $__db->query) are taint-true
                                # but semantically neutral — the safety
                                # decision lives at each caller, and
                                # reporting the wrapper itself is a
                                # structural FP (osticket mysqli.php).
                                # Fix 73b: PHP include/require language-
                                # construct sinks (Fix 73 admission) require
                                # a request-origin chain.  Library factory
                                # entry params (PEAR Mail::factory($driver)
                                # → include_once 'Mail/'.$driver) are
                                # taint-true but semantically neutral — the
                                # driver choice belongs to callers/config
                                # (osticket include/pear/Mail.php:79).
                                # Same structural-FP family as Fix 71c.
                                # Fix 73c refined the gate into _import_gate
                                # (defined before the arg loop) so BOTH PB
                                # paths — _deep_trace_args (concat operators
                                # land here) and _pb_an.parameters_back —
                                # apply the same origin requirement.
                                if _import_gate(r):
                                    if not found_unconfirmed:
                                        found_unconfirmed = True
                                        unconfirmed_result = r
                                    continue
                                # Fix 113 (CVE-2026-126480): sink call inside a
                                # SQL wrapper function = pure delegation body;
                                # the taint arrives through the wrapper's entry
                                # parameter from callers that are themselves
                                # registered sink lines.  Demote to unconfirmed
                                # (structural FP family, Fix 71c doctrine).
                                if _ql_in_wrapper:
                                    if not found_unconfirmed:
                                        found_unconfirmed = True
                                        unconfirmed_result = r
                                    continue
                                _is_db_probe = (
                                    lang == 'php'
                                    and not sink.get('rule_hint')
                                    and str(_sn).lower().rsplit('.', 1)[-1] in ('query', 'exec'))
                                if _is_db_probe and not _db_probe_request_origin(r):
                                    if not found_unconfirmed:
                                        found_unconfirmed = True
                                        unconfirmed_result = r
                                    continue
                                found_controllable = True
                                result = r
                                if i == _cfg_content_idx:
                                    _cfg_content_hit = True
                                elif _cfg_handle_form and i == 0:
                                    # Fix 187b: same deferral on the PB path —
                                    # evaluate the content arg before binding.
                                    continue
                                break
                            elif r.is_inconclusive and not found_unconfirmed:
                                # Only INCONCLUSIVE results (code 3) count as
                                # "unconfirmed" suspects. Repaired/safe results
                                # (code 2) are definitively sanitized — collecting
                                # them here caused false positives in unconfirm
                                # mode: e.g. unlink($path) where $path comes
                                # from trim() was reported as "suspected" even
                                # though trim proves the arg safe.
                                found_unconfirmed = True
                                unconfirmed_result = r
                            # Repair/safe result from parameters_back — set flag
                            # so receiver tracing is skipped (arg is sanitized).
                            if r.code == 2:
                                any_arg_repaired = True
                    if not found_controllable:
                        # unconfirm 模式：记录疑似漏洞
                        if found_unconfirmed and is_unconfirm:
                            result = unconfirmed_result
                            selected_pending = True
                            found_controllable = True
                        elif not arg_vids:
                            # 无参数的 sink（如 rand::thread_rng()）— 跳过 taint 回溯，
                            # 依赖 rule.main() 做二次筛选。
                            # 先检查 sink 所在函数是否有调用者（cg 入边）：
                            # 如果 sink 所在函数从未被调用（死代码），则跳过。
                            sink_vid = sink['vid']
                            parent_func_vid = None
                            for oe in analyzer.graph.es.select(
                                _target=sink_vid, label="own"
                            ):
                                if _vattr(analyzer.graph.vs[oe.source], "label") == "function":
                                    parent_func_vid = oe.source
                                    break
                            if parent_func_vid is not None:
                                # Fix 68: container-dispatched entry methods
                                # (Java servlet doGet/doPost/service) have no
                                # cg in-edges by design — same rationale as
                                # Fix 30's other gate.  A readObject sink
                                # inside doPost is alive.  Java-only and a
                                # strict name list: 'handle' was initially
                                # included and broke php anchors (+171 rows
                                # on osticket) — generic verb names must NOT
                                # bypass the dead-code gate.
                                _pf_name68 = str(_vattr(
                                    analyzer.graph.vs[parent_func_vid], "name", "")).lower()
                                if lang == "java" and _pf_name68 in (
                                        "doget", "dopost", "doservice", "service",
                                        "doput", "dodelete", "dohead", "dooptions",
                                        "dotrace", "onmessage"):
                                    has_callers = True
                                else:
                                    has_callers = any(
                                        True for _ in analyzer.graph.es.select(
                                            _target=parent_func_vid, label="cg"
                                        )
                                    )
                                    # Fix 143n (CVE-2026-129448): java virtual
                                    # dispatch binds callees via USE edges —
                                    # the subtype-closure / interface fans
                                    # (Fix 137g, Fix 143a/b/c) emit op→function
                                    # use edges, so a method reached only
                                    # through interface dispatch (xmlrpc:
                                    # typeParser.getResult → SerializableParser
                                    # .getResult) legitimately has ZERO cg
                                    # in-edges.  A use in-edge from a real
                                    # call operator IS a caller.  Java-only:
                                    # PHP keeps the calibrated strict gate.
                                    if not has_callers and lang == "java":
                                        for _ue in analyzer.graph.es.select(
                                                _target=parent_func_vid,
                                                label="use"):
                                            _usrc = analyzer.graph.vs[_ue.source]
                                            if (_vattr(_usrc, "label", "") == "operator"
                                                    and _vattr(_usrc, "type", "") in (
                                                        "call", "method_call",
                                                        "static_call", "new")):
                                                has_callers = True
                                                break
                                if not has_callers:
                                    _DEAD_CODE_SKIP_COUNTS[1] += 1  # Fix 58b
                                    logger.debug(
                                        "presence-of-sink skipped: '%s' in "
                                        "uncalled function vid=%d",
                                        sink.get('name', ''), parent_func_vid,
                                    )
                                    continue
                            # 有调用者（或不在函数中），但无参数 sink 无法沿 DFG 追溯，
                            # 改为 receiver 追溯（与有参但不可控时的逻辑一致）。
                            # 对 callable_only sink 不追踪 receiver。
                            # Path-only sinks also skip: receiver tracing would
                            # find content data flow, not path flow.
                            # Fix 178b (CVE-2026-133637): rule-declared
                            # arg-only taint — the receiver is never the
                            # tainted party (see _sink_is_arg_only_taint).
                            if (callable_only or path_only_idx >= 0
                                    or _sink_is_arg_only_taint(sink, lang_rule_list)):
                                continue
                            # Fix 106b (CVE-2026-126482): SQL wrapper family
                            # (sqlQuery/sqlStatement/...) — the bare function
                            # NAME is itself a registered second-order source
                            # (Fix 86 CONTROLLED_SOURCES), so PB on the sink
                            # call node self-reports "source function
                            # 'sqlQuery'" for every call with uncontrollable
                            # args (SLEOB.php:259: const query, all values
                            # bound).  The query-text arg walk above is the
                            # whole story for these sinks.
                            if query_only_idx >= 0:
                                continue
                            # Fix 169f (CVE-2024-44065): a sink with framework-
                            # declared bind positions — the whole-node PB walk
                            # below sees every incoming dfg edge of the call,
                            # i.e. exactly the bind subtree the arg loop just
                            # excluded by API contract (Cloudlog repro
                            # `db->query("...?", array($this->input->post('e')))`
                            # re-reported as SQLi via this fallback).  The
                            # receiver of such a sink is the framework DB
                            # handle ($this->db), never the tainted party.
                            if _bind_skip_idxs:
                                continue
                            # Fix 73d: import sinks (include/require family)
                            # are language constructs with NO receiver object
                            # — receiver tracing is pure waste here and the
                            # per-sink parameters_back(sink_vid) call made
                            # repo-scale scans blow past 2h. The arg walk is
                            # the whole story for include/require.
                            if _is_import_sink:
                                continue
                            recv_result = analyzer.parameters_back(sink['vid'])
                            if recv_result is not None and recv_result.is_controllable:
                                # Fix 73c: receiver fallback respects the
                                # import origin gate — arg-loop downgraded
                                # phantom chains must not resurrect here
                                # (osticket pear/Mail.php:79).
                                if _import_gate(recv_result):
                                    if not found_unconfirmed:
                                        found_unconfirmed = True
                                        unconfirmed_result = recv_result
                                else:
                                    found_controllable = True
                                    result = recv_result
                                    sink_vid = sink['vid']
                            else:
                                # Rule-declared method sinks (require_taint
                                # opt-in) must survive this gate: their vuln
                                # boundary is the library's public API
                                # parameter, invisible to the source model.
                                # Fall through to rule matching, where the
                                # require_taint=False presence path reports.
                                _sn_now = sink.get('name', '')
                                _sn_bare_early = _sn_now.lower().replace("::", ".").rsplit(".", 1)[-1]
                                _has_ms_rule = any(
                                    _sn_bare_early in [str(_x).lower() for _x in (getattr(_r, 'method_sinks', None) or [])]
                                    for _r in lang_rule_list)
                                if not _has_ms_rule:
                                    continue
                        else:
                            # receiver 追溯：sink 的 arg 都不可控时，
                            # 检查 sink operator 本身是否通过 receiver 链路可控。
                            # 场景：template.process(rootMap, sw) — 参数不可控，
                            # 但 template 对象来自 new Template(userInput, ...).
                            # 对 callable_only sink（call_user_func），不追踪 receiver——
                            # 数据参数即使通过 receiver 链路可控也不构成 RCE。
                            # 如果 arg 已被 _deep_trace_args 确认为 safe（如 apply_filters
                            # 的 passthrough 过滤），不要回退到 receiver 追溯——
                            # 那会绕过 builtin_knowledge 的 passthrough 约束。
                            if callable_only or any_arg_repaired:
                                _ms_pass = _sink_has_method_sink_rule(sink, lang_rule_list)
                                if not _ms_pass:
                                    continue
                            # Path-only sinks (file_put_contents): skip receiver
                            # tracing. The path arg was already checked and found
                            # not controllable. Receiver tracing would re-discover
                            # the content arg flow, which is NOT a path traversal.
                            if path_only_idx >= 0 or template_idx is not None:
                                continue
                            # Fix 178b (CVE-2026-133637): same rule-declared
                            # arg-only skip on the args-present fallback — this
                            # is the branch the FIXED BeanValidationInterceptor
                            # (6.13.0 :176, key = getMessageTemplate()) reaches.
                            if _sink_is_arg_only_taint(sink, lang_rule_list):
                                continue
                            # Fix 106b (CVE-2026-126482): same SQL-wrapper
                            # receiver-skip on the args-present fallback (see
                            # the no-args branch above for the rationale).
                            if query_only_idx >= 0:
                                continue
                            # Fix 169f (CVE-2024-44065): same bind-position
                            # receiver-skip on the args-present fallback — this
                            # is the branch a parameterised `db->query($sql,
                            # $binds)` actually reaches (arg0 const, arg1
                            # skipped above), and the whole-node PB walk would
                            # re-raise the bind subtree.
                            if _bind_skip_idxs:
                                continue
                            # Sanitizer detected in args: skip receiver tracing.
                            # If any arg was sanitizer-wrapped (repair result),
                            # the sink output is safe even if receiver chain is controllable.
                            if any_arg_repaired and not _sink_has_method_sink_rule(sink, lang_rule_list):
                                continue
                            # Fix 73d: same import-sink receiver skip on the
                            # args-present fallback (no receiver object on a
                            # language construct).
                            if _is_import_sink:
                                continue
                            recv_result = analyzer.parameters_back(sink['vid'])
                            if recv_result is not None and recv_result.is_controllable:
                                # Fix 73c: same import origin gate on the
                                # args-present receiver fallback.
                                if _import_gate(recv_result):
                                    if not found_unconfirmed:
                                        found_unconfirmed = True
                                        unconfirmed_result = recv_result
                                else:
                                    found_controllable = True
                                    result = recv_result
                                    sink_vid = sink['vid']
                            else:
                                # Fix 35e: also pass the gate when a rule
                                # with an EXACT qualified sink-name match
                                # opted into presence reporting
                                # (require_taint=False).  find_sinks only
                                # returns these via precise vul_function
                                # matching (http.Request.get), so the
                                # receiver-agnostic noise method_sinks
                                # guards against cannot occur here.
                                # CVE-2026-95634: CVI_9512 was blocked by
                                # this gate -- bare 'get' is deliberately
                                # NOT in its method_sinks (HashMap.get).
                                _sn_gate = sink.get('name', '').lower().replace("::", ".")
                                # Fix 60: nomination check must include names
                                # parsed from the rule's match regex
                                # (_get_rule_sink_names), not only the
                                # vul_function list — CVI_7004 nominates
                                # requests.get via its match pattern and has
                                # no vul_function attribute at all.
                                def _pt_nominations(_r):
                                    _names = [str(_x).lower() for _x in (getattr(_r, 'vul_function', None) or [])]
                                    try:
                                        _names += [str(_n).lower().replace("::", ".")
                                                   for _n in _get_rule_sink_names(_r)]
                                    except Exception:
                                        pass
                                    return _names
                                _has_pt_rule = any(
                                    getattr(_r, 'require_taint', True) is False
                                    and _sn_gate in _pt_nominations(_r)
                                    for _r in lang_rule_list)
                                if not _has_pt_rule and not _sink_has_method_sink_rule(sink, lang_rule_list):
                                    continue

                    sink_name = sink.get('name', '')
                    # JSON Content-Type 的 @ResponseBody 不构成 XSS
                    # （浏览器不解析 application/json 为 HTML）
                    if sink.get('json_safe') and sink_name.startswith('a:ResponseBody'):
                        continue
                    # Multi-rule matching per sink:
                    # Collect all matching rules, then try each rule's main() —
                    # first rule whose main() passes gets to report.
                    matched_rules = []
                    # Fix 70d: sentinel sinks (sprintf-SQL Path E) carry a
                    # rule_hint svid — bind directly to that rule; no rule's
                    # vul_function lists 'sprintf' so name matching drops it.
                    if _hint_rule is not None:
                        matched_rules.append(_hint_rule)
                    sn_lower = sink_name.lower().replace("::", ".")
                    _sn_bare = sn_lower.rsplit(".", 1)[-1]
                    for pass_name in ("exact", "suffix"):
                        # Fix 71h: probe-originated sinks (via_db_probe) bind
                        # EXCLUSIVELY to the SQLi family — checked BEFORE any
                        # tamper method_sinks match.  In mixed-root scans the
                        # wordpress tamper is active (subdir marker) and its
                        # 'query' short name captured the drs probe sink as
                        # CVI 1004 before the 1005/1006 binding ran, flipping
                        # the CVE-gate expectation.
                        # Fix 183: the bare-name test follows the LIVE probe
                        # set (Fix 71 {'query','exec'} + tamper
                        # DB_PROBE_METHODS), not a second hardcoded tuple —
                        # a probe sink named 'execute' must bind the same way.
                        _probe_sink71h = (pass_name == "exact"
                                          and _sn_bare in _db_probe_methods
                                          and bool(sink.get('via_db_probe')))
                        for rule in lang_rule_list:
                            if _probe_sink71h:
                                if str(getattr(rule, 'svid', '')) in ('1005', '1006'):
                                    matched_rules.append(rule)
                                continue
                            # Rule-declared method sinks (receiver-agnostic,
                            # mirrors find_sinks Path C): bare method name match.
                            _rms = [str(_x).lower() for _x in (getattr(rule, 'method_sinks', None) or [])]
                            if _rms and _sn_bare in _rms:
                                matched_rules.append(rule)
                                continue
                            rule_sink_names = _get_rule_sink_names(rule)
                            if not rule_sink_names:
                                continue
                            rsn = [n.lower() for n in rule_sink_names]
                            if pass_name == "exact":
                                # Exact match or qualified-name match
                                if sn_lower in rsn:
                                    matched_rules.append(rule)
                                    continue
                                if "." in sn_lower and any("." in n and sn_lower == n for n in rsn):
                                    matched_rules.append(rule)
                                    continue
                            else:
                                # Suffix/fallback match — only for short-name sinks
                                # (qualified-name sinks already matched in exact pass)
                                if "." in sn_lower:
                                    continue
                                if any(sn_lower.endswith("." + n) or n.endswith("." + sn_lower) for n in rsn):
                                    matched_rules.append(rule)
                                    continue
                        if matched_rules:
                            break  # exact pass found matches, skip suffix pass

                    if not matched_rules:
                        continue
                    # Fix 187 (CVE-2026-111223): a CONTENT-arg hit on a
                    # daemon-config target is configuration injection
                    # (CWE-74), not path traversal — bind to the rule that
                    # declares ``config_injection`` (CVI 6087) instead of
                    # the path-only family (CVI 1017) that also nominates
                    # file_put_contents/fwrite/fputs.  Path-arg hits keep
                    # the legacy binding.
                    if _cfg_content_hit:
                        # Fix 187: try the config-injection rule FIRST on a
                        # content-arg hit, but KEEP the path-only family as a
                        # fallback.  A hard filter silently dropped real
                        # findings when the config rule's own gate (rule
                        # acceptance / arg shape) declined the sink: the
                        # baseline 1017 row disappeared with nothing in its
                        # place (pfSense certs.inc:2650, config.lib.inc:249
                        # in the Fix-184 A/B).  Ordering keeps the intended
                        # CWE-74 binding for the strongswan.conf GT while
                        # guaranteeing no path-traversal row is lost.
                        matched_rules = (
                            [_r for _r in matched_rules
                             if getattr(_r, 'config_injection', False) is True]
                            + [_r for _r in matched_rules
                               if getattr(_r, 'config_injection', False) is not True])

                    # ════════ sink-loop segment 5/6: RULE EXECUTION ════════
                    # (try each matched rule's main() · structured arg
                    #  extraction · source-line pre-read fallback)

                    # Try each matched rule; first whose main() passes reports
                    # rule.main() 二次筛选 — build structured sink context from graph
                    sink_file = _vattr(graph.vs[sink['vid']], 'file_path', '') or _vattr(graph.vs[sink['vid']], 'path', '')
                    sink_lineno = _vattr(graph.vs[sink['vid']], 'lineno', 0) or 0

                    # Extract structured argument info from graph nodes.
                    # Each arg's node label/type/name tells us whether it's a
                    # string literal, variable, method call, etc. — no need
                    # to regex-parse source code lines.
                    # For identifier args, trace one DFG hop upstream to find
                    # constant assignments (e.g. String h = "Content-Disposition").
                    sink_args = []  # list of {name, type, label, vid, resolved_value}

                    def _const_only_expr(_op_vid: int, _depth: int = 0):
                        """Fix 165d (CVE-2026-44181): True + concatenated text
                        when the operator's expression is CONST-ONLY (every
                        ast child is a const or a const-only nested operator,
                        depth-capped).  A MIXED expression —
                        ``get_username(**kwargs) + "-" + self.kernel_id`` —
                        merely EMBEDS a const operand; the old ast-children
                        scan pocketed that "-" as the identifier's
                        ``resolved_value``, and every rule with a
                        known-value veto (CVI_7005 open path, CVI_7006
                        template check) silently dropped the sink: the
                        Jupyter EG SSTI chain was killed exactly this way
                        after the taint analysis itself had already proven
                        code=1.  A value is "resolved" only when the whole
                        expression is literal."""
                        if _depth > 4:
                            return None
                        _parts: list[str] = []
                        for _ae in graph.es.select(_source=_op_vid, label='ast'):
                            _cv = graph.vs[_ae.target]
                            _cl = _vattr(_cv, 'label', '')
                            if _cl == 'const':
                                _parts.append(str(_vattr(_cv, 'name', '') or ''))
                                continue
                            if _cl == 'operator':
                                if _vattr(_cv, 'type', '') in (
                                        'call', 'method_call', 'static_call', 'new'):
                                    return None
                                _sub = _const_only_expr(_ae.target, _depth + 1)
                                if _sub is None:
                                    return None
                                _parts.append(_sub)
                                continue
                            # identifier / parameter / any non-literal leaf
                            return None
                        return ''.join(_parts) if _parts else None

                    # Fix 194e (CVE-2026-5366 Prefect <=3.6.24): positional
                    # index of each argument node.  The python normalizer
                    # FLATTENS a list-literal argument — every element of
                    # ``run_process(["git", "checkout", self._commit_sha],
                    # cwd=...)`` is its own ast[role=arg] child carrying
                    # the SAME arg_index — so a rule that vets "the first
                    # argument" (CVI 7000 hardcoded-command veto) needs the
                    # index to tell the first ELEMENT from the first
                    # ARGUMENT; without it a tainted element behind a const
                    # program name was vetoed as a hardcoded command (the
                    # ``["git", "checkout", self._commit_sha]`` GT lines
                    # never became rows although PB returned code=1).
                    fixed_receiver = (
                        lang == 'python' and sink_name.rsplit('.', 1)[-1] in (
                            'write_text', 'write_bytes', 'read_text', 'read_bytes', 'open', 'mkdir')
                        and _fixed_path_receiver(graph, sink['vid']))
                    _arg_keywords = {}
                    _arg_idx_194e = {}
                    for _ae in graph.es.select(_source=sink.get('vid'), label='ast'):
                        if _vattr(_ae, 'role', '') == 'arg':
                            _arg_keywords[_ae.target] = _vattr(_ae, 'keyword', '')
                            _arg_idx_194e[_ae.target] = str(_vattr(_ae, 'arg_index', ''))

                    for _av in arg_vids:
                        _avn = _vattr(graph.vs[_av], 'name', '')
                        _avt = _vattr(graph.vs[_av], 'type', '')
                        _avl = _vattr(graph.vs[_av], 'label', '')
                        _resolved = ''
                        if _avl == 'identifier':
                            # Trace DFG upstream (up to 3 hops) to find const
                            # assignment. Covers: direct (const→id) and
                            # indirect via assignment operator (const→op→id).
                            _visited = {_av}
                            _frontier = [_av]
                            for _ in range(3):
                                _next_frontier = []
                                for _fv in _frontier:
                                    for _de in graph.es.select(_target=_fv, label='dfg'):
                                        _sv = graph.vs[_de.source]
                                        _sl = _vattr(_sv, 'label', '')
                                        _svid = _de.source
                                        if _svid in _visited:
                                            continue
                                        _visited.add(_svid)
                                        if _sl == 'const':
                                            # Fix 50-12: a const whose only
                                            # outgoing dfg edge feeds a CALL
                                            # is a call argument (e.g.
                                            # highlight(x, "bash")) — not
                                            # this identifier's value. Only
                                            # a const tied to an assignment
                                            # LHS (value definition) counts.
                                            _fv_type = _vattr(graph.vs[_fv], 'type', '')
                                            if _fv_type in ('call', 'method_call', 'static_call', 'new'):
                                                _next_frontier.append(_svid)
                                                continue
                                            # Fix 85c (CVE-2026-44566): a const
                                            # WITH dfg in-edges is an f-string
                                            # template (python JoinedStr) — its
                                            # interpolated expressions flow in
                                            # via dfg, so the value is NOT a
                                            # resolved literal. Treating it as
                                            # resolved_value made CVI_7005.main
                                            # drop `open(f"{d}/{file.filename}")`
                                            # as a "hardcoded path".
                                            if graph.es.select(_target=_svid, label='dfg'):
                                                _next_frontier.append(_svid)
                                                continue
                                            _resolved = _vattr(_sv, 'name', '')
                                            break
                                        # Also check ast children of operators
                                        # for embedded const (assignment RHS)
                                        if _sl == 'operator':
                                            # Fix 50-12: call-type operators
                                            # excluded — a const ARGUMENT
                                            # (highlight(x, "bash")) is not
                                            # the call's return value.
                                            _sot = _vattr(_sv, 'type', '')
                                            if _sot in ('call', 'method_call', 'static_call', 'new'):
                                                _next_frontier.append(_svid)
                                                continue
                                            # Fix 165d: only a CONST-ONLY
                                            # expression resolves the
                                            # identifier — a mixed concat
                                            # (call + "-" + id) must NOT
                                            # pocket its embedded literal
                                            # as the arg's value.
                                            _co165d = _const_only_expr(_svid)
                                            if _co165d is not None:
                                                _resolved = _co165d
                                                break
                                        if _resolved:
                                            break
                                        _next_frontier.append(_svid)
                                    if _resolved:
                                        break
                                if _resolved:
                                    break
                                _frontier = _next_frontier
                        # Check if arg's value comes from a function return
                        # (DFG in-edge from a call operator). This helps rules
                        # distinguish path arguments from content/BytesIO args.
                        # Walk DFG in-edges AND own-edge chain to catch indirect
                        # assignments like `x = func(); sink(x)`.
                        _is_func_return = False
                        _return_callee = ''
                        _visited = set()
                        _frontier = [_av]
                        for _hop in range(5):  # BFS depth limit
                            _next = []
                            for _fv in _frontier:
                                if _fv in _visited:
                                    continue
                                _visited.add(_fv)
                                for _de in graph.es.select(_target=_fv, label='dfg'):
                                    _sv = graph.vs[_de.source]
                                    _sl = _vattr(_sv, 'label', '')
                                    _st = _vattr(_sv, 'type', '')
                                    if _sl == 'operator' and _st in ('call', 'method_call', 'static_call', 'new'):
                                        _is_func_return = True
                                        _return_callee = _vattr(_sv, 'name', '')
                                        if _return_callee:
                                            _return_callee = _return_callee.rsplit('::', 1)[-1].rsplit('.', 1)[-1]
                                        break
                                    # Follow variable chain (own edges)
                                    if _sl == 'identifier':
                                        _next.append(_de.source)
                                if _is_func_return:
                                    break
                                # Also follow own-edges for the original arg
                                for _oe in graph.es.select(_target=_fv, label='own'):
                                    _next.append(_oe.source)
                            if _is_func_return:
                                break
                            _frontier = list(set(_next))
                        fixed_query = (lang == 'python' and _arg_idx_194e.get(_av) == '0'
                                       and _vattr(graph.vs[sink['vid']], 'bound_text_literal', '') == 'fixed')
                        if (not fixed_query and lang == 'python' and sink_name.rsplit('.', 1)[-1] == 'execute'
                                and _avt == 'variable' and _arg_idx_194e.get(_av) == '0'):
                            rhs = _adjacent_python_rhs(graph, sink['vid'], graph.vs[_av], allow_loop=True)
                            fixed_query = (rhs is not None and _vattr(rhs, 'label', '') == 'const'
                                           and _vattr(rhs, 'type', '') == 'string'
                                           and str(_vattr(rhs, 'name', '')).startswith(("'", '"')))
                        sink_args.append({
                            'name': _avn, 'type': _avt, 'label': _avl,
                            'vid': _av, 'resolved_value': _resolved,
                            'is_func_return': _is_func_return,
                            'return_callee': _return_callee,
                            'fixed_path_receiver': fixed_receiver,
                            'fixed_query_literal': fixed_query,
                            'fixed_module_import': _vattr(graph.vs[sink['vid']], 'fixed_module_import', ''),
                            'ambiguous_execute': _vattr(graph.vs[sink['vid']], 'query_shape', '') == 'ambiguous',
                            'key_parser_type': _vattr(graph.vs[sink['vid']], 'key_parser_type', ''),
                            'keyword': _arg_keywords.get(_av, ''),
                            'template_index': template_idx,
                            'sink_name': sink_name, 'sink_type': _stype,
                            'arg_index': _arg_idx_194e.get(_av, ''),
                        })

                    main_input = sink_name  # default: sink function name
                    # Pre-read source line for main() input (kept as fallback)
                    if sink_file:
                        try:
                            with open(sink_file, 'r', encoding='utf-8', errors='replace') as mf:
                                source_lines = mf.readlines()
                            idx = int(sink_lineno) - 1
                            if 0 <= idx < len(source_lines):
                                main_input = source_lines[idx].strip()
                                # Extend main_input for multi-line calls: if the line
                                # has unbalanced brackets, read subsequent lines until
                                # brackets close, so rule.main() sees full context
                                # (e.g. unserialize($data, ['allowed_classes' => ...]))
                                _depth = main_input.count('(') - main_input.count(')')
                                _bracket_depth = main_input.count('[') - main_input.count(']')
                                _total_depth = _depth + _bracket_depth
                                _ext_idx = idx + 1
                                while _total_depth > 0 and _ext_idx < len(source_lines) and _ext_idx - idx < 10:
                                    _next_line = source_lines[_ext_idx].strip()
                                    main_input += ' ' + _next_line
                                    _total_depth += _next_line.count('(') - _next_line.count(')')
                                    _total_depth += _next_line.count('[') - _next_line.count(']')
                                    _ext_idx += 1

                                # Build a broader context window (±15 lines or until
                                # enclosing method boundary) so rule.main() can check
                                # for sanitizers in the surrounding scope.
                                _ctx_start = max(0, idx - 15)
                                _ctx_end = min(len(source_lines), idx + 16)
                                main_context = ''.join(source_lines[_ctx_start:_ctx_end])
                            elif sink_lineno == 0 and sink_name:
                                # lineno=0 (e.g. class_name identifier): fallback
                                # to scanning the file for a line containing sink_name
                                # Prefer operator patterns (new X, X.method) over declarations
                                fallback_candidates = []
                                for line in source_lines:
                                    stripped = line.strip()
                                    if (not stripped or
                                            stripped.startswith('import ') or
                                            stripped.startswith('package ') or
                                            stripped.startswith('//') or stripped.startswith('*')):
                                        continue
                                    if sink_name in stripped:
                                        fallback_candidates.append(stripped)
                                # If multiple candidates, prefer lines with "new" or "."
                                if len(fallback_candidates) > 1:
                                    operator_lines = [l for l in fallback_candidates
                                                      if 'new ' + sink_name in l or
                                                      sink_name + '.' in l]
                                    if operator_lines:
                                        main_input = operator_lines[0]
                                    else:
                                        main_input = fallback_candidates[0]
                                elif fallback_candidates:
                                    main_input = fallback_candidates[0]
                        except Exception:
                            pass

                    matched_rule = None

                    # Fix 191e (CVE-2025-67325): CVI 1016 = unrestricted
                    # UPLOAD.  On a path-only upload sink (ImageManager.*,
                    # move_uploaded_file) the surface is the client-chosen
                    # FILENAME/extension carried by $_FILES, so the verdict
                    # must carry $_FILES-origin evidence.  A destination path
                    # tainted only by unrelated request/property/DB data
                    # (cross-file property store → $_POST, unresolved-call
                    # passthrough, getAssoShop source-summary) is a write to
                    # a tainted path (CVI 1017's surface), not an upload:
                    # after Fix 191a/191b those chains would have produced 9
                    # FPs on QloApps' own framework (ImageManager.php:83/261,
                    # FileUploader.php:244/254, AdminTab.php:1734,
                    # WebserviceSpecificManagementImages.php:1048/1230/1246/
                    # 1251) while the GT chain's reason is "superglobal
                    # '$_FILES'".  The 1017 candidate for the same sink (e.g.
                    # move_uploaded_file with a $_POST path) is unaffected:
                    # this veto only skips the 1016 nomination.
                    _upload_sink_191 = (lang == 'php' and path_only_idx >= 0)
                    _files_origin_191 = None
                    if _upload_sink_191 and result is not None:
                        _files_origin_191 = False
                        _rr191 = str(getattr(result, 'reason', '') or '')
                        if '$_FILES' in _rr191 or '$_files' in _rr191.lower():
                            _files_origin_191 = True
                        if not _files_origin_191:
                            for _c191e in (getattr(result, 'chain', None) or []):
                                try:
                                    _c191s = str(_c191e)
                                    if '$_FILES' in _c191s or '$_files' in _c191s.lower():
                                        _files_origin_191 = True
                                        break
                                except Exception:
                                    pass
                        if not _files_origin_191:
                            for _p191e in (getattr(result, 'path', None) or []):
                                try:
                                    _p191n = str(_vattr(graph.vs[_p191e], 'name', '') or '').strip()
                                    if _p191n.startswith('$_FILES'):
                                        _files_origin_191 = True
                                        break
                                except Exception:
                                    pass

                    # ════════ sink-loop segment 6/6: PRESENCE RULES ════════
                    # (require_taint=False family · Fix 35d/60 gating)

                    # Fix 35d: presence-opted rules (require_taint=False,
                    # library-boundary sinks) must win the candidate race
                    # over taint-proving rules that happen to share the
                    # sink name -- otherwise the first rule's main()=None
                    # claims matched_rule and the presence path never
                    # fires (CVE-2026-95634: CVI_9504 shadowed CVI_9512).
                    matched_rules.sort(
                        key=lambda _r: 0 if getattr(_r, 'require_taint', True) is False else 1)
                    for candidate_rule in matched_rules:
                        # 回溯的其他分支可能再次命中操作数，按实际输出根节点复核。
                        if (lang == 'php' and sink_name_lower in ('echo', 'print')
                                and str(getattr(candidate_rule, 'svid', '')) in ('1000', '10002')
                                and analyzer._php_proven_output(sink['vid'])):
                            continue
                        # 多规则共用 header 节点时，固定相对地址只排除重定向规则。
                        if (lang == 'php' and sink_name_lower == 'header'
                                and str(getattr(candidate_rule, 'svid', '')) == '1013'
                                and analyzer._fixed_host_location_guard(
                                    sink['vid'], allow_relative=True)):
                            continue
                        # Fix 191e: CVI 1016 nomination requires $_FILES
                        # origin evidence on a path-only upload sink (see
                        # _files_origin_191 above); fall through to any
                        # other matched rule (CVI 1017 for the same sink).
                        if (str(getattr(candidate_rule, 'svid', '')) == '1016'
                                and _upload_sink_191
                                and getattr(candidate_rule, 'require_taint', True) is not False
                                and _files_origin_191 is False):
                            logger.debug(
                                '[CVI-1016] upload sink %s vid=%s has no '
                                '$_FILES origin evidence (%s) — not an '
                                'unrestricted upload', sink_name,
                                sink.get('vid'), getattr(result, 'reason', ''))
                            continue
                        if hasattr(candidate_rule, 'main') and callable(candidate_rule.main):
                            try:
                                # All rules use unified signature:
                                # main(self, regex_string, sink_args=None)
                                # sink_args is a list of {name, type, label, vid, resolved_value}
                                # dicts from graph arg nodes, or empty list.
                                # context is passed as keyword arg for rules
                                # that want broader source context.
                                try:
                                    _ctx = main_context
                                except NameError:
                                    _ctx = None
                                try:
                                    main_result = candidate_rule.main(main_input, sink_args, context=_ctx)
                                except TypeError:
                                    main_result = candidate_rule.main(main_input, sink_args)
                                if main_result is False:
                                    logger.debug('[CVI-{cvi}] [GRAPH] main() returned False, skip rule for sink {sink}'.format(
                                        cvi=candidate_rule.svid, sink=sink_name))
                                    continue
                            except Exception:
                                pass  # main() exception doesn't block
                        matched_rule = candidate_rule
                        break

                    if matched_rule is None:
                        # All candidate rules' main() returned False
                        continue


                    # Presence-of-sink reporting for rules that opt out of
                    # taint proof (require_taint=False).  Library-internal
                    # sinks (e.g. OAuth2 fetch_token sending client_secret
                    # to a caller-derived URL) have no framework source to
                    # back-trace to: the vulnerability boundary is the
                    # library's public API parameter, which the graph
                    # source model cannot see.  The rule's main() already
                    # filtered constants/literals via sink_args; without a
                    # confirmed taint we still report -- the rule author
                    # accepted the FP surface by opting in.
                    if not found_controllable and getattr(matched_rule, 'require_taint', True) is False:
                        # Fix 167d (CVE-2026-32871 FastMCP): verified-clean
                        # beats presence.  Presence reporting exists for
                        # sinks whose taint is UNVERIFIABLE ("no framework
                        # source exists inside the library for back-trace").
                        # When the arg walk DID run and a registered
                        # sanitizer killed the flow (any_arg_repaired —
                        # e.g. urllib.parse.quote on a path param), the
                        # taint question is settled clean, and reporting
                        # presence would contradict the analyzer's verdict
                        # (FastMCP 3.2.0 fixed tree kept firing presence
                        # on httpx.Request after quote() neutralized the
                        # URL).  Same philosophy as the 2281 gate: sanitizer
                        # found in args ends the story.
                        if any_arg_repaired:
                            matched_rule = None
                            continue
                        if not _presence_allowed(matched_rule, sink_name):
                            matched_rule = None
                            continue
                        # Fix 53c: optional per-rule presence_filter regex on
                        # the sink source line.  CVI_7002 nominates bare
                        # 'execute' (Path C) to reach library-attribute chains
                        # (cls._db.aql.execute, CVE-2026-63489), but presence
                        # must only fire on AQL sites — the same bare name
                        # also matches every cursor/requests .execute() in
                        # the corpus (75 presence FPs on yeti).  Declaring
                        # presence_filter='aql' keeps classic execute sinks
                        # under full taint semantics while AQL execution
                        # sites report on presence.
                        _pf = getattr(matched_rule, 'presence_filter', None)
                        if _pf:
                            try:
                                if not re.search(_pf, main_input or ''):
                                    matched_rule = None
                                    continue
                            except re.error:
                                pass
                        _arg_desc = ", ".join(
                            filter(None, (
                                (sa.get('name') or '') + ((' (' + sa['type'] + ')') if sa.get('type') else '')
                                for sa in sink_args
                            ))
                        ) or '(no args)'
                        result = type('R', (), {
                            'is_controllable': True,
                            'code': 1,
                            'reason': "presence-of-sink: '%s' called with non-constant argument(s) %s; static taint unverifiable inside library boundary (parameter-controlled URL risk)" % (sink_name, _arg_desc),
                            'path': [],
                        })()
                        found_controllable = True

                    # 文件路径过滤：vendor/test/third-party 目录
                    vuln_file_path = _vattr(graph.vs[sink['vid']], 'file_path', '') or _vattr(graph.vs[sink['vid']], 'path', '')
                    if vuln_file_path:
                        vuln_file_norm = os.path.normpath(vuln_file_path)
                        # vendor 目录
                        if '/vendor/' in vuln_file_norm or vuln_file_norm.endswith(os.path.join('vendor', '')):
                            continue
                        # 第三方/捆绑代码目录（高特异性命名）
                        if any(seg + '/' in vuln_file_norm.replace(os.sep, '/')
                               for seg in ('a3rd', '3rdparty', 'third_party', 'thirdparty',
                                           'external_plugins', 'bower_components')):
                            continue
                        # site-packages (Python stdlib / third-party)
                        if '/site-packages/' in vuln_file_norm:
                            continue
                        # node_modules
                        if '/node_modules/' in vuln_file_norm:
                            continue
                        # Framework cache directories (generated/compiled code)
                        if any(cache_path in vuln_file_norm
                               for cache_path in ['/Runtime/Temp/', '/Runtime/Cache/',
                                                  '/storage/framework/views/',
                                                  '/storage/framework/cache/',
                                                  '/storage/logs/']):
                            continue
                        # .mvn/wrapper (Maven wrapper, third-party code)
                        if '.mvn' in vuln_file_norm:
                            continue
                        # jar_decompiled (decompiled JAR files, third-party)
                        if 'jar_decompiled' in vuln_file_norm:
                            continue
                        # test 目录
                        for test_path in ['/test/', '/tests/', '/unitTests/']:
                            if test_path in vuln_file_norm:
                                continue
                        # test 文件名: test_*.py, *_test.py, tests.py, *Test.java, *Tests.java, *.spec.js, *.test.js
                        vuln_fname = os.path.basename(vuln_file_norm).lower()
                        if (vuln_fname.startswith('test_') or
                            vuln_fname.startswith('test.') or
                            vuln_fname.endswith('_test.py') or
                            vuln_fname.endswith('_test.go') or
                            vuln_fname == 'tests.py' or
                            vuln_fname == 'tests.go' or
                            vuln_fname.endswith('test.java') or
                            vuln_fname.endswith('tests.java') or
                            vuln_fname.endswith('.spec.js') or
                            vuln_fname.endswith('.spec.ts') or
                            vuln_fname.endswith('.test.js') or
                            vuln_fname.endswith('.test.ts')):
                            continue

                    # Fix 149e (CVE-2026-63214): rule-matched sink with NO
                    # taint verdict (result is None — e.g. every arg was
                    # demoted to found_unconfirmed by the Fix 71/113 gates
                    # and is_unconfirm mode is off).  The old code crashed
                    # here ('NoneType' object has no attribute 'path'),
                    # the per-sink except swallowed it, and the row was
                    # silently LOST.  Skip with a debug breadcrumb instead.
                    if result is None:
                        logger.debug(
                            '[SCAN] [GRAPH] sink %s vid=%s matched rule but no '
                            'taint result (unconfirmed-only); skipping',
                            sink.get('name', ''), sink.get('vid'))
                        continue

                    # 构建污点传播链
                    decision = ReceiptDecision.from_analysis(result, selected_pending=selected_pending)
                    explanation = None
                    if (lang == 'php' and sink_name_lower in ('echo', 'print')
                            and str(matched_rule.svid) in ('1000', '10002')):
                        origin = analyzer._php_format_origin(sink['vid'])
                        if origin is not None:
                            result = origin
                        explanation = analyzer._php_choice_explanation(sink['vid'], result.path)
                    chain = []
                    for vid in result.path:
                        v = graph.vs[vid]
                        node_label = _vattr(v, 'label', '')
                        node_name = _vattr(v, 'name', '')
                        node_file = _vattr(v, 'file_path', '') or _vattr(v, 'path', '')
                        node_lineno = int(_vattr(v, 'lineno', 0) or 0)
                        chain.append((node_label, node_name, node_file, node_lineno, vid))

                    # 构建 VulnerabilityResult
                    sink_vid = sink['vid']
                    file_path = _vattr(graph.vs[sink_vid], 'file_path', '') or _vattr(graph.vs[sink_vid], 'path', '')
                    lineno = int(_vattr(graph.vs[sink_vid], 'lineno', 0) or 0)

                    vuln = VulnerabilityResult.from_match(
                        (file_path, lineno, sink_name),
                        svid=matched_rule.svid,
                        language=_vattr(graph.vs[sink_vid], 'language', '') or matched_rule.language,
                        rule_name=matched_rule.vulnerability,
                        author=matched_rule.author
                    )
                    decisions[vuln] = decision
                    vuln.analysis = explanation or result.reason
                    vuln.chain = chain
                    occurrence_vertices[vuln] = sink_vid
                    find_vulnerabilities.append(vuln)
                    logger.debug('[CVI-{cvi}] [GRAPH] Found: {sink}'.format(
                        cvi=matched_rule.svid, sink=sink_name))

                except Exception as e:
                    analysis_warnings.add('sink_analysis')
                    logger.debug('[SCAN] [GRAPH] Sink analysis error: %s\n%s', e, traceback.format_exc())
                    continue

            # Release analyzer indexes (~148MB) before next language iteration
            budget_tripped |= getattr(analyzer, '_pb_budget_tripped', False) is True
            del analyzer

            # ══ Fix 70k: sprintf-SQL sentinel sub-pass (fully isolated) ══
            # The sentinel sink family never touches the main loop's
            # analyzer, caches, or rule race — presence in the shared loop
            # deterministically flipped same-file echo verdicts on the
            # azuracast anchor.  Minimal dedicated handling here.
            if _probe_an is not None and _sprintf_sql_probe:
                try:
                    _sprintf_extra = _probe_an.find_sinks(sink_names=['sprintf#sql-sentinel'])
                    from web.index.models import Rules as _RulesM
                    _sqli_rule = None
                    for rule in lang_rule_list:
                        if str(getattr(rule, 'svid', '')) == '1006':
                            _sqli_rule = rule
                            break
                    if _sqli_rule is not None:
                        for sink in _sprintf_extra:
                            try:
                                _found = False
                                for arg_vid in sink.get('arg_vids', []):
                                    r = _probe_an.parameters_back(arg_vid)
                                    if r is not None and r.is_controllable:
                                        _found = True
                                        break
                                if not _found:
                                    continue
                                sink_vid = sink['vid']
                                file_path = _vattr(graph.vs[sink_vid], 'file_path', '') or _vattr(graph.vs[sink_vid], 'path', '')
                                lineno = int(_vattr(graph.vs[sink_vid], 'lineno', 0) or 0)
                                vuln = VulnerabilityResult.from_match(
                                    (file_path, lineno, 'sprintf'),
                                    svid=_sqli_rule.svid,
                                    language='php',
                                    rule_name=_sqli_rule.vulnerability,
                                    author=_sqli_rule.author,
                                )
                                vuln.analysis = r.reason
                                vuln.chain = [(str(c.get('step', '')), str(c.get('name', '')), file_path, lineno, int(c.get('vid', 0) or 0)) for c in (r.chain or [])[:4]]
                                decisions[vuln] = ReceiptDecision.from_analysis(r)
                                occurrence_vertices[vuln] = sink_vid
                                find_vulnerabilities.append(vuln)
                                logger.debug('[CVI-1006] [GRAPH] sprintf-SQL sentinel found: %s:%s', file_path, lineno)
                            except Exception as e:
                                analysis_warnings.add('sentinel_analysis')
                                logger.debug('[SCAN] sentinel sink error: %s', e)
                                continue
                except Exception as e:
                    analysis_warnings.add('sentinel_analysis')
                    logger.debug('[SCAN] sentinel sub-pass error: %s', e)
            budget_tripped |= getattr(_probe_an, '_pb_budget_tripped', False) is True

            # ══ Fix 114b: URL-attribute escape sentinel sub-pass (isolated) ══
            # CVE-2026-126451: escaped output inside a URL-loading attribute
            # literal (src='…') keeps URI schemes executable — the escape is
            # not a repair there.  Fully isolated from the main loop AND from
            # the sprintf sentinel analyzer (separate GraphAnalyzer, separate
            # decision cache — Fix 70k doctrine).
            if lang == 'php' and _url_attr_probe:
                _url_an = None
                try:
                    _url_an = GraphAnalyzer(graph, language=lang,
                                            source_registry=_make_source_registry(lang),
                                            framework_method_sinks=set())
                    _url_extra = _url_an.find_sinks(sink_names=['concat#url-attr-sentinel'])
                    if _url_extra:
                        from web.index.models import Rules as _RulesM2
                        _xss_rule = None
                        for _pref in ('1000', '10002'):
                            for rule in lang_rule_list:
                                if str(getattr(rule, 'svid', '')) == _pref:
                                    _xss_rule = rule
                                    break
                            if _xss_rule is not None:
                                break
                        if _xss_rule is not None:
                            for sink in _url_extra:
                                try:
                                    _found = False
                                    for arg_vid in sink.get('arg_vids', []):
                                        r = _url_an.parameters_back(arg_vid)
                                        if r is not None and r.is_controllable:
                                            _found = True
                                            break
                                    if not _found:
                                        continue
                                    sink_vid = sink['vid']
                                    file_path = _vattr(graph.vs[sink_vid], 'file_path', '') or _vattr(graph.vs[sink_vid], 'path', '')
                                    lineno = int(_vattr(graph.vs[sink_vid], 'lineno', 0) or 0)
                                    vuln = VulnerabilityResult.from_match(
                                        (file_path, lineno, 'concat'),
                                        svid=_xss_rule.svid,
                                        language='php',
                                        rule_name=_xss_rule.vulnerability,
                                        author=_xss_rule.author,
                                    )
                                    vuln.analysis = ('HTML-entity escape does not neutralize URI schemes in URL-attribute context; '
                                                     + (r.reason or ''))
                                    vuln.chain = [(str(c.get('step', '')), str(c.get('name', '')), file_path, lineno, int(c.get('vid', 0) or 0)) for c in (r.chain or [])[:4]]
                                    decisions[vuln] = ReceiptDecision.from_analysis(r)
                                    occurrence_vertices[vuln] = sink_vid
                                    find_vulnerabilities.append(vuln)
                                    logger.info('[CVI-%s] [GRAPH] url-attr escape sentinel found: %s:%s', _xss_rule.svid, file_path, lineno)
                                except Exception as e:
                                    analysis_warnings.add('sentinel_analysis')
                                    logger.debug('[SCAN] url-attr sentinel sink error: %s', e)
                                    continue
                except Exception as e:
                    analysis_warnings.add('sentinel_analysis')
                    logger.debug('[SCAN] url-attr sentinel sub-pass error: %s', e)
                budget_tripped |= getattr(_url_an, '_pb_budget_tripped', False) is True

            # ══ Fix 159: quoted-attribute no-quotes-escaper sentinel ══
            # CVE-2026-103935: text() (htmlspecialchars ENT_NOQUOTES) inside
            # value="…" leaves `"` alive, so the stored value breaks out of
            # the quoted attribute — the escape is not a repair there.  Fully
            # isolated analyzer (Fix 70k doctrine); the attribute-context
            # regex runs here because only the scanner can read the raw
            # template line (the HTML around the PHP island is not in the
            # graph).
            if lang == 'php' and _url_attr_probe:
                _nq_an = None
                try:
                    _nq_an = GraphAnalyzer(graph, language=lang,
                                           source_registry=_make_source_registry(lang),
                                           framework_method_sinks=set())
                    _nq_extra = _nq_an.find_sinks(sink_names=['echo#attr-noquotes-sentinel'])
                    if _nq_extra:
                        _xss_rule2 = None
                        for _pref in ('1000', '10002'):
                            for rule in lang_rule_list:
                                if str(getattr(rule, 'svid', '')) == _pref:
                                    _xss_rule2 = rule
                                    break
                            if _xss_rule2 is not None:
                                break
                        if _xss_rule2 is not None:
                            # attribute-open directly followed (inside the
                            # quoted value) by the PHP echo island whose
                            # echoed expression is THIS sink's escaper call
                            # (name=…<?php echo text( — the [^"'] span cannot
                            # cross a closing quote, and the callee anchor
                            # prevents a different echo island on the same
                            # line from supplying the context, so text-node
                            # contexts like textarea bodies never match).
                            for sink in _nq_extra:
                                try:
                                    _esc_name = str(sink.get('escaper') or 'text')
                                    _attr_open = re.compile(
                                        r'''[a-zA-Z_:][-\w:.]*\s*=\s*["'][^"']{0,120}<\?php\s+(?:echo|print)\s+''' + re.escape(_esc_name) + r'''\s*\(''')
                                    sink_vid = sink['vid']
                                    file_path = _vattr(graph.vs[sink_vid], 'file_path', '') or _vattr(graph.vs[sink_vid], 'path', '')
                                    lineno = int(_vattr(graph.vs[sink_vid], 'lineno', 0) or 0)
                                    # gate 3: raw template line must place the
                                    # echo inside a quoted attribute value
                                    raw_line = None
                                    try:
                                        _fp = file_path if os.path.isabs(file_path) else os.path.join(target_directory, file_path)
                                        with open(_fp, 'r', encoding='utf-8', errors='replace') as fh:
                                            for i, ln in enumerate(fh, 1):
                                                if i == lineno:
                                                    raw_line = ln
                                                    break
                                                if i > lineno:
                                                    break
                                    except Exception:
                                        raw_line = None
                                    if raw_line is None or not _attr_open.search(raw_line):
                                        continue
                                    _found = False
                                    for arg_vid in sink.get('arg_vids', []):
                                        r = _nq_an.parameters_back(arg_vid)
                                        if r is not None and r.is_controllable:
                                            _found = True
                                            break
                                    if not _found:
                                        continue
                                    vuln = VulnerabilityResult.from_match(
                                        (file_path, lineno, 'echo'),
                                        svid=_xss_rule2.svid,
                                        language='php',
                                        rule_name=_xss_rule2.vulnerability,
                                        author=_xss_rule2.author,
                                    )
                                    vuln.analysis = ('ENT_NOQUOTES escape does not neutralize quote breakout in quoted-attribute context; '
                                                     + (r.reason or ''))
                                    vuln.chain = [(str(c.get('step', '')), str(c.get('name', '')), file_path, lineno, int(c.get('vid', 0) or 0)) for c in (r.chain or [])[:4]]
                                    decisions[vuln] = ReceiptDecision.from_analysis(r)
                                    occurrence_vertices[vuln] = sink_vid
                                    find_vulnerabilities.append(vuln)
                                    logger.info('[CVI-%s] [GRAPH] attr-noquotes escape sentinel found: %s:%s', _xss_rule2.svid, file_path, lineno)
                                except Exception as e:
                                    analysis_warnings.add('sentinel_analysis')
                                    logger.debug('[SCAN] attr-noquotes sentinel sink error: %s', e)
                                    continue
                except Exception as e:
                    analysis_warnings.add('sentinel_analysis')
                    logger.debug('[SCAN] attr-noquotes sentinel sub-pass error: %s', e)
                budget_tripped |= getattr(_nq_an, '_pb_budget_tripped', False) is True

    # ── Framework-dependency rules (independent of graph) ──
    if _fw_dep_rules:
        from utils.pom_parser import check_framework_dependency, search_code_patterns
        try:
            for rule in _fw_dep_rules:
                if rule.status is False:
                    continue
                fw_deps = getattr(rule, 'framework_deps', [])
                config_patterns = getattr(rule, 'config_patterns', [])
                exclude_patterns = getattr(rule, 'exclude_patterns', [])
                for dep_config in fw_deps:
                    try:
                        matched_deps = check_framework_dependency(target_directory, dep_config)
                        for matched in matched_deps:
                            pom_path = matched['pom']
                            version = matched['version']
                            cve = matched.get('cve', '')
                            desc = matched.get('description', '')
                            if config_patterns:
                                config_files = search_code_patterns(target_directory, config_patterns)
                                if not config_files:
                                    continue
                            if exclude_patterns:
                                exclude_files = search_code_patterns(target_directory, exclude_patterns)
                                if exclude_files:
                                    continue
                            match_text = f"{dep_config['group_id']}:{dep_config['artifact_id']}:{version}"
                            if cve:
                                match_text += f" ({cve})"
                            vuln = VulnerabilityResult.from_match(
                                (pom_path, '0', match_text),
                                svid=rule.svid,
                                language=rule.language,
                                rule_name=rule.vulnerability,
                                author=rule.author
                            )
                            vuln.analysis = f'Framework dependency: {match_text}'
                            vuln.chain = [('Dependency', match_text, pom_path, 0, None)]
                            find_vulnerabilities.append(vuln)
                            logger.info('[CVI-%s] [FRAMEWORK] Found: %s', rule.svid, match_text)
                    except Exception as e:
                        logger.debug('[CVI-%s] [FRAMEWORK] Error: %s', rule.svid, e)
        except Exception as e:
            logger.warning('[SCAN] [FRAMEWORK] Framework-dependency scan failed: %s', e)

    # ── File-pattern rules (independent of graph — file name + content match) ──
    if _file_pattern_rules:
        _fp_scan_count = 0
        for root_dir, dirs, files in os.walk(target_directory):
            dirs[:] = [d for d in dirs if d.lower() not in ('vendor', 'node_modules', '.git', '__pycache__', 'build', 'target', '.idea')]
            for fn in files:
                fp_path = os.path.join(root_dir, fn)
                try:
                    with open(fp_path, 'r', encoding='utf-8', errors='replace') as fp_file:
                        content = fp_file.read()
                except Exception:
                    continue
                for rule in _file_pattern_rules:
                    if rule.status is False:
                        continue
                    # File name matching (rule.file_pattern regex against filename)
                    file_pattern = getattr(rule, 'file_pattern', None)
                    if file_pattern:
                        try:
                            if not re.search(file_pattern, fn):
                                continue
                        except Exception:
                            continue
                    # Content matching — 同文件同模式去重
                    pattern = getattr(rule, 'match', None)
                    if not pattern:
                        continue
                    try:
                        compiled = re.compile(pattern)
                    except Exception:
                        continue
                    _fp_seen_in_file: set[str] = set()  # (rule_svid, file, matched_text) 去重
                    for m in compiled.finditer(content):
                        lineno = content[:m.start()].count('\n') + 1
                        matched_text = m.group(0)
                        # main() 二次筛选
                        main_input = matched_text
                        try:
                            source_lines = content.split('\n')
                            if 0 < lineno <= len(source_lines):
                                main_input = source_lines[lineno - 1].strip()
                        except Exception:
                            pass
                        if hasattr(rule, 'main') and callable(rule.main):
                            try:
                                mr = rule.main(main_input)
                                if mr is False:
                                    continue
                            except Exception:
                                pass
                        # vendor/test 路径过滤
                        norm_path = os.path.normpath(fp_path)
                        if '/vendor/' in norm_path or '/test/' in norm_path or '/tests/' in norm_path:
                            continue
                        # 同文件同 matched_text 去重（如 ${criterion.condition} 在一个 Mapper 中出现多次）
                        _dedup_key = matched_text
                        if _dedup_key in _fp_seen_in_file:
                            continue
                        _fp_seen_in_file.add(_dedup_key)
                        vuln = VulnerabilityResult.from_match(
                            (fp_path, lineno, matched_text),
                            svid=rule.svid,
                            language=rule.language,
                            rule_name=rule.vulnerability,
                            author=getattr(rule, 'author', 'KunLun-M')
                        )
                        vuln.analysis = f'File pattern: {matched_text}'
                        vuln.chain = [('Pattern', matched_text, fp_path, lineno, None)]
                        find_vulnerabilities.append(vuln)
                        _fp_scan_count += 1
                        logger.info('[CVI-%s] [FILE-PATTERN] Found: %s:%d - %s', rule.svid, fp_path, lineno, matched_text)
        if _fp_scan_count:
            logger.info('[SCAN] [FILE-PATTERN] Found %d file pattern matches', _fp_scan_count)

    # 写入数据库（复用旧逻辑）
    trigger_rules = {str(x.id) for x in find_vulnerabilities if x.id}
    decision_log = []
    for item in find_vulnerabilities:
        decision = decisions.get(item) or ReceiptDecision('rule', 'rule_match', False)
        item.apply_decision(decision)
        detail = dict(code=decision.code, basis=decision.basis, pending=item.is_unconfirmed)
        if item.language == 'php':
            detail['entry'] = ('default' if not php_entry_file else
                               'explicit' if item.file_path and os.path.realpath(item.file_path)
                               == os.path.realpath(php_entry_file) else 'other')
        decision_log.append(detail)
    if shape != 'damaged':
        _persist_graph_results(a_sid, target_directory, language, find_vulnerabilities,
                               quiet_context, occurrence_vertices, source_files, sources)

    graph_issue = graph_build_issue(graph)
    attrs = graph.attributes() if graph is not None else ()
    analysis_limited = bool(analysis_warnings or budget_tripped)
    complete = shape != 'damaged' and (not graph_required or not (graph_issue or analysis_limited))
    scope = graph['scope_evidence'] if 'scope_evidence' in attrs else None
    if scope and any(item.get('diagnostics') or item.get('edge_failure')
                     for item in scope['files'].values()):
        complete = False
    if coverage_only and (scope is None or scope.get('failed')):
        complete = False
        graph_issue = graph_issue or 'scope_incomplete'
    coverage = {
        'complete': complete,
        'graph_required': graph_required,
        'analysis_state': ('not_required' if not graph_required else
                           'failed' if analysis_warnings or shape == 'damaged' else
                           'limited' if budget_tripped else
                           'skipped' if shape in ('empty', 'files', 'unavailable') else 'finished'),
        'graph_issue': graph_issue,
        'applicable_files': graph['applicable_files'] if 'applicable_files' in attrs else None,
        'incomplete_files': graph['incomplete_files'] if 'incomplete_files' in attrs else None,
        'edges_complete': graph['edges_complete'] if 'edges_complete' in attrs else None,
        'graph': graph_state,
        'graph_source': graph_source,
        'cache_scan_id': cache_source if type(cache_source) is int and cache_source > 0 else None,
        'php_incomplete_files': php_incomplete,
        'pb_budget_tripped': budget_tripped,
        'analysis_warnings': sorted(analysis_warnings),
    }
    if scope is not None:
        coverage['scope'] = {k: v for k, v in scope.items() if k != 'files'}
        if shape == 'files':
            coverage['scope']['file_only'] = True
        from tools.receipt_evidence import scope_state
        coverage['scope']['state'] = scope_state(scope)
        # 是否需要图分析不改变文件实际处理范围，执行退出仍依据原 complete。
        if complete and coverage['scope']['state'] in ('partial', 'skipped'):
            coverage.update(complete=False, execution_complete=True)
    if 'archives' in attrs:
        archives = coverage['archives'] = graph['archives']
        if 'archive_missing_output' in attrs or any(row['status']=='failed' for row in archives.values()):
            complete = False
            graph_issue = 'archive_incomplete'
            coverage.update(complete=False, graph_issue=graph_issue)
        elif complete and any(row['status']=='partial' for row in archives.values()):
            coverage.update(complete=False, execution_complete=True)
    if 'semantic_unknowns' in attrs:
        coverage['semantic_unknowns'] = graph['semantic_unknowns']
    if 'parse_notes' in attrs:
        coverage['repaired_files'] = len(graph['parse_notes'])
    if decision_log:
        coverage['pending_count'] = sum(d['pending'] for d in decision_log)
    if php_entry_file:
        coverage['php_entry_explicit'] = True
    logger.info('[SCAN] [COVERAGE] %s', json.dumps(coverage, separators=(',', ':')))
    if s_sid is not None:
        Running(s_sid).data({
            'code': 1001 if complete else 1002,
            'msg': 'scan finished' if complete else (graph_issue or 'analysis_incomplete'),
            'result': {
                'vulnerabilities': [x.__dict__ for x in find_vulnerabilities],
                'decisions': decision_log,
                'language': ",".join(languages),
                'framework': framework,
                'extension': extension_count,
                'file': file_count,
                'push_rules': len(rules),
                'trigger_rules': len(trigger_rules),
                'coverage': coverage,
                **({'scope_files': scope['files']} if scope is not None else {}),
                'target_directory': target_directory
            }
        })
    _report_dead_code_skips()  # Fix 58b: scan() end-of-scan summary
    return complete


def oldscan(target_directory, a_sid=None, s_sid=None, special_rules=None, language=None, framework=None, file_count=0,
            extension_count=0, files=None, tamper_name=None, is_unconfirm=False):
    raise RuntimeError(
        "oldscan() is DEPRECATED. All scans must use the graph-based scan() engine. "
        "This legacy regex-based engine is no longer callable.")
    r = Rule(language)
    vulnerabilities = r.vulnerabilities
    rules = r.rules(special_rules)
    find_vulnerabilities = []
    newcore_function_list = {}

    # 预加载框架 extra_sinks 并生成虚拟规则注入 rules 队列
    virtual_rule_count = 0
    if language and target_directory:
        try:
            from rules.tamper._loader import detect_frameworks, merge_framework_config, load_base_config
            from utils.api import VirtualRule
            import types as _types
            # language may be a list (e.g. ['php', 'javascript'])
            languages = language if isinstance(language, list) else [language]
            for lang in languages:
                lang_lower = lang.lower() if isinstance(lang, str) else str(lang).lower()
                detected = detect_frameworks(lang_lower, target_directory)
                if detected:
                    repair_tmp, controlled_tmp = load_base_config(lang_lower)
                    for fw_mod in detected:
                        extra = merge_framework_config(repair_tmp, controlled_tmp, fw_mod)
                        if extra:
                            for pattern, svids in extra.items():
                                for svid in svids:
                                    # 从已有规则获取漏洞描述和等级
                                    vuln_desc = ""
                                    vuln_level = 0
                                    for rule_key in rules:
                                        try:
                                            r = getattr(rules[rule_key], rule_key)
                                            rc = r()
                                            if rc.svid == svid:
                                                vuln_desc = rc.vulnerability
                                                vuln_level = rc.level
                                                break
                                        except:
                                            pass

                                    # 生成虚拟规则类（包装为假模块以兼容 getattr 结构）
                                    vw_name = "VW_{}_{}".format(svid, virtual_rule_count)
                                    vw_class = type(vw_name, (VirtualRule,), {
                                        '__init__': lambda self, _p=pattern, _s=svid, _l=lang_lower, _d=vuln_desc, _vl=vuln_level: VirtualRule.__init__(self, _p, _s, _l, _d, level=_vl)
                                    })
                                    vw_module = _types.ModuleType(vw_name)
                                    setattr(vw_module, vw_name, vw_class)
                                    rules[vw_name] = vw_module
                                    virtual_rule_count += 1
                                    logger.info('[CVI-{cvi}] [VIRTUAL] EXTRA_SINK: {p} (framework: {fw})'.format(
                                        cvi=svid, p=pattern, fw=getattr(fw_mod, 'FRAMEWORK_NAME', '?')))
        except Exception as e:
            logger.debug('[SCAN] extra_sinks virtual-rule generation error: {e}'.format(e=e))

    def store(result):
        if result is not None and isinstance(result, list) is True:
            for res in result:
                find_vulnerabilities.append(res)
        else:
            logger.debug('[SCAN] [STORE] Not found vulnerabilities on this rule!')

    async def start_scan(target_directory, rule, files, language, tamper_name):
        result = scan_single(target_directory, rule, files, language, tamper_name, is_unconfirm, newcore_function_list)
        store(result)

    if len(rules) == 0:
        logger.critical('no rules!')
        return False
    logger.info('[PUSH] {rc} Rules'.format(rc=len(rules)))
    if virtual_rule_count > 0:
        logger.info('[PUSH] {n} Virtual Rules from EXTRA_SINKS'.format(n=virtual_rule_count))
    push_rules = []
    scan_list = []

    for idx, single_rule in enumerate(sorted(rules.keys())):

        # init rule class
        r = getattr(rules[single_rule], single_rule)
        rule = r()

        if rule.status is False and len(rules) != 1:
            logger.info('[CVI_{cvi}] [STATUS] OFF, CONTINUE...'.format(cvi=rule.svid))
            continue
        # SR(Single Rule)
        logger.debug("""[PUSH] [CVI_{cvi}] {idx}.{vulnerability}({language})""".format(
            cvi=rule.svid,
            idx=idx,
            vulnerability=rule.vulnerability,
            language=rule.language
        ))
        # result = scan_single(target_directory, rule, files, language, tamper_name)
        scan_list.append(start_scan(target_directory, rule, files, language, tamper_name))
        # store(result)

    # Python 3.11+ no longer recommends manual global event-loop management.
    # Use asyncio.run for compatibility with modern Python (including 3.13+).
    async def _run_scan_list(tasks):
        await asyncio.gather(*tasks)

    asyncio.run(_run_scan_list(scan_list))

    # print
    data = []
    data2 = []
    trigger_rules = []
    chain_writer = ChainWriter(a_sid, quiet_context)
    if a_sid:
        persist_results(a_sid,target_directory,find_vulnerabilities,chain_writer,producer='replay')
    for idx, x in enumerate(find_vulnerabilities):

        db_params = x.to_db_params(target_directory=target_directory)
        trigger = db_params['vulfile_path']
        code_content = db_params['source_code']
        commit = u'@{author}'.format(author=x.commit_author)
        row = [idx + 1, x.id, x.rule_name, x.language, trigger, commit,
               code_content, x.analysis]
        row2 = [idx + 1, x.chain]

        if not a_sid:
            sr = check_update_or_new_scanresult(scan_task_id=a_sid,is_active=True,**db_params)
            if sr:
                chain_writer.append(sr.id,x.chain)

        data.append(row)
        data2.append(row2)

    for new_function_name in newcore_function_list:
        # add new evil func in database
        for svid in newcore_function_list[new_function_name]["svid"]:
            if new_function_name and newcore_function_list[new_function_name]["origin_func_name"]:

                nf = NewEvilFunc(svid=svid, scan_task_id=get_scan_id(), func_name=new_function_name,
                                 origin_func_name=newcore_function_list[new_function_name]["origin_func_name"])
                nf.save()

    # completed running data
    if s_sid is not None:
        Running(s_sid).data({
            'code': 1001,
            'msg': 'scan finished',
            'result': {
                'vulnerabilities': [x.__dict__ for x in find_vulnerabilities],
                'language': ",".join(language),
                'framework': framework,
                'extension': extension_count,
                'file': file_count,
                'push_rules': len(rules),
                'trigger_rules': len(trigger_rules),
                'target_directory': target_directory
            }
        })
    return True


# Legacy alias — no longer imported anywhere
old_scan = oldscan


class SingleRule(object):
    """DEPRECATED: Legacy single-rule regex engine. Use graph-based scan() instead."""
    def __init__(self, target_directory, single_rule, files, language=None, tamper_name=None, is_unconfirm=False,
                 newcore_function_list=None):
        raise RuntimeError(
            "SingleRule is DEPRECATED. All scans must use the graph-based scan() engine.")
        self.target_directory = target_directory
        self.sr = single_rule
        self.files = files
        self.languages = language
        self.lan = self.sr.language.lower()
        self.tamper_name = tamper_name
        self.is_unconfirm = is_unconfirm
        # Single Rule Vulnerabilities
        """
        [
            vr
        ]
        """
        self.rule_vulnerabilities = []

        # new core function list
        self.newcore_function_list = newcore_function_list or {}

        logger.info("[!] Start scan [CVI-{sr_id}]".format(sr_id=self.sr.svid))

    def origin_results(self):
        logger.debug('[ENGINE] [ORIGIN] match-mode {m}'.format(m=self.sr.match_mode))

        # grep
        if self.sr.match_mode == const.mm_regex_only_match:
            # 当所有match都满足时成立，当单一unmatch满足时，不成立
            matchs = self.sr.match
            unmatchs = self.sr.unmatch
            result = []
            new_result = []
            old_result = 0

            try:
                if matchs:
                    f = FileParseAll(self.files, self.target_directory, language=self.lan)

                    for match in matchs:

                        new_result = f.multi_grep(match)

                        if old_result == 0:
                            old_result = new_result
                            result = new_result
                            continue

                        old_result = result
                        result = []

                        for old_vul in old_result:
                            for new_vul in new_result:
                                if new_vul[0] == old_vul[0]:
                                    result.append(old_vul)

                    for unmatch in unmatchs:
                        uresults = f.multi_grep(unmatch)

                        for uresult in uresults:
                            for vul in result:
                                if vul[0] == uresult[0]:
                                    result.remove(vul)

                else:
                    result = None
            except Exception as e:
                logger.debug('match exception ({e})'.format(e=e))
                logger.debug(traceback.format_exc())
                return None

        elif self.sr.match_mode == const.mm_regex_param_controllable:
            # 自定义匹配，调用脚本中的匹配函数匹配参数
            match = self.sr.match

            try:
                if match:
                    f = FileParseAll(self.files, self.target_directory, language=self.lan)
                    result = f.grep(match)
                else:
                    result = None
            except Exception as e:
                logger.debug('match exception ({e})'.format(e=e))
                logger.debug(traceback.format_exc())
                return None

        elif self.sr.match_mode in (const.mm_function_param_controllable,
                                     const.mm_java_function_param_controllable):
            # 函数匹配，直接匹配敏感函数，然后处理敏感函数的参数即可
            # param controllable
            
            match = None
            
            if hasattr(self.sr, 'match') and self.sr.match:
                if self.sr.match_mode == const.mm_java_function_param_controllable:
                    # Java 专用模式：match 字段直接作为 grep 正则，不套 fpc 模板
                    match = self.sr.match
                elif (hasattr(self.sr, 'vul_function') and
                      isinstance(self.sr.vul_function, list) and
                      len(self.sr.vul_function) > 0):
                    # 有 vul_function → match 作为完整正则
                    match = self.sr.match
                else:
                    # 传统 PHP/JS 模式：match 是函数名，用 fpc 模板
                    if '|' in self.sr.match:
                        match = const.fpc_multi.replace('[f]', self.sr.match)
                        if self.sr.keyword == 'is_echo_statement':
                            match = const.fpc_echo_statement_multi.replace('[f]', self.sr.match)
                    else:
                        match = const.fpc_single.replace('[f]', self.sr.match)
                        if self.sr.keyword == 'is_echo_statement':
                            match = const.fpc_echo_statement_single.replace('[f]', self.sr.match)

                    if self.sr.language.lower() == "javascript":
                        match = const.fpc_loose.replace('[f]', self.sr.match)

            try:
                if match:
                    f = FileParseAll(self.files, self.target_directory, language=self.lan)
                    
                    # match 可能是字符串或列表
                    if isinstance(match, list):
                        # 多条正则，分别 grep 合并去重
                        all_results = []
                        seen = set()
                        for m in match:
                            r = f.grep(m)
                            if r:
                                for item in r:
                                    if item not in seen:
                                        seen.add(item)
                                        all_results.append(item)
                        result = all_results if all_results else None
                    else:
                        result = f.grep(match)

                else:
                    result = None
            except Exception as e:
                logger.debug('match exception ({e})'.format(e=e))
                logger.debug(traceback.format_exc())
                return None

            # AST-based sink finding for indirect call detection
            try:
                if hasattr(self.sr, 'match') and self.sr.match:
                    from core.utils import parse_sink_names, SinkName as _SinkName
                    # 优先使用 vul_function（干净函数名列表）构建 sink_names
                    # C/Go 等语言的 match 是正则表达式，parse_sink_names 无法正确解析
                    if _get_rule_sink_names_list(self.sr):
                        sink_names = _get_rule_sink_names_list(self.sr)
                    else:
                        sink_names = parse_sink_names(self.sr.match)
                    if sink_names:
                        # self.files 是 dict 格式 {('.php', {'count': N, 'list': [paths]})}
                        # 需要用 file_list_parse 提取实际文件路径列表
                        scan_file_list = file_list_parse(self.files, language=self.lan)
                        if scan_file_list:
                            # 按语言选择对应的 find_sinks
                            _find_sinks_fn = {
                                'php': php_find_sinks,
                                'python': python_find_sinks,
                                'java': java_find_sinks,
                                'javascript': js_find_sinks,
                                'go': go_find_sinks,
                                'c': c_find_sinks,
                                'typescript': ts_find_sinks,
                            }.get(self.lan)
                            if _find_sinks_fn:
                                indirect_sinks = _find_sinks_fn(sink_names, scan_file_list)
                                if indirect_sinks:
                                    for sink_info in indirect_sinks:
                                        if sink_info['is_indirect']:
                                            file_path = sink_info['file_path']
                                            lineno = str(sink_info['lineno'])
                                            callee = sink_info['callee_name']
                                            matched_text = '{callee}()'.format(callee=callee)
                                            # 构造 indirect_map: 变量名 -> 实际 sink 函数名
                                            matched_sink = sink_info.get('matched_sink')
                                            indirect_map = {}
                                            if matched_sink:
                                                from core.utils import SinkName
                                                sink_name = '{cls}.{method}'.format(
                                                    cls=matched_sink.class_, method=matched_sink.method
                                                ) if matched_sink.class_ else matched_sink.method
                                                indirect_map = {callee: sink_name}

                                            indirect_result = {
                                                'file_path': file_path,
                                                'lineno': lineno,
                                                'matched_text': matched_text,
                                                'node': sink_info['node'],
                                                'is_indirect': True,
                                                'sink_info': sink_info,
                                                'indirect_map': indirect_map,
                                            }
                                            if result is None:
                                                result = []
                                            if isinstance(result, list):
                                                result.append(indirect_result)
            except Exception as e:
                logger.debug('find_sinks exception ({e})'.format(e=e))
                logger.debug(traceback.format_exc())

        elif self.sr.match_mode == const.mm_regex_return_regex:
            # 回馈式正则匹配，将匹配到的内容返回，然后合入正则表达式

            matchs = self.sr.match
            unmatchs = self.sr.unmatch
            matchs_name = self.sr.match_name
            black_list = self.sr.black_list

            result = []

            try:
                f = FileParseAll(self.files, self.target_directory, language=self.lan)

                result = f.multi_grep_name(matchs, unmatchs, matchs_name, black_list)
                if not result:
                    result = None
            except Exception as e:
                logger.debug('match exception ({e})'.format(e=e))
                logger.debug(traceback.format_exc())
                return None

        elif self.sr.match_mode == const.sp_crx_keyword_match:
            # 针对crx研究的keyword匹配，先以sp crx作为入口，逐渐思考普适性

            keyword = self.sr.keyword
            match = self.sr.match
            unmatch = self.sr.unmatch

            result = []

            try:
                f = FileParseAll(self.files, self.target_directory, language=self.lan)

                result = f.special_crx_keyword_match(keyword, match, unmatch)
                if not result:
                    result = None
            except Exception as e:
                logger.debug('match exception ({e})'.format(e=e))
                logger.debug(traceback.format_exc())
                return None

        elif self.sr.match_mode == const.file_path_regex_match:
            # 针对敏感文件名的匹配检查

            match = self.sr.match

            result = []

            try:
                f = FileParseAll(self.files, self.target_directory, language=self.lan)

                result = f.find_keyword_file_or_path(match)
                if not result:
                    result = None
            except Exception as e:
                logger.debug('match exception ({e})'.format(e=e))
                logger.debug(traceback.format_exc())
                return None

        elif self.sr.match_mode == const.mm_framework_dependency:
            # 框架依赖版本检测: 解析 pom.xml/build.gradle, 版本范围匹配 + 配置特征二次确认
            from utils.pom_parser import check_framework_dependency, search_code_patterns

            result = []

            try:
                framework_deps = getattr(self.sr, 'framework_deps', [])
                config_patterns = getattr(self.sr, 'config_patterns', [])
                exclude_patterns = getattr(self.sr, 'exclude_patterns', [])

                for dep_config in framework_deps:
                    matched_deps = check_framework_dependency(self.target_directory, dep_config)

                    for matched in matched_deps:
                        pom_path = matched['pom']
                        version = matched['version']
                        cve = matched.get('cve', '')
                        desc = matched.get('description', '')

                        # 二次确认: config_patterns
                        if config_patterns:
                            config_files = search_code_patterns(self.target_directory, config_patterns)
                            if not config_files:
                                logger.debug(f'[FRAMEWORK] config patterns not found, skip {cve}')
                                continue

                        # 排除检查: exclude_patterns
                        if exclude_patterns:
                            exclude_files = search_code_patterns(self.target_directory, exclude_patterns)
                            if exclude_files:
                                logger.debug(f'[FRAMEWORK] exclude patterns found, skip {cve}')
                                continue

                        # 格式化为统一的 result tuple: (file_path, line_number, match_text)
                        match_text = f"{dep_config['group_id']}:{dep_config['artifact_id']}:{version}"
                        if cve:
                            match_text += f" ({cve})"
                        result.append((pom_path, "0", match_text))

                if not result:
                    result = None
            except Exception as e:
                logger.debug(f'framework-dependency match exception ({e})')
                logger.debug(traceback.format_exc())
                return None

        else:
            logger.warning('Exception match mode: {m}'.format(m=self.sr.match_mode))
            result = None

        try:
            result = result.decode('utf-8')
        except AttributeError as e:
            pass

        return result

    def process(self):
        """
        Process Single Rule
        :return: SRV(Single Rule Vulnerabilities)
        """
        origin_results = self.origin_results()
        # exists result
        if origin_results == '' or origin_results is None:
            logger.debug('[CVI-{cvi}] [ORIGIN] NOT FOUND!'.format(cvi=self.sr.svid))
            return None
        else:
            pass

        # framework-dependency 模式: 直接生成结果，不需要 AST 分析
        if self.sr.match_mode == const.mm_framework_dependency:
            for index, origin_vulnerability in enumerate(origin_results):
                vulnerability = VulnerabilityResult.from_match(origin_vulnerability, svid=self.sr.svid,
                                                                language=self.sr.language,
                                                                rule_name=self.sr.vulnerability,
                                                                author=self.sr.author)
                if vulnerability:
                    cve_info = origin_vulnerability[2] if len(origin_vulnerability) > 2 else ''
                    vulnerability.analysis = f"Framework dependency vulnerability: {cve_info}"
                    vulnerability.chain = [("Dependency", cve_info, origin_vulnerability[0], 0)]
                    self.rule_vulnerabilities.append(vulnerability)
            logger.debug('[CVI-{cvi}] {vn} Vulnerabilities: {count}'.format(cvi=self.sr.svid, vn=self.sr.vulnerability,
                                                                            count=len(self.rule_vulnerabilities)))
            return self.rule_vulnerabilities

        origin_vulnerabilities = origin_results

        # 分离间接调用结果和直接调用结果
        direct_results = []
        indirect_results = []
        if origin_vulnerabilities:
            for ov in origin_vulnerabilities:
                if isinstance(ov, dict) and ov.get('is_indirect'):
                    indirect_results.append(ov)
                else:
                    direct_results.append(ov)

        # 将间接调用结果转换为 tuple 格式，追加到直接调用结果中
        # 统一走 Core.scan() 的 CAST 验证流程，避免误报
        indirect_indices = []
        for ir in indirect_results:
            try:
                indirect_indices.append(len(direct_results))
                indirect_tuple = (
                    ir['file_path'],
                    ir['lineno'],
                    ir['matched_text'],
                    ir.get('indirect_map', {}),
                )
                direct_results.append(indirect_tuple)
                logger.debug('[CVI-{cvi}] [INDIRECT] Queued for CAST check: {call}'.format(
                    cvi=self.sr.svid, call=ir['matched_text']))
            except Exception as e:
                logger.debug('indirect call exception ({e})'.format(e=e))
                logger.debug(traceback.format_exc())

        # 直接调用结果 + 间接调用结果统一走 CAST 验证
        origin_vulnerabilities = direct_results
        for index, origin_vulnerability in enumerate(origin_vulnerabilities):
            try:
                logger.debug(
                    '[CVI-{cvi}] [ORIGIN] {line}'.format(cvi=self.sr.svid, line=": ".join(list(origin_vulnerability))))
            except Exception:
                pass
            if origin_vulnerability == ():
                logger.debug(' > continue...')
                continue
            vulnerability = VulnerabilityResult.from_match(origin_vulnerability, svid=self.sr.svid,
                                                            language=self.sr.language,
                                                            rule_name=self.sr.vulnerability,
                                                            author=self.sr.author)
            if vulnerability is None:
                logger.debug('Not vulnerability, continue...')
                continue
            is_test = False
            try:
                datas = Core(self.target_directory, vulnerability, self.sr, 'project name',
                             ['whitelist1', 'whitelist2'], test=is_test, index=index,
                             files=self.files, languages=self.languages, tamper_name=self.tamper_name,
                             is_unconfirm=self.is_unconfirm).scan()

                data = ""

                if len(datas) == 3:
                    is_vulnerability, reason, data = datas

                    if "New Core" not in reason:
                        code = "Code: {}".format(origin_vulnerability[2].strip(" "))
                        file_path = os.path.normpath(origin_vulnerability[0])
                        data.insert(1, ("NewScan", code, origin_vulnerability[0], origin_vulnerability[1]))

                elif len(datas) == 2:
                    is_vulnerability, reason = datas
                else:
                    is_vulnerability, reason = False, "Unpack error"

                if is_vulnerability:
                    logger.debug('[CVI-{cvi}] [RET] Found {code}'.format(cvi=self.sr.svid, code=reason))
                    vulnerability.analysis = reason
                    vulnerability.chain = data
                    if index in indirect_indices:
                        vulnerability.analysis = "Arbitrary-function-call"
                        logger.debug('[CVI-{cvi}] [INDIRECT] CAST verified arbitrary function call'.format(
                            cvi=self.sr.svid))
                    self.rule_vulnerabilities.append(vulnerability)
                else:
                    if index in indirect_indices:
                        pass  # 间接调用 CAST 失败，静默跳过
                    if reason == 'New Core':  # 新的规则

                        logger.debug('[CVI-{cvi}] [NEW-VUL] New Rules init'.format(cvi=self.sr.svid))
                        new_rule_vulnerabilities = NewCore(self.sr, self.target_directory, data, self.files, 0,
                                                           languages=self.languages, tamper_name=self.tamper_name,
                                                           is_unconfirm=self.is_unconfirm,
                                                           newcore_function_list=self.newcore_function_list)

                        if not new_rule_vulnerabilities:
                            pass
                        elif len(new_rule_vulnerabilities) > 0:
                            self.rule_vulnerabilities.extend(new_rule_vulnerabilities)

                    else:
                        logger.debug('Not vulnerability: {code}'.format(code=reason))
            except Exception as e:
                logger.debug('[CVI-{cvi}] Exception processing result: {exc}'.format(
                    cvi=self.sr.svid, exc=e))
                continue
        logger.debug('[CVI-{cvi}] {vn} Vulnerabilities: {count}'.format(cvi=self.sr.svid, vn=self.sr.vulnerability,
                                                                        count=len(self.rule_vulnerabilities)))
        return self.rule_vulnerabilities
