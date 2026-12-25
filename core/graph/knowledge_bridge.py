"""Knowledge bridge — 图构建阶段的 taint enrichment。

在 DFG 边生成之后、图分析之前，遍历所有 function 节点，
查询知识库（TraceCache / SourceRegistry / 函数摘要），
将污染传播行为标注为节点属性：

    - function 节点: taint_type = "source" | "safe" | "passthrough"
    - function 节点: taint_passthrough = [0, 2, ...]  （passthrough 时，常驻属性）
    - parameter 节点 (function 的 own 子节点, passthrough 时):
      taint_type = "passthrough_arg"

taint_passthrough 是 function 上的常驻属性，与 parameter 上的 passthrough_arg
是同一份数据的两个视图：
    - 反向分析（call → function）：直接读 function.taint_passthrough
    - 正向分析（function body 内）：读 parameter.taint_type="passthrough_arg"

分析器遇到 call operator 时：
    call → use 边 → function(读 taint_type)
      → source/safe: 直接判定
      → passthrough: 读 taint_passthrough → 映射 call 的 ast[role=arg] → 追踪实参

核心原则：
- 属性标在函数定义上，不标在调用点上
- 不遍历 AST，只读图的属性和边
- 知识库是只读查询对象，由外部传入
"""

from __future__ import annotations

import logging
import re
import weakref
from typing import TYPE_CHECKING

from core.graph.node_edge_schema import NodeLabel
from utils.igraph_compat import _vattr

if TYPE_CHECKING:
    import igraph as ig

__all__ = ["enrich_taint"]

logger = logging.getLogger(__name__)


def enrich_taint(
    graph: ig.Graph,
    language: str,
    trace_cache=None,
    source_registry=None,
) -> int:
    """遍历图中所有 function 节点，查询知识库并标注 taint 属性。

    Args:
        graph: 已构建的 igraph AST 图
        language: 语言标识 ("php", "python", ...)
        trace_cache: TraceCache 实例（可选），提供 lookup_builtin(name) 方法
        source_registry: SourceRegistry 实例（可选）

    函数摘要已迁移到 core/graph/function_summary.py（图原生摘要），
    不再通过 summary_lookup 参数传入。

    Returns:
        标注的 function 节点数量
    """
    count = 0
    # Fix 119f (CVE-2026-44381 perf): one-shot per-stub 72b hit verdicts —
    # computed once per language pass, consumed by every call node.
    _stub_hits = None
    if source_registry is not None and hasattr(source_registry, 'is_source_member'):
        try:
            _ua, _aa, _, _, _ = _get_enrich_adjacency(graph)
            _stub_hits = _build_stub_source_hits(graph, _ua, _aa, source_registry)
        except Exception:
            _stub_hits = None
    for v in graph.vs:
        vlabel = _vattr(v, "label", "")
        vtype = _vattr(v, "type", "")
        is_function_def = vlabel == NodeLabel.FUNCTION.value
        is_call_node = (vlabel == NodeLabel.OPERATOR.value
                        and vtype in ("call", "method_call", "static_call"))
        # Fix 143r (CVE-2026-129448): constructor call ops (`new X(...)`,
        # vtype "new") were never enriched — the builtin KNOWLEDGE table
        # carries ctor entries in the "Class.Class" form
        # (ObjectInputStream.ObjectInputStream passthrough[0], added by
        # Fix 140 but unreachable: the op-side loop skipped vtype "new"
        # and the synthesized external stubs are annotation-guarded).
        # A ctor's passthrough[0] means the constructed object carries
        # arg0's taint — exactly the wrapper semantics the xmlrpc deser
        # chain needs (new ObjectInputStream(bais)).  Only ops whose
        # "X.X" key EXISTS in the table get stamped — no behavior change
        # for ordinary news.
        is_ctor_node = (vlabel == NodeLabel.OPERATOR.value
                        and vtype == "new")

        if not (is_function_def or is_call_node or is_ctor_node):
            continue

        # Skip nodes belonging to other languages.
        # In multi-language graphs, each enrich_taint(language=X) call
        # must only annotate nodes for that language to prevent cross-language
        # taint pollution (e.g. PHP TraceCache marking Python's "get" as safe).
        node_lang = _vattr(v, "language", "")
        if node_lang and node_lang != language:
            continue
        # Fix 61 (callee-hijack family, CI regression of 70cd5ce9): synthesized
        # EXTERNAL function stubs (is_external=True, e.g. JS `app.get`) carry
        # no language attribute, so the guard above passed them through and
        # the PHP pass annotated the JS express-route stub `get` as
        # taint_type=safe. Downstream, graph_analyzer's same-name safe lookup
        # then poisoned every Python `request.GET.get(...)` backtrace
        # (code=2 safe) — one foreign stub silenced a whole language's
        # findings in mixed-directory scans. An external stub's semantics are
        # those of ITS OWN library, not of the user-code language whose
        # builtin table happens to share the short name — so never annotate
        # language-less external stubs from any per-language pass.
        if not node_lang and _vattr(v, "is_external", False):
            continue

        func_vid = v.index
        func_name = _vattr(v, "name", "")
        fullname = _vattr(v, "fullname", "")
        if not func_name:
            continue

        # 对于 call/method_call 节点，提取短名和完整名
        # e.g. "Markdown.hashPart" (from normalizer fullname attr) → full_lookup="Markdown.hashPart"
        lookup_name = func_name
        full_lookup = func_name
        if is_call_node:
            # 优先使用 normalizer 设置的 fullname（ClassName.methodName）
            node_fullname = _vattr(v, "fullname", "")
            if node_fullname and "." in node_fullname:
                full_lookup = node_fullname
                lookup_name = node_fullname.rsplit(".", 1)[-1]
            else:
                dot_pos = func_name.rfind(".")
                lookup_name = func_name[dot_pos + 1:] if dot_pos >= 0 else func_name
        elif is_ctor_node:
            # Fix 143r: ctor KNOWLEDGE entries are keyed "Class.Class";
            # the op name is "new Class" (Fix 143f-b may append a
            # qualifier — take the last path segment).
            _cls = func_name[4:] if func_name.startswith("new ") else func_name
            _cls = _cls.rsplit(".", 1)[-1]
            lookup_name = _cls
            full_lookup = f"{_cls}.{_cls}"
        elif fullname and "." in fullname:
            # function_def 节点：使用 fullname 做完整名查找
            full_lookup = fullname
            lookup_name = fullname.rsplit(".", 1)[-1]

        # 1. SourceRegistry（框架 source producer + builtin source member）
        #    source 标注优先级最高 — 如果函数本身就是 source（接收外部数据），
        #    则直接标记为 source，不再查 builtin 知识库（避免 sink 函数被 builtin
        #    的 passthrough 语义错误覆盖）。
        #    传完整 func_name（如 "document.cookie"），内部用短名查 source producer，
        #    用完整 chain 查 source member。
        if source_registry is not None:
            if _enrich_from_source_registry(graph, func_vid, full_lookup, source_registry,
                                            _stub_hits=_stub_hits):
                count += 1
                continue

        # 2. TraceCache builtin（内置函数的返回值可控性知识库）
        #    仅在 source_registry 未匹配时使用。先短名查，再完整名查。
        #    Fix 93c: 传调用形态（call/method_call/static_call），让
        #    _enrich_from_builtin 的 __method__ 覆盖条目优先生效。
        if trace_cache is not None:
            if _enrich_from_builtin(graph, func_vid, lookup_name, full_lookup, trace_cache,
                                    node_type=_vattr(v, "type", "")):
                count += 1
                continue

    # 3. Source variable 标注（PHP superglobals: $_GET, $_POST, $_COOKIE 等）
    #    这些是 identifier 节点而非 function/call，需要在 function/call 循环外处理
    source_var_count = _enrich_source_variables(graph)
    count += source_var_count

    # 3p. Fix 75: php://input raw-request-body reads are taint sources.
    _pinput_count = _enrich_php_input_sources(graph, language)
    count += _pinput_count

    # 3z. Fix 49c: 文件作用域源变量(Vue props)—— registry.file_scoped_source_vars
    #     记录了「.vue 组件的 props 名 → 该组件 tmp.js 路径」。Vue props 是
    #     父级传入的外部数据(组件边界输入),在该文件作用域内视作 source。
    #     按 file_path 精准标注,不污染其他文件的同名标识符。
    _fs = getattr(source_registry, 'file_scoped_source_vars', None) if source_registry is not None else None
    if _fs:
        _marked = 0
        for v in graph.vs:
            if _vattr(v, "taint_type"):
                continue
            if _vattr(v, "label") != "identifier":
                continue
            _fp = _vattr(v, "file_path", "")
            _pname = _vattr(v, "name", "")
            if not _fp or not _pname:
                continue
            _names = None
            for _k, _v in _fs.items():
                if _fp.endswith(_k) or _k.endswith(_fp):
                    _names = _v
                    break
            if _names and _pname in _names:
                graph.vs[v.index]["taint_type"] = "source"
                _marked += 1
        if _marked:
            logger.info('[KnowledgeBridge] Fix 49c: marked %d Vue-prop source identifiers', _marked)
            count += _marked

    # 3b. Mark superglobal use-site nodes as taint_type=safe when they were
    #     reassigned by a safe function (e.g. $_GET['x'] = strtr(...)).
    #     This directly annotates the graph so the analyzer doesn't need to
    #     re-derive overwritten status at each source check site.
    _record_sanitized_superglobal_members(graph)

    # 4. 注解标注（Java @RequestParam/@PathVariable 等标记参数为 source）
    annotated_param_count = _enrich_annotated_params(graph)
    count += annotated_param_count
    # 4b. Fix 179a (CVE-2026-64618 Apache Fineract): accessors of DTO types
    #     that are bound from the HTTP request body somewhere in the graph.
    count += _enrich_request_bound_dto_accessors(graph, language)
    mbean_param_count = _enrich_jmx_mbean_params(graph) if graph.ecount() else 0
    count += mbean_param_count

    # 5. 框架 request 参数标注（PHP $request, Python flask.request 等）
    #    当检测到框架时，函数参数中名为 $request / request 的参数标注为 source
    if source_registry is not None:
        fw_param_count = _enrich_framework_request_params(graph, source_registry)
        count += fw_param_count

    # 5b. Fix 85 (CVE-2026-44566 Open WebUI): FastAPI UploadFile 参数标注。
    #     ``file: UploadFile = File(...)`` —— UploadFile 对象整体是攻击者可控
    #     的 HTTP 输入（filename / content_type / 字节流），路径穿越链
    #     file.filename → f"{DIR}/{...}" → open(path, "wb") 只有在该参数
    #     种下污点后才可达。纯图判定（parameter 节点 type_hint），
    #     以 registry.framework 为语义门。
    if language == "python":
        count += _enrich_fastapi_upload_params(graph, source_registry)
        # 5c. Fix 91 (CVE-2026-33078 roxy-wi): Flask route path params —
        #     URL 规则 <var> 段绑定到 view 函数参数，全程不出现 request.*，
        #     member-based source 永远打不中；从 Decorator 节点的 rule 串
        #     （normalizer Fix 91 存入 signature）解析 <var> 并种污点。
        count += _enrich_flask_route_params(graph, source_registry)
        # 5d. Fix 118 (CVE-2026-42048 langflow): FastAPI Pydantic body 参数 —
        #     路由 handler 的 ``request: BulkDeleteRequest`` 参数整体是请求
        #     体（JSON），成员读取 request.kb_names 全程不出现 request.* 框架
        #     source 成员，member-based source 永远打不中。以项目内
        #     BaseModel 子类闭包（CRG EXTENDS 边）为判据注源。
        count += _enrich_fastapi_body_params(graph, source_registry)
        # 5e. Fix 156a (CVE-2026-133968): FastAPI 标量路由参数 —
        #     ``image: Optional[str] = None`` query 参数（及 str/int/… 裸形参、
        #     Form/Query 标注形参）是 HTTP 攻击者可控输入，全程不出现
        #     request.* 成员。Fix 85/118 只覆盖 UploadFile/Pydantic body 两类，
        #     标量形参永远种不上污点。以标量 type_hint + 路由作用域为判据。
        count += _enrich_fastapi_query_params(graph, source_registry)

    # 6. 框架 safe 方法标注
    #    某些框架方法返回值经过安全转换（hash/枚举/常量），不应传播污点。
    #    例如 Symfony Request::getCacheKey() 返回 URL 的 MD5 hash。
    if source_registry is not None and hasattr(source_registry, 'framework') and source_registry.framework:
        config = getattr(source_registry, '_fw_config', None) or {}
        safe_methods = config.get('safe_return_methods', set())
        if safe_methods:
            safe_method_count = _enrich_framework_safe_methods(graph, safe_methods)
            count += safe_method_count

    # 6b. 内置 sanitizer call 节点标注
    #     _REPAIR_FUNCTIONS (htmlspecialchars, intval, shlex.quote, etc.)
    #     are built-in sanitizers. Mark their call nodes as taint_type=safe
    #     so that function_summary._trace_return_value can detect them.
    from core.graph.graph_analyzer import _REPAIR_FUNCTIONS
    repair_funcs = _REPAIR_FUNCTIONS
    # Fix 108 (CVE-2026-126482): framework-scoped repair set (e.g. OpenEMR
    # text/attr/js_escape/xlt... official escape helpers).  Extends the
    # svid-blind enrich-time safe marks ONLY when that framework was
    # detected for this scan; the per-svid registry veto (Fix 48i) at
    # analysis time keeps them from leaking across sink families.
    if source_registry is not None and hasattr(source_registry, 'framework') and source_registry.framework:
        _cfg108 = getattr(source_registry, '_fw_config', None) or {}
        _fw_repairs = _cfg108.get('repair_functions', set())
        if _fw_repairs:
            repair_funcs = _REPAIR_FUNCTIONS | frozenset(_fw_repairs)
    repair_count = _enrich_repair_calls(graph, repair_funcs)
    count += repair_count

    # 7. 传播 safe taint: 将 sanitizer call 的 safe 标记传播到赋值 LHS 变量
    safe_prop_count = _propagate_safe_taint(graph)
    count += safe_prop_count

    logger.debug("enrich_taint: annotated %d function nodes, %d source variables, %d annotated params",
                 count - source_var_count - annotated_param_count, source_var_count, annotated_param_count)
    return count


# ---------------------------------------------------------------------------
# Internal: enrichment helpers — 标注在 function + parameter 节点上
# ---------------------------------------------------------------------------

# receiver passthrough 的字符串标记 ("this"/"self")
_RECEIVER_PT_NAMES: frozenset[str] = frozenset({"this", "self"})


def _py_framework_applies(source_registry, fw_name: str) -> bool:
    """Fix 192c (CVE-2026-40114 PraisonAI): does the python framework
    enrichment for ``fw_name`` (Fix 85/91/118/156a gates) apply to this
    project?

    Same truth table as the pre-192c single-select gate
    (``fw is not None and fw != fw_name`` -> skip), evaluated over the
    multi-framework registry filled by source_discovery.discover_sources:

      * no registry / no framework attribute / None / ''  -> apply (unknown)
      * ``frameworks`` list declared (non-empty)          -> apply iff
        fw_name is one of them (PraisonAI declares flask AND fastapi:
        the Flask gate and the FastAPI gate both apply, each to its own
        handlers — the discriminators inside each enrichment keep them
        apart)
      * legacy single ``framework`` only                  -> apply iff equal
    """
    if source_registry is None:
        return True
    fw_list = getattr(source_registry, "frameworks", None)
    if isinstance(fw_list, (list, tuple, set, frozenset)) and fw_list:
        return fw_name in fw_list
    fw = getattr(source_registry, "framework", None)
    return (not fw) or fw == fw_name


# igraph 的图对象不可哈希。用弱引用核对对象身份，并在图释放时回收索引。
_GRAPH_INDEXES: dict = {}


def _graph_indexes(graph: ig.Graph) -> dict:
    key = id(graph)
    size = (graph.vcount(), graph.ecount())
    entry = _GRAPH_INDEXES.get(key)
    if entry is not None and entry[0]() is graph and entry[1] == size:
        return entry[2]

    def discard(ref):
        current = _GRAPH_INDEXES.get(key)
        if current is not None and current[0] is ref:
            _GRAPH_INDEXES.pop(key)

    indexes = {}
    _GRAPH_INDEXES[key] = (weakref.ref(graph, discard), size, indexes)
    return indexes


def _recv_declared_type_index(graph: ig.Graph) -> dict:
    indexes = _graph_indexes(graph)
    if "declared_types" in indexes:
        return indexes["declared_types"]
    idx: dict = {}
    for v in graph.vs:
        jt = str(_vattr(v, "java_type", "") or "").split("<")[0].strip()
        if not jt:
            continue
        nm = str(_vattr(v, "name", "") or "")
        if not nm or "." in nm:
            continue
        if _vattr(v, "label", "") not in ("identifier", "parameter"):
            continue
        idx.setdefault(nm, []).append(
            (v.index, jt, str(_vattr(v, "file_path", "") or ""),
             _vattr(v, "lineno", 0) or 0))
    indexes["declared_types"] = idx
    return idx


def _receiver_is_expression(graph: ig.Graph, call_vid: int) -> bool:
    """Fix 177b (CVE-2025-30220): is the call's receiver segment an
    EXPRESSION rather than a plain identifier?  ``attributes.getValue(
    i).split(" +")`` carries the name ``attributes.getValue().split`` — the
    receiver ``attributes.getValue()`` is a call, so no declared type can
    ever be looked up for it (Fix 79/133 need a single-identifier
    receiver).  True for any receiver segment that is not a bare java
    identifier (``a.getValue()``, ``this.x``); a single-identifier
    receiver (``x.split``) keeps the legacy path (typed lookup / 133c
    declared-type index / bare entry)."""
    try:
        nm = str(_vattr(graph.vs[call_vid], "name", "") or "")
        if "." not in nm:
            return False
        seg = nm.rsplit(".", 1)[0]
        return re.fullmatch(r"[A-Za-z_$][\w$]*", seg) is None
    except Exception:
        return False


def _receiver_typed_lookup_name(graph: ig.Graph, call_vid: int, short_name: str) -> str:
    """Fix 79 (CVE-2026-32613): derive ``<ReceiverType>.<method>`` from the
    call node's receiver identifier java_type (declared type).

    Only meaningful for operator nodes (call/method_call) whose name carries
    a receiver segment (``e.getValue``). Returns "" when no typed receiver
    is resolvable — the caller then falls back to the bare short name.
    """
    try:
        v = graph.vs[call_vid]
        if _vattr(v, "label") != "operator":
            return ""
        recv_seg = ""
        nm = str(_vattr(v, "name", ""))
        if "." in nm:
            recv_seg = nm.rsplit(".", 1)[0]
        # dfg/member in-edges to identifier nodes carrying a declared type
        # (Fix 119e: bucket-indexed instead of EdgeSeq.select(_target=vid)
        # full-edge scan per call node; same edges, same order.)
        for src_vid in _get_enrich_adjacency(graph)[2].get(call_vid, ()):
            src = graph.vs[src_vid]
            if _vattr(src, "label", "") not in ("identifier", "parameter"):
                # Fix 79: Java method receivers resolve through dfg to the
                # enclosing function's PARAMETER node (label='parameter')
                # when the receiver is a parameter variable — e.g.
                # `transformMap(Map artifactMap, ...)` calling
                # `artifactMap.entrySet()`. The parameter node carries the
                # declared java_type ('Map'), so accept it alongside plain
                # identifier uses.
                continue
            jt = str(_vattr(src, "java_type", "") or "")
            if not jt:
                continue
            if recv_seg and _vattr(src, "name", "") != recv_seg:
                continue
            if jt:
                # strip generic args and whitespace; keep dotted type text
                jt = jt.split("<")[0].strip()
                if jt:
                    return f"{jt}.{short_name}"
        # Fix 133c (CVE-2026-123551): the dfg receiver in-edge source is the
        # REACHING-DEFINITION use node (Fix 133b), which carries no
        # java_type — the declared type lives on the declaration/parameter
        # node. Fall back to a file-scoped name→declared-type index: same
        # name, same file, nearest line to the call (deterministic tie-break
        # by vid). Without this the lookup returns "" and enrichment falls
        # through to the bare positional entry ("substring" passthrough[0]
        # = the numeric index arg), re-killing receiver chains.
        if recv_seg and "." not in recv_seg:
            _call_fp = str(_vattr(v, "file_path", "") or "")
            _call_ln = _vattr(v, "lineno", 0) or 0
            _best_t = None
            for (_dvid, _djt, _dfp, _dln) in _recv_declared_type_index(graph).get(recv_seg, ()):
                if _dfp != _call_fp:
                    continue
                _dist = abs((_dln or 0) - _call_ln)
                if (_best_t is None or _dist < _best_t[0]
                        or (_dist == _best_t[0] and _dvid < _best_t[1])):
                    _best_t = (_dist, _dvid, _djt)
            if _best_t is not None:
                return f"{_best_t[2]}.{short_name}"
        return ""
    except Exception:
        return ""

# 正则替换/匹配函数 — pattern 为固定常量且不含 dot wildcard 时标为 safe
_REGEX_SANITIZE_FUNCS: frozenset[str] = frozenset({
    "preg_replace", "preg_replace_callback", "preg_filter",
    "mb_ereg_replace", "ereg_replace", "eregi_replace",
})

# PHP 正则的括号类分隔符映射（开 → 闭）
_REGEX_BRACKET_DELIMS: dict[str, str] = {
    "(": ")", "[": "]", "{": "}", "<": ">",
}


def _extract_php_regex_pattern(name: str) -> str:
    """从 PHP 字符串常量名中提取正则内容。

    PHP 的 preg_* 函数使用 `/pattern/flags` 格式（也支持 `#`、`~`、`()`
    等其他分隔符）。name 由 normalizer 用 Python repr 写入，通常带外层
    引号（如 `'/foo/'`），先去引号再取分隔符内的内容。返回空串表示无法提取。
    """
    if not name:
        return ""
    s = name.strip()
    # 去掉外层 Python repr 引号
    if len(s) >= 2 and s[0] in "\"'" and s[-1] == s[0]:
        s = s[1:-1]
    if not s:
        return ""
    delimiter = s[0]
    # 括号类分隔符：从右找闭合字符
    if delimiter in _REGEX_BRACKET_DELIMS:
        close = _REGEX_BRACKET_DELIMS[delimiter]
        end = s.rfind(close)
        if end <= 0:
            return ""
        return s[1:end]
    # 普通分隔符（/、#、~、!、@ 等）：从右找下一个分隔符
    end = s.rfind(delimiter)
    if end <= 0:
        return ""
    return s[1:end]


def _regex_has_dot_wildcard(regex: str) -> bool:
    """检查正则字符串中是否有未转义的 `.`（dot wildcard）。

    - `\\.` 是转义的 `.`，不算 wildcard
    - `[...]` 字符类内的 `.` 不算 wildcard
    """
    in_char_class = False
    i = 0
    n = len(regex)
    while i < n:
        ch = regex[i]
        if ch == "\\":
            # 转义序列：跳过下一字符
            i += 2
            continue
        if ch == "[":
            in_char_class = True
        elif ch == "]":
            in_char_class = False
        elif ch == "." and not in_char_class:
            return True
        i += 1
    return False


def _is_regex_sanitize_safe(graph, func_vid: int) -> bool:
    """检查正则替换函数是否为白名单字符集剔除形态（Fix 162e，Fix 42v 判据对齐）。

    遍历 func_vid 出发的 ast 边 + role=arg，按 arg_index 找到 arg[0]（pattern）
    与 arg[1]（replacement）。安全形态＝Fix 42v 分析器层已经承认的 whitelist
    charset-strip：pattern 为**否定字符类** ``[^...]``（成员仅字面/转义字符，
    不含 ``\\w`` 等宽类复入口），replacement 为常量——类外字符全部被删除，
    输出被限定在白名单内，才是真正的消毒器。

    旧判据"pattern 常量且无 dot wildcard"不健全：``/[\\x00-\\x1F]/``（正类，
    只删控制字符）没有 dot，输出却仍是攻击者可控串——Roundcube
    washtml_link_callback:1281 的 ``$attrib['href'] = preg_replace(
    '/[\\x00-\\x1F]/', '', $attrib['href'])`` 正是被这条弱判据标 safe，
    把 CVE-2026-62643 的 $_SESSION 桥→Guzzle SSRF 链整条杀死。正类剔除与
    一切部分替换形态按 builtin_knowledge 的 passthrough[2] 语义透传污点。
    """
    args: dict[int, int] = {}
    for e in graph.es.select(_source=func_vid, label="ast"):
        if _vattr(e, "role", "") != "arg":
            continue
        try:
            args[int(_vattr(e, "arg_index", -1))] = e.target
        except (TypeError, ValueError):
            continue
    if 0 not in args:
        return False
    pat_v = graph.vs[args[0]]
    if _vattr(pat_v, "label", "") != NodeLabel.CONST.value:
        return False
    name = _vattr(pat_v, "name", "")
    pattern = _extract_php_regex_pattern(name)
    if not pattern:
        return False
    # whitelist strip 形态：否定字符类，成员字面/转义-only（同 Fix 42v）
    m = re.match(r"^\^?\[\^([^\]]*)\]$", pattern)
    if not m:
        return False
    body = m.group(1)
    if not re.fullmatch(
            r"(?:[a-zA-Z0-9@ _\-#&=,;:!?/().\[\]{}~^$+*%|<>]"
            r"|\\[-./\\]|[a-z]-[a-z]|[A-Z]-[A-Z]|[0-9]-[0-9])*",
            body):
        return False
    # replacement（arg1）必须是常量（通常为空串）
    if 1 not in args:
        return False
    rep_v = graph.vs[args[1]]
    if _vattr(rep_v, "label", "") == NodeLabel.CONST.value:
        return True
    rep = str(_vattr(rep_v, "name", "") or _vattr(rep_v, "value", "") or "")
    return rep.strip("'\"") == ""


# Fix 52z-9: names whose KNOWLEDGE safe=True entry is an ORM query-chain
# terminator verdict; re-verified against the graph chain shape before use.
_ORM_TERMINATOR_NAMES = frozenset({
    "all", "get", "first", "firstOrFail", "find", "findMany",
    "findOrFail", "pluck", "whereKey", "value", "lists",
})
def _get_enrich_adjacency(graph: ig.Graph):
    """Return (use_adj, alias_adj, dfg_member_in, member_in, ast_callee_in).

    use_adj/alias_adj: source vid -> [target vid] for label 'use'/'alias'
    (iteration order = global edge order, same as EdgeSeq.select).
    dfg_member_in:    target vid -> [source vid] for labels 'dfg'/'member'.
    member_in:        target vid -> [source vid] for label 'member' ONLY
                     (Fix 164b: PHP call-site receiver chain reconstruction —
                     dfg edges wander into value flows, only member edges are
                     the structural receiver chain).
    ast_callee_in:    operator vid -> callee vid for label 'ast' role
                     'callee' (Fix 164b: locate the callee property node of a
                     method/static call from the call operator).
    """
    indexes = _graph_indexes(graph)
    if "adjacency" in indexes:
        return indexes["adjacency"]
    use_adj: dict = {}
    alias_adj: dict = {}
    dfg_member_in: dict = {}
    member_in: dict = {}
    ast_callee_in: dict = {}
    for e in graph.es:
        lbl = e["label"]
        if lbl == "use":
            use_adj.setdefault(e.source, []).append(e.target)
        elif lbl == "alias":
            alias_adj.setdefault(e.source, []).append(e.target)
        elif lbl == "dfg" or lbl == "member":
            dfg_member_in.setdefault(e.target, []).append(e.source)
            if lbl == "member":
                member_in.setdefault(e.target, []).append(e.source)
        elif lbl == "ast" and e.attributes().get("role") == "callee":
            ast_callee_in.setdefault(e.source, e.target)
    idx = (use_adj, alias_adj, dfg_member_in, member_in, ast_callee_in)
    indexes["adjacency"] = idx
    return idx


def _new_expr_receiver_class(graph: ig.Graph, vid: int,
                             dfg_member_in: dict) -> str:
    """Fix 168b (CVE-2025-63601): the class name of a `new ClassName(...)`
    expression that flows into `vid`, or ''.

    Walks dfg/member in-edges from a receiver identifier through
    reassignments (``$za@call ← $za@assign ← new ZipArchive`` op) — bounded
    (≤6 levels, visited-set) and memoized per graph so the enrich loop stays
    O(1) amortized per call site.  Only a DIRECT new-expression qualifies
    (V1): a factory call result returns '' and the class-qualified source
    consult simply misses — conservative.
    """
    cache = _graph_indexes(graph).setdefault("receiver_classes", {})
    hit = cache.get(vid)
    if hit is not None:
        return hit
    cache[vid] = ''  # cycle guard while walking
    seen = {vid}
    frontier = [vid]
    for _ in range(6):
        nxt = []
        for v in frontier:
            for p in dfg_member_in.get(v, ()):
                if p in seen:
                    continue
                seen.add(p)
                pv = graph.vs[p]
                pl = _vattr(pv, "label", "")
                pt = _vattr(pv, "type", "")
                if pl == "operator" and pt == "new":
                    n = str(_vattr(pv, "name", "") or "").lstrip('\\')
                    if n:
                        cache[vid] = n
                        return n
                    continue
                if pl in ("identifier", "variable"):
                    nxt.append(p)
        if not nxt:
            break
        frontier = nxt
    return cache[vid]


def _php_call_site_member_chains(graph: ig.Graph, func_vid: int,
                                  member_in: dict, ast_callee_in: dict,
                                  dfg_member_in: dict = None) -> list[str]:
    """Fix 164b (CVE-2026-48939): the receiver-qualified member chains of ONE
    PHP method/static call site, rebuilt from its callee property node
    upward along member edges (longest chain last):

        $jinput->files->get('x')   -> ["files.get", "$jinput.files.get"]
        $input->get('x')           -> ["$input.get"]
        $this->app->input->get(x)  -> ["input.get", "app.input.get",
                                       "$this.app.input.get"]

    Consulted by _enrich_from_source_registry's 164b arm with is_source_member
    (exact + suffix + prefix arms), so e.g. '$jinput.files.get' prefix-matches
    the registered '$jinput.files'; also gates the receiver-blind Fix 72b
    stub-hit marking for PHP method calls.

    Fix 168b (CVE-2025-63601): when the root receiver traces (via dfg) to a
    `new ClassName()` expression and dfg_member_in is supplied, a
    CLASS-qualified chain is appended with the var segment replaced by the
    class name:

        $za->statIndex($i)   ($za = new ZipArchive())
                              -> ["$za.statIndex", "ZipArchive.statIndex"]

    That form is what the registry's builtin_class_source_members (Fix 168a)
    exact-match — receiver-blind bare names never qualify.
    """
    callee_vid = ast_callee_in.get(func_vid)
    if callee_vid is None:
        return []
    callee = graph.vs[callee_vid]
    if _vattr(callee, "label", "") != "identifier":
        return []
    chain = _vattr(callee, "name", "") or ""
    if not chain:
        return []
    out: list[str] = []
    cur = callee_vid
    for _ in range(10):
        member_edges = member_in.get(cur)
        if not member_edges:
            break
        parent = graph.vs[member_edges[0]]
        pname = _vattr(parent, "name", "") or ""
        if not pname:
            break
        if chain.startswith(pname + "."):
            break  # cycle / already prefixed
        chain = f"{pname}.{chain}"
        out.append(chain)
        cur = member_edges[0]
    # Fix 168b: new-expr receiver typing — replace the root var segment with
    # the constructed class name so builtin class sources match this call.
    if dfg_member_in is not None and out and "." in chain:
        cls = _new_expr_receiver_class(graph, cur, dfg_member_in)
        if cls:
            tail = chain.split(".", 1)[1]
            qualified = f"{cls}.{tail}"
            if qualified not in out:
                out.append(qualified)
    return out


def _build_stub_source_hits(graph: ig.Graph, use_adj: dict, alias_adj: dict,
                            source_registry) -> frozenset:
    """Fix 119f (CVE-2026-44381 perf): precompute the set of stub vids whose
    72b candidate names contain a source-member hit.

    The 72b fallback used to expand, for EVERY (call-node, stub) use pair,
    the stub's full alias fan-out — on the MISP corpus a single hub stub
    (43,532 alias edges, referenced by 46,570 call nodes) alone produced
    2.03e9 candidate expansions.  The same any-match predicate computed
    once per DISTINCT stub is O(use_targets + alias_edges).
    """
    ism = source_registry.is_source_member
    use_targets = {t for targets in use_adj.values() for t in targets}
    hits = set()
    for stub_vid in use_targets:
        n = _vattr(graph.vs[stub_vid], "name", "")
        # Fix 119g: scoped consult — gated property members only match in
        # their class context; registries without the 2-arg form fall back.
        _sf119g = (_vattr(graph.vs[stub_vid], "file_path", "")
                   or _vattr(graph.vs[stub_vid], "path", ""))
        if _sf119g:
            def _ism2(_n, _fp=_sf119g):
                try:
                    return ism(_n, _fp)
                except TypeError:
                    return ism(_n)
        else:
            _ism2 = ism
        ok = bool(n) and "." in n and _ism2(n)
        if not ok:
            for av in alias_adj.get(stub_vid, ()):
                an = _vattr(graph.vs[av], "name", "")
                if "." in an and _ism2(an):
                    ok = True
                    break
        if ok:
            hits.add(stub_vid)
    return frozenset(hits)


def _enrich_from_builtin(graph: ig.Graph, func_vid: int, short_name: str, full_name: str, trace_cache,
                         node_type: str = "") -> bool:
    """从 TraceCache 内置知识库标注。先完整名查，再短名查。

    Fix 78k (CVE-2026-41478): 限定名优先。JS 的 Object.entries 与
    Array.prototype.entries 撞名——短名先查会让静态方法命中原型方法条目
    （receiver passthrough + safe），Object.entries(tainted) 被标
    taint_type=safe，for-of-over-Object.entries 的污点链在迭代处断裂。
    限定名条目语义更具体，必须赢过短名条目（与 sink 匹配的 qualified
    fullname 纪律一致）。lookup() 内部对带点名的短名回退保留：receiver
    形态（x.entries()）仍能落到原型条目。

    Fix 93c (CVE-2026-29080): 方法形态覆盖。method_call 的短名会撞上
    内建【函数】条目（`tmpl.format(k, v)` 短名 'format' 命中内建函数
    format(value, spec) 的 passthrough=[0]），函数条目的位置语义对方法
    形态是错的——str.format 把所有实参内插进结果。带 "__method__.<名>"
    键的条目是方法形态专属知识，method_call 先查它再落到 bare 函数条目
    （与 Fix 78k 的限定名优先纪律同构：更具体的形态赢）。
    """
    knowledge = None
    # Fix 93c: __method__ 覆盖必须最先查——full_name 查询内部带短名兜底
    # （"json_exists.format" → 'format'），会先撞上 bare 函数条目。
    if node_type == "method_call":
        knowledge = trace_cache.lookup_builtin(f"__method__.{short_name}")
    # Fix 133 (CVE-2026-123551): typed-receiver qualified lookup BEFORE the
    # full_name query. lookup_builtin()'s per-language dotted→short fallback
    # makes a VARIABLE-form full_name ("newUrl.substring") resolve to the
    # bare entry "substring" — whose positional passthrough[0] points at the
    # numeric begin-index argument, not the receiver string — so the
    # receiver-flow entry "String.substring" (Fix 79 typed lookup, from the
    # receiver's DECLARED java_type) was unreachable and the chain died as
    # code=3 'unresolved substring'. Ordering is precision-ordered and safe:
    # a static "Class.method" call has no typed identifier receiver (class
    # refs carry no java_type → "" → falls through), and PHP/JS nodes have
    # no java_type at all, so this only ever wins for genuinely typed java
    # receivers — the Fix 78k qualified-wins discipline, extended.
    if not knowledge:
        _typed = _receiver_typed_lookup_name(graph, func_vid, short_name)
        if _typed:
            knowledge = trace_cache.lookup_builtin(_typed)
    # Fix 177b (CVE-2025-30220 GeoTools gt-xsd-core): java CHAINED-receiver
    # String transforms.  ``attributes.getValue(i).split(" +")`` has no
    # declared receiver type (the receiver is a call expression), so the
    # Fix 79/133 typed lookup returns "" and the lookup below falls through
    # to the BARE positional entry ("split" passthrough=[0]) — which for a
    # java arg-bearing instance method points at the WRONG argument (arg0
    # is the separator, the content flows from the receiver; the very
    # mis-model Fix 133 corrected for typed receivers with the
    # "String.<method>" entries).  The result was annotated as a positional
    # passthrough of a const, every consumer saw no taint, and the schema
    # location chain died as code=3 'unresolved method split' (mini
    # replay: ParserHandler.java:724 → :529 → :543 → Schemas.parse :587).
    # When the receiver segment is an EXPRESSION (not a single identifier)
    # and the catalog carries a typed "String.<method>" receiver-flow
    # entry for the name, that entry is the specific form and wins (Fix
    # 78k qualified-wins discipline).  Exact-key check: lookup_builtin's
    # dotted→short fallback must not hand back the bare entry here.
    if (not knowledge and node_type == "method_call"
            and _vattr(graph.vs[func_vid], "language", "") == "java"
            and _receiver_is_expression(graph, func_vid)):
        _typed177 = f"String.{short_name}"
        _k177 = trace_cache.lookup_builtin(_typed177)
        if _k177 and any(isinstance(x, str) and x in _RECEIVER_PT_NAMES
                         for x in (_k177.get("passthrough") or [])):
            knowledge = _k177
    if not knowledge and full_name and full_name != short_name:
        knowledge = trace_cache.lookup_builtin(full_name)
    if not knowledge:
        # Fix 79 (CVE-2026-32613): receiver-declared-type qualified lookup.
        # A call like `e.getValue()` has no typed fullname — full_name is the
        # variable form "e.getValue". JDK interface accessors
        # (Map.Entry.getValue/getKey, Map.entrySet, Function.apply) are only
        # distinguishable from same-name domain getters by the receiver's
        # DECLARED type. Look up f"{receiver.java_type}.{short_name}" before
        # falling back to the bare short name, so qualified entries keep
        # winning (Fix 78k discipline) without whitelisting bare "getValue".
        _typed = _receiver_typed_lookup_name(graph, func_vid, short_name)
        if _typed:
            knowledge = trace_cache.lookup_builtin(_typed)
    if not knowledge:
        knowledge = trace_cache.lookup_builtin(short_name)
    if not knowledge:
        return False

    safe = knowledge.get("safe", False)
    passthrough: list = knowledge.get("passthrough", [])

    # Fix 31d: explicit source entries (safe=False, no passthrough -- the
    # call RETURNS attacker-controlled data, e.g. Ruby gets/ENV/ARGV).
    # These must not fall through the neutral bucket: without this the
    # node stayed unannotated and every builtin-source chain died as
    # code=3.  Falls back to Rule 3c (operator taint_type="source").
    if knowledge.get("source") and not safe:
        graph.vs[func_vid]["taint_type"] = "source"
        return True

    # Fix 52z-9 (CVE-2026-110185): ORM query-chain terminators carry a
    # historical safe=True KNOWLEDGE entry (Laravel baseline: "DB records
    # are not user input").  When the graph shape proves a static ORM chain
    # (X::where(...)->all()/get()/first()...), the return is DB row data —
    # stored user input — annotate as source instead of safe.  Bare
    # accessor calls ($collection->all(), $http->get()) keep safe.
    if safe and _get_simple_name(short_name) in _ORM_TERMINATOR_NAMES:
        from core.graph.function_summary import (
            _build_edge_index as _fs_build_edge_index,
            _is_orm_query_chain_terminator as _fs_is_orm_term,
        )
        # per-graph edge-index cache (enrich_taint visits every safe call)
        indexes = _graph_indexes(graph)
        _eidx = indexes.get("orm")
        if _eidx is None:
            try:
                _eidx = _fs_build_edge_index(graph)
                indexes["orm"] = _eidx
            except Exception:
                _eidx = None
        if _eidx is not None and _fs_is_orm_term(graph, func_vid, _eidx):
            graph.vs[func_vid]["taint_type"] = "source"
            graph.vs[func_vid]["taint_origin"] = "orm_db_read"
            return True

    # 分离 receiver passthrough ("this"/"self") 和位置参数 passthrough (int 索引)
    receiver_pt = any(isinstance(x, str) and x in _RECEIVER_PT_NAMES for x in passthrough)
    # Fix 93c: "all" = 无界元数透传（str.format 内插每个实参）——注记为
    # taint_passthrough=['all']，消费端见 'all' 即全实参追踪，不做索引过滤。
    all_args = any(isinstance(x, str) and x == "all" for x in passthrough)
    param_indices = [i for i in passthrough if isinstance(i, int)]

    if safe:
        graph.vs[func_vid]["taint_type"] = "safe"
        return True

    # 正则替换函数：pattern 为固定常量且不含 dot wildcard → safe
    if short_name in _REGEX_SANITIZE_FUNCS or full_name in _REGEX_SANITIZE_FUNCS:
        if _is_regex_sanitize_safe(graph, func_vid):
            graph.vs[func_vid]["taint_type"] = "safe"
            return True

    if passthrough:
        graph.vs[func_vid]["taint_type"] = "passthrough"
        graph.vs[func_vid]["taint_passthrough"] = ["all"] if all_args else param_indices
        if receiver_pt:
            graph.vs[func_vid]["taint_receiver_pt"] = True
        if param_indices and not all_args:
            _mark_passthrough_params(graph, func_vid, param_indices)
        return True

    # 有记录但 safe=False 且无 passthrough — catalogued but neutral.
    # Leave the node unannotated: writing taint_type="safe" here made
    # _is_safe_function_call treat ordinary built-ins (header, setcookie,
    # mail — sinks, not sanitizers) as safe calls, and
    # _is_inside_safe_call_ast then suppressed every superglobal member
    # inside their argument expressions, so all
    # header('Location: '.$_GET[...]) open-redirects went unreported.
    return False


def _literal_string_transform(graph, func_vid, name):
    """共享短名不能把普通字符串字面量的方法变成输入源，保留内置接收者传播。"""
    node = graph.vs[func_vid]
    if (_vattr(node, "language", "") != "python" or not name or "." in name
            or _vattr(node, "type", "") != "method_call"):
        return False
    from core.core_engine.python.builtin_knowledge import lookup
    entry = lookup("__method__." + name)
    if not entry or entry.get("passthrough") != ["this"]:
        return False
    children = [e for e in graph.es[graph.incident(func_vid, mode="out")]
                if e["label"] == "ast"]
    if any(_vattr(e, "role", "") == "arg" for e in children):
        return False
    for e in children:
        if _vattr(e, "role", "") == "receiver":
            receiver = graph.vs[e.target]
            return (_vattr(receiver, "label", "") == "const"
                    and _vattr(receiver, "type", "") == "string"
                    and str(_vattr(receiver, "name", "")).startswith(("'", '"')))
    return False


def _enrich_from_source_registry(
    graph: ig.Graph, func_vid: int, func_name: str, source_registry,
    _stub_hits=None,
) -> bool:
    """从 SourceRegistry 标注框架 source producer 和 builtin source member。"""
    simple_name = _get_simple_name(func_name)

    # 1. source producer 函数（用户定义的返回可控数据的函数）
    #    传完整 func_name（如 tree.getParameter）而不是 simple_name，
    #    这样 Java is_source_producer 可以检查调用者前缀。
    info = source_registry.is_source_producer(func_name)
    if info and not _literal_string_transform(graph, func_vid, func_name):
        graph.vs[func_vid]["taint_type"] = "source"
        # Encode origin in existing attribute to avoid igraph dynamic attr issues.
        # Format: "source" for framework/builtin, "source:user" for user_defined.
        # Fix 49b: TypeScript SourceInfo 的字段名是 source_type(JS 是 type),
        # 直接访问 .type 会 AttributeError → 整个语言的 taint enrichment
        # 中断(argilla TS 25 个源生产者全部没上图)。
        _info_type = getattr(info, "type", None) or getattr(info, "source_type", "")
        if _info_type == "user_defined":
            graph.vs[func_vid]["taint_type"] = "source:user"
        return True

    # 2. builtin source member expression（JS/TS: document.cookie, location.hash, process.env 等）
    #    注意：这里用完整的 func_name（如 "document.cookie"），不是 short name（"cookie"）
    #    is_source_member 支持前缀匹配（如 process.env.USER_INPUT 匹配 process.env）
    #    PHP SourceRegistry 没有 is_source_member，用 hasattr 保护
    if hasattr(source_registry, 'is_source_member') and source_registry.is_source_member(func_name):
        graph.vs[func_vid]["taint_type"] = "source"
        return True

    # Fix 164b (CVE-2026-48939): receiver-qualified source arm for PHP method
    # calls.  The call node's name is the BARE method name ('get'), and the
    # Fix 72b stub fallback below marks it whenever ANY alias of the shared
    # bare stub is a source member — receiver-blind.  On a Joomla corpus the
    # bare 'get' stub is aliased to 'params.get', '$user.get', 'input.get',
    # ... all at once, so ONE 'input.get' registration source-marked 1,105
    # unrelated $params->get()/$user->get() call sites (task 8271: the
    # "source function 'get'" FP family).  This arm rebuilds the receiver
    # chain of THIS call site from its callee property node up along member
    # edges ($jinput->files->get → ["files.get", "$jinput.files.get"]) and
    # marks only on an is_source_member hit — exact, not union-approximate.
    # _chains_hit is then reused as the 72b gate below: a bare-stub hit
    # proves some OTHER call site's receiver qualified, never this one's.
    _chains_hit = False
    _php_mcall = False
    if hasattr(source_registry, 'is_source_member'):
        _v164 = graph.vs[func_vid]
        _php_mcall = (_vattr(_v164, "type", "") == "method_call"
                      and _vattr(_v164, "language", "") == "php")
        if _php_mcall:
            _ua164, _aa164, _dmi164, _member_in, _ast_callee_in = _get_enrich_adjacency(graph)
            for _chain in _php_call_site_member_chains(graph, func_vid, _member_in,
                                                       _ast_callee_in, _dmi164):
                if source_registry.is_source_member(_chain):
                    _chains_hit = True
                    break
            if _chains_hit:
                graph.vs[func_vid]["taint_type"] = "source"
                return True

    # Fix 72b: import-qualified fallback.  Module-attribute calls
    # (json.load, yaml.safe_load, os.system...) reach enrich_taint with
    # func_name='load' — the short attribute name — while the import
    # normalizer wrote a fully-qualified stub ('json.load') linked via
    # use → short-stub → alias edges.  Follow that two-hop chain before
    # giving up so qualified builtin sources (CVE-2026-109830 config-file
    # read) taint.
    if hasattr(source_registry, 'is_source_member'):
        # Fix 119e/119f: bucket-indexed adjacency + precomputed per-stub hit
        # verdicts instead of per-pair alias fan-out expansion (the MISP
        # corpus quadratic: 2.03e9 expansions → O(use_targets+alias_edges)).
        _use_adj, _alias_adj, _dmi, _member_in, _ast_callee_in = _get_enrich_adjacency(graph)
        _stubs = _use_adj.get(func_vid, ())
        if _stub_hits is not None:
            for _sv in _stubs:
                if _sv in _stub_hits:
                    if (_php_mcall and not _chains_hit) or _literal_string_transform(graph, func_vid, func_name):
                        # Fix 164b: a bare-name stub hit proves SOME alias of
                        # the shared stub is a source member — not that THIS
                        # call site's receiver is one.  PHP method calls must
                        # qualify through their own receiver chain (see the
                        # 164b arm above); every other node shape (plain /
                        # static calls, other languages) keeps the original
                        # 72b semantics.
                        continue
                    graph.vs[func_vid]["taint_type"] = "source"
                    return True
        else:
            for stub_vid in _stubs:
                stub = graph.vs[stub_vid]
                candidates = [_vattr(stub, "name", "")]
                for alias_vid in _alias_adj.get(stub_vid, ()):
                    candidates.append(_vattr(graph.vs[alias_vid], "name", ""))
                for cand in candidates:
                    if "." in cand and source_registry.is_source_member(cand):
                        if (_php_mcall and not _chains_hit) or _literal_string_transform(graph, func_vid, func_name):
                            continue
                        graph.vs[func_vid]["taint_type"] = "source"
                        return True

    # Fix 79 (CVE-2026-32613): typed-receiver qualified fallback.  A Java
    # framework source member registered as "Pipeline.getExpectedArtifacts"
    # (TYPE-qualified to avoid bare-name FPs) can never match the call-node
    # name "inputPipeline.getExpectedArtifacts" — the receiver is a local
    # variable.  Rebuild "<ReceiverDeclaredType>.<method>" from the
    # receiver identifier's java_type and consult the registry with that,
    # so only calls whose receiver is DECLARED as the framework type hit.
    if hasattr(source_registry, 'is_source_member'):
        _t79 = _receiver_typed_lookup_name(
            graph, func_vid, func_name.rsplit(".", 1)[-1])
        if _t79 and source_registry.is_source_member(_t79):
            graph.vs[func_vid]["taint_type"] = "source"
            return True

    return False


# LEGACY: _enrich_from_summary 已迁移到 core/graph/function_summary.py（图原生摘要）


# ---------------------------------------------------------------------------
# Internal: sanitizer → LHS 传播
# ---------------------------------------------------------------------------

def _propagate_safe_taint(graph: ig.Graph) -> int:
    """将 sanitizer call 的 safe 标记传播到赋值 LHS 变量。

    当 ``$y = esc_attr($x)`` 时，``esc_attr`` call 节点已通过 ``_enrich_from_builtin``
    标记为 ``taint_type="safe"``，但 ``$y`` (LHS 标识符) 未被标记。
    ``parameters_back`` BFS 反向追踪时只看当前节点的 ``taint_type``，
    不会展开 RHS 子树，因此会把 ``$y`` 当作普通变量继续向上回溯到 source，
    产生误报。

    算法：
    1. 找出所有 assign operator 节点（label=operator, type=assign|aug_assign）
    2. 对每个 assign，取 LHS 标识符（ast[role=lhs]）和 RHS 子树根（ast[role=rhs]）
    3. 在 RHS AST 子树中 BFS 查找带 ``taint_type="safe"`` 的 call 节点
    4. 若找到，则将 LHS 标识符节点标记为 ``taint_type="safe"``
    5. 返回标记的节点数量
    """
    from core.graph.node_edge_schema import OperatorType, EdgeLabel

    count = 0
    assign_types = {OperatorType.ASSIGN.value, OperatorType.AUG_ASSIGN.value}

    for v in graph.vs:
        if _vattr(v, "label", "") != NodeLabel.OPERATOR.value:
            continue
        if _vattr(v, "type", "") not in assign_types:
            continue

        assign_vid = v.index

        # 取 LHS / RHS 节点（通过 ast 边的 role 区分）
        lhs_vids: list[int] = []
        rhs_vids: list[int] = []
        for e in graph.es.select(_source=assign_vid, label=EdgeLabel.AST.value):
            role = _vattr(e, "role", "")
            if role == "lhs":
                lhs_vids.append(e.target)
            elif role == "rhs":
                rhs_vids.append(e.target)

        if not lhs_vids or not rhs_vids:
            continue

        lhs_vid = lhs_vids[0]
        rhs_vid = rhs_vids[0]

        # 仅当 LHS 是标识符时才标记
        if _vattr(graph.vs[lhs_vid], "label", "") != NodeLabel.IDENTIFIER.value:
            continue

        # 已有 taint 标记（source/safe 等）则跳过，避免覆盖更高优先级的标注
        if _vattr(graph.vs[lhs_vid], "taint_type", ""):
            continue

        # 检查 RHS AST 子树中是否含 safe call 节点。
        # Fix 51d: concat(二元拼接)链 safe 是 per-operand 的 —
        # "a".addslashes($x)."b".$tainted 只有一个操作数被 sanitize,
        # 其余裸操作数仍可污染整个字符串。仅当 concat 树的【全部
        # 数据操作数】safe(或字面量)时才传播 safe 到 LHS。
        _root = graph.vs[rhs_vid]
        _root_is_call = (_vattr(_root, "label", "") == NodeLabel.OPERATOR.value
                         and _vattr(_root, "type", "") in ("call", "method_call", "static_call"))
        _root_safe = _vattr(_root, "taint_type", "") == "safe"
        # Fix 52d: when the RHS root is itself a call, the safe verdict
        # must come from the ROOT call (esc_attr-style).  A safe call
        # nested inside a passthrough/unresolved call (e.g. trim() inside
        # Utility::getFilePath — str_replace passthrough) does not decide
        # the LHS: passthrough semantics propagate taint from args, so
        # sanitizing one nested arg cannot sanitize the returned value.
        _allow_subtree_safe = (not _root_is_call) or _root_safe
        if (_rhs_has_safe_call(graph, rhs_vid) and _allow_subtree_safe
                and _rhs_concat_fully_safe(graph, rhs_vid)):
            graph.vs[lhs_vid]["taint_type"] = "safe"
            count += 1

    if count:
        logger.debug("_propagate_safe_taint: marked %d LHS variables as safe", count)
    return count


def _rhs_concat_fully_safe(graph: ig.Graph, root_vid: int) -> bool:
    """Fix 51d: RHS concat 树的每个数据操作数都必须是 safe 的。

    数据操作数 = identifier / const / call / member。
    - concat/encapsulated binary 节点 → 递归检查全部操作数
    - operator call 且 taint_type='safe' → 该操作数 safe
    - const(字面量) → safe
    - identifier 且 taint_type='safe' → safe
    - 其余(identifier/operator 未标 safe) → 不 safe → 整链不传播
    """
    from core.graph.node_edge_schema import EdgeLabel

    v = graph.vs[root_vid]
    vlabel = _vattr(v, "label", "")
    vtype = _vattr(v, "type", "")
    raw_type = _vattr(v, "raw_type", "")

    # concat / binary 拼接节点: 递归全部操作数
    _is_concat = (
        vlabel == NodeLabel.OPERATOR.value
        and (vtype in ("binary_op", "assign")
             or raw_type in ("BinaryOp", "encapsulated", "interpolated_string",
                             "template_string", "binary_expression"))
        and str(_vattr(v, "name", "")) in (".", "+", "concat", "")
    ) or raw_type == "encapsulated"
    if _is_concat:
        operands = [
            e.target for e in graph.es.select(_source=root_vid, label=EdgeLabel.AST.value)
            if _vattr(e, "role", "") in ("operand", "lhs", "rhs", "value", "left", "right")
        ]
        if not operands:
            return True
        return all(_rhs_concat_fully_safe(graph, o) for o in operands)

    # 单操作数形态
    if vlabel == NodeLabel.CONST.value:
        return True  # 字面量
    if vlabel == NodeLabel.OPERATOR.value:
        return _vattr(v, "taint_type", "") == "safe"
    if vlabel == NodeLabel.IDENTIFIER.value:
        return _vattr(v, "taint_type", "") == "safe"
    # 其余(function 引用等)保守视为不 safe
    return False


def _rhs_has_safe_call(graph: ig.Graph, root_vid: int) -> bool:
    """检查以 ``root_vid`` 为根的 AST 子树是否包含 ``taint_type="safe"`` 的 call 节点。

    仅遍历 AST 边，不跟随 DFG 边 — 我们只关心赋值右侧的即时语法结构，
    不展开数据流。
    """
    from core.graph.node_edge_schema import EdgeLabel

    queue = [root_vid]
    visited = {root_vid}

    while queue:
        vid = queue.pop(0)
        v = graph.vs[vid]

        # 命中 safe operator（包括 call/method_call/static_call）即返回
        if _vattr(v, "label", "") == NodeLabel.OPERATOR.value:
            if _vattr(v, "taint_type", "") == "safe":
                return True

        # BFS 进入 AST 子节点
        for e in graph.es.select(_source=vid, label=EdgeLabel.AST.value):
            child = e.target
            if child not in visited:
                visited.add(child)
                queue.append(child)

    return False


# ---------------------------------------------------------------------------
# Internal: parameter 标记
# ---------------------------------------------------------------------------

def _mark_passthrough_params(graph: ig.Graph, func_vid: int, passthrough_indices: list[int]):
    """标记 function 下对应的 parameter 节点为 passthrough_arg。

    遍历 function → own → parameter，匹配 index。
    """
    idx_set = set(i for i in passthrough_indices if isinstance(i, int))
    for e in graph.es.select(_source=func_vid, label="own"):
        target = graph.vs[e.target]
        if _vattr(target, "label") != NodeLabel.PARAMETER.value:
            continue
        pidx = _vattr(target, "index")
        if pidx is not None and int(pidx) in idx_set:
            graph.vs[e.target]["taint_type"] = "passthrough_arg"


def _enrich_source_variables(graph: ig.Graph) -> int:
    """标注图中的 source variable 节点（PHP superglobals、JS source roots 等）。

    这些变量是用户可控的 source，但在图中以 identifier 节点表示，
    不经过 function/call 路径，需要单独标注。
    """
    from core.graph.node_edge_schema import NodeLabel

    count = 0
    for v in graph.vs:
        if _vattr(v, "label") != NodeLabel.IDENTIFIER.value:
            continue
        if _vattr(v, "taint_type"):  # 已标注，跳过
            continue
        name = _vattr(v, "name", "")
        if _is_source_var(name, _vattr(v, "language", "")):
            graph.vs[v.index]["taint_type"] = "source"
            count += 1
    return count


# PHP superglobals that can be subscript-assigned (e.g. $_GET['x'] = ...).
# $_SERVER is excluded: its keys are server-config values and reassigning
# one doesn't neutralize user-controlled HTTP_* fields in the same array.
_SUPERGLOBAL_SUBSCRIPT_PARENTS: frozenset[str] = frozenset({
    "$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_FILES",
})


# PHP stream wrappers that read the raw HTTP request body. Reading them
# returns fully attacker-controlled data — same trust level as $_POST.
# (CVE-2026-41229: froxlor API reads php://input, json_decodes it and lets
# params flow into userdata.inc.php via file_put_contents.)
_PHP_INPUT_READ_FUNCS: frozenset[str] = frozenset({
    "file_get_contents", "file", "fopen", "stream_get_contents", "readfile",
})


def _enrich_php_input_sources(graph: ig.Graph, language: str) -> int:
    """Fix 75: mark ``file_get_contents('php://input')``-style call nodes
    (first argument is the literal stream wrapper) as taint sources.

    Only fires on the exact php://input literal — reading a VARIABLE path
    stays unannotated (its taint flows via the builtin passthrough[0]
    entry).  Runs after the builtin pass so the generic passthrough
    annotation on these calls is overridden to ``source``.
    """
    from core.graph.node_edge_schema import NodeLabel

    if language != "php":
        return 0
    marked = 0
    for v in graph.vs:
        if _vattr(v, "label", "") != NodeLabel.OPERATOR.value:
            continue
        if _vattr(v, "type", "") not in ("call", "method_call"):
            continue
        name = (_vattr(v, "name", "") or "").rsplit(".", 1)[-1]
        if name not in _PHP_INPUT_READ_FUNCS:
            continue
        if _vattr(v, "taint_type", "") == "source":
            continue
        # First positional argument must be a string const naming the wrapper
        arg0_vid: int | None = None
        for eid in graph.incident(v.index, mode="out"):
            e = graph.es[eid]
            if _vattr(e, "label", "") != "ast" or _vattr(e, "role", "") != "arg":
                continue
            idx = _vattr(e, "index", "")
            aidx = _vattr(e, "arg_index", "")
            if str(idx) in ("", "0") or str(aidx) in ("", "0"):
                arg0_vid = e.target
                break
        if arg0_vid is None:
            continue
        av = graph.vs[arg0_vid]
        if _vattr(av, "label", "") != NodeLabel.CONST.value:
            continue
        raw = str(_vattr(av, "name", "") or _vattr(av, "value", "") or "").strip().strip("'\"")
        if "php://input" not in raw.lower():
            continue
        graph.vs[v.index]["taint_type"] = "source"
        graph.vs[v.index]["taint_origin"] = "php_input"
        marked += 1
    if marked:
        logger.info('[KnowledgeBridge] Fix 75: marked %d php://input source calls', marked)
    return marked


def _find_enclosing_function(graph: ig.Graph, vid: int) -> int | None:
    """Walk ``own`` edges upward from *vid* to find an ancestor function node.

    Falls back to ``ast`` edges if no ``own`` parent exists (identifiers inside
    operator subtrees are often linked via ``ast`` rather than ``own``).
    Returns the function vertex id, or ``None`` if not found within 15 hops.
    """
    from core.graph.node_edge_schema import NodeLabel

    visited: set[int] = set()
    current = vid
    for _ in range(15):
        if current is None or current in visited:
            break
        visited.add(current)
        # Prefer 'own' edge, then 'ast' edge
        parent_vid: int | None = None
        for e in graph.es.select(_target=current, label="own"):
            parent_vid = e.source
            break
        if parent_vid is None:
            for e in graph.es.select(_target=current, label="ast"):
                # Skip condition/callee edges — they don't represent enclosure
                role = _vattr(e, "role", "")
                if role in ("condition", "callee"):
                    continue
                parent_vid = e.source
                break
        if parent_vid is None:
            break
        if _vattr(graph.vs[parent_vid], "label", "") == NodeLabel.FUNCTION.value:
            return parent_vid
        current = parent_vid
    return None


def _record_sanitized_superglobal_members(graph: ig.Graph) -> None:
    """Detect ``$_GET['key'] = expr`` assignments and mark use-site nodes safe.

    When a superglobal subscript is reassigned with a sanitized value inside a
    function, subsequent reads of the same subscript in that function reflect
    the sanitized value, not the original user input.  Instead of recording the
    assignment for the analyzer to re-check at every source site (the old
    approach), this function **directly rewrites** ``taint_type`` from
    ``source`` to ``safe`` on the relevant superglobal and member nodes that
    appear *after* the assignment in the same file + function scope.

    The analyzer then simply checks ``taint_type == "safe"`` before treating a
    superglobal node as a source — no overwritten bookkeeping required.
    """
    from core.graph.node_edge_schema import NodeLabel, EdgeLabel, OperatorType

    assign_types = {OperatorType.ASSIGN.value, OperatorType.AUG_ASSIGN.value}
    marked = 0

    for v in graph.vs:
        if _vattr(v, "label", "") != NodeLabel.OPERATOR.value:
            continue
        if _vattr(v, "type", "") not in assign_types:
            continue

        assign_vid = v.index

        # Find LHS child via ast[role=lhs]
        lhs_vid: int | None = None
        for e in graph.es.select(_source=assign_vid, label=EdgeLabel.AST.value):
            if _vattr(e, "role", "") == "lhs":
                lhs_vid = e.target
                break
        if lhs_vid is None:
            continue

        # LHS must be a property/identifier (subscript member)
        lhs_label = _vattr(graph.vs[lhs_vid], "label", "")
        if lhs_label != NodeLabel.IDENTIFIER.value:
            continue

        # Check if LHS has a MEMBER edge from a superglobal parent
        superglobal_name = ""
        for me in graph.es.select(_target=lhs_vid, label="member"):
            parent_name = _vattr(graph.vs[me.source], "name", "")
            if parent_name in _SUPERGLOBAL_SUBSCRIPT_PARENTS:
                superglobal_name = parent_name
                break
        if not superglobal_name:
            continue

        member_key = _vattr(graph.vs[lhs_vid], "name", "")
        if not member_key:
            continue

        # Skip variable-key assignments (e.g. $_POST[$key] = normalize(...)).
        # These don't sanitize a SPECIFIC member, and marking them would
        # incorrectly suppress all downstream superglobal uses.
        # Literal string keys contain quotes; variable keys start with $.
        stripped_key = member_key.strip("'\"")
        if stripped_key.startswith("$"):
            continue

        # --- RHS safe-callee check (recursive) ---
        # Only mark use sites if the RHS contains a safe/sanitizer
        # function call somewhere in its AST subtree. This catches both
        # direct sanitizers (e.g. $_GET['x'] = strtr(...)) and nested
        # sanitizers (e.g. $_GET['x'] = preg_replace(..., strtr(...))).
        # If the RHS contains NO safe callee at all, the reassignment
        # does NOT neutralize the taint and the nodes stay source.
        rhs_vid: int | None = None
        for e in graph.es.select(_source=assign_vid, label=EdgeLabel.AST.value):
            if _vattr(e, "role", "") == "rhs":
                rhs_vid = e.target
                break
        if rhs_vid is None:
            continue  # no RHS — skip

        # Recursively scan RHS AST subtree for safe callees
        def _rhs_has_safe_callee(vid: int, depth: int = 0,
                                  visited: set | None = None) -> bool:
            if visited is None:
                visited = set()
            if vid in visited or depth > 12:
                return False
            visited.add(vid)
            node = graph.vs[vid]
            callee = _vattr(node, "callee", "") or _vattr(node, "name", "")
            if callee:
                # Check builtin_knowledge safe=True
                try:
                    from core.core_engine.php.builtin_knowledge import KNOWLEDGE as _PHP_BK
                    entry = _PHP_BK.get(callee)
                    if isinstance(entry, dict) and entry.get("safe"):
                        return True
                except Exception:
                    pass
                # Check taint_type=safe from enrich_taint
                for ue in graph.es.select(_source=vid, label="use"):
                    fv = graph.vs[ue.target]
                    if _vattr(fv, "label", "") == NodeLabel.FUNCTION.value:
                        if _vattr(fv, "taint_type", "") == "safe":
                            return True
                        break
            # Recurse into AST children
            for e in graph.es.select(_source=vid, label=EdgeLabel.AST.value):
                if _rhs_has_safe_callee(e.target, depth + 1, visited):
                    return True
            return False

        if not _rhs_has_safe_callee(rhs_vid):
            continue  # No safe callee in RHS — leave nodes as source

        file_path = _vattr(graph.vs[assign_vid], "file_path", "")
        lineno = _vattr(graph.vs[assign_vid], "lineno", 0) or 0
        func_vid = _find_enclosing_function(graph, assign_vid)

        # --- Mark downstream superglobal + member nodes as safe ---
        # Find all superglobal nodes of the same name in the SAME FILE and
        # SAME FUNCTION with lineno GREATER than the assignment lineno, and
        # set their taint_type from "source" to "safe".
        for cand in graph.vs:
            if _vattr(cand, "name", "") != superglobal_name:
                continue
            if _vattr(cand, "label", "") != NodeLabel.IDENTIFIER.value:
                continue
            if _vattr(cand, "file_path", "") != file_path:
                continue
            cand_lineno = _vattr(cand, "lineno", 0) or 0
            if cand_lineno <= lineno:
                continue
            # Same function scope (if determinable on both sides)
            cand_func = _find_enclosing_function(graph, cand.index)
            if func_vid is not None and cand_func is not None and cand_func != func_vid:
                continue
            if _vattr(cand, "taint_type", "") == "source":
                graph.vs[cand.index]["taint_type"] = "safe"
                marked += 1

        # Also mark corresponding member/property nodes (e.g. 'package') that
        # have a member edge FROM one of these sanitized superglobal nodes and
        # appear after the assignment line.
        for cand in graph.vs:
            if _vattr(cand, "label", "") != NodeLabel.IDENTIFIER.value:
                continue
            if _vattr(cand, "name", "").strip("'\"") != member_key.strip("'\""):
                continue
            if _vattr(cand, "file_path", "") != file_path:
                continue
            cand_lineno = _vattr(cand, "lineno", 0) or 0
            if cand_lineno <= lineno:
                continue
            # Must have a member edge from a node named superglobal_name
            has_sg_parent = False
            for me in graph.es.select(_target=cand.index, label="member"):
                if _vattr(graph.vs[me.source], "name", "") == superglobal_name:
                    has_sg_parent = True
                    break
            if not has_sg_parent:
                continue
            # Same function scope (if determinable on both sides)
            cand_func = _find_enclosing_function(graph, cand.index)
            if func_vid is not None and cand_func is not None and cand_func != func_vid:
                continue
            if _vattr(cand, "taint_type", "") == "source":
                graph.vs[cand.index]["taint_type"] = "safe"
                marked += 1

    if marked:
        logger.debug(
            "_record_sanitized_superglobal_members: marked %d nodes taint_type=safe",
            marked,
        )


def _enrich_jmx_mbean_params(graph: ig.Graph) -> int:
    """Fix 45: JMX MBean 实现类的方法参数 = source。

    类 -crg-> 名字以 MBean 结尾的接口（implements XxxMBean）意味着该类的
    public 方法通过 MBeanServer 暴露给 JMX 客户端（Jolokia HTTP 桥、
    jconsole 等）远程 exec 并传任意参数。CVE-2026-42588 即 Jolokia exec
    BrokerView.addNetworkConnector(String) 触发 VM transport brokerConfig
    加载任意 Spring XML。

    建模：实现类每个方法中类型为 String/ObjectName/Object 的参数标注
    taint_type=source, taint_origin=jmx-mbean。
    """
    from core.graph.node_edge_schema import NodeLabel

    mbean_iface_targets = set()
    for e in graph.es.select(label="crg"):
        tname = _vattr(graph.vs[e.target], "name", "")
        if isinstance(tname, str) and tname.endswith("MBean"):
            mbean_iface_targets.add(e.target)
    if not mbean_iface_targets:
        return 0

    impl_classes = set()
    for e in graph.es.select(label="crg"):
        if e.target in mbean_iface_targets:
            impl_classes.add(e.source)
    if not impl_classes:
        return 0

    _SOURCE_PARAM_TYPES = {"String", "ObjectName", "Object", "java.lang.String"}
    count = 0
    for cls_vid in impl_classes:
        for fe in graph.es.select(_source=cls_vid, label="own"):
            fnode = graph.vs[fe.target]
            if _vattr(fnode, "label") != NodeLabel.FUNCTION.value:
                continue
            for pe in graph.es.select(_source=fe.target, label="own"):
                pnode = graph.vs[pe.target]
                if _vattr(pnode, "label") != NodeLabel.PARAMETER.value:
                    continue
                if _vattr(pnode, "taint_type"):
                    continue
                ptype = _vattr(pnode, "java_type", "") or _vattr(pnode, "param_type", "") or ""
                bare = str(ptype).split("<")[0].strip()
                if "." in bare:
                    bare = bare.rsplit(".", 1)[-1]
                if bare in _SOURCE_PARAM_TYPES:
                    graph.vs[pe.target]["taint_type"] = "source"
                    graph.vs[pe.target]["taint_origin"] = "jmx-mbean"
                    count += 1
    return count


def _enrich_annotated_params(graph: ig.Graph) -> int:
    """标注图中带有 source 注解的 parameter 节点。

    遍历 parameter → own → annotation 节点，检查注解是否为已知的 source 注解（如
    Java 的 @RequestParam, @PathVariable），如果是则将 parameter 标注为 taint_type=source。
    """
    from core.graph.node_edge_schema import NodeLabel

    # 各语言的 source 注解名集合
    SOURCE_ANNOTATIONS: dict[str, set[str]] = {
        'java': {
            'RequestParam', 'PathVariable', 'RequestBody', 'ModelAttribute',
            'RequestHeader', 'CookieValue', 'MatrixVariable', 'PathParam',
        },
        'kotlin': {
            'RequestParam', 'PathVariable', 'RequestBody', 'ModelAttribute',
            'RequestHeader', 'CookieValue', 'MatrixVariable', 'PathParam',
        },
    }
    # 合并为全局集合（目前只有 Java/Kotlin 使用注解检测）
    _all_annotations = set()
    for anns in SOURCE_ANNOTATIONS.values():
        _all_annotations.update(anns)

    count = 0
    for v in graph.vs:
        if _vattr(v, "label") != NodeLabel.PARAMETER.value:
            continue
        if _vattr(v, "taint_type"):
            continue
        # 遍历 parameter → own → annotation 子节点
        for e in graph.es.select(_source=v.index, label="own"):
            target = graph.vs[e.target]
            if _vattr(target, "label") != NodeLabel.ANNOTATION.value:
                continue
            ann_name = _vattr(target, "name", "")
            ann_scope = _vattr(target, "scope", "")
            # 只处理参数级注解
            if ann_scope != "param-annotation":
                continue
            if ann_name in _all_annotations:
                graph.vs[v.index]["taint_type"] = "source"
                graph.vs[v.index]["taint_origin"] = f"@{ann_name}"
                count += 1
                break
    return count


# ---------------------------------------------------------------------------
# Fix 179a (CVE-2026-64618 Apache Fineract): request-body-bound DTO types
# ---------------------------------------------------------------------------
# Parameter annotations that bind a whole DTO from the request body/form.
_REQUEST_BOUND_PARAM_ANNOS: frozenset[str] = frozenset({
    "RequestBody", "ModelAttribute", "BeanParam",
})
# JAX-RS resource methods whose un-annotated parameter IS the message body
# (a GET has no entity parameter).
_JAXRS_BODY_METHOD_ANNOS: frozenset[str] = frozenset({"POST", "PUT", "PATCH"})
_JAXRS_IMPORT_PREFIXES: tuple[str, ...] = ("jakarta.ws.rs.", "javax.ws.rs.")
# Spring handler mapping annotations: an un-annotated POJO parameter of a
# handler method is an implicit @ModelAttribute (Fix 172d doctrine).
_SPRING_HANDLER_MAPPING_ANNOS: frozenset[str] = frozenset({
    "GetMapping", "PostMapping", "PutMapping", "DeleteMapping",
    "PatchMapping", "RequestMapping",
})
# Parameter annotations that do not change where a parameter's value comes
# from: bean-validation hints on an implicit request param, and Swagger /
# OpenAPI documentation annotations (Fineract: `@Parameter(description = ...)
# RetrieveLoansPointInTimeRequest request` on a JAX-RS @POST entity parameter —
# 17 such parameters in the 1.15.0 portfolio subtree; the annotation only
# documents the body, it never rebinds the parameter).
_REQUEST_BOUND_NEUTRAL_PARAM_ANNOS: frozenset[str] = frozenset({
    "Valid", "Validated", "Size", "NotNull", "NotEmpty", "NotBlank",
    "Pattern", "Min", "Max", "Length", "Email", "Positive",
    "PositiveOrZero", "Negative", "Digits", "Range", "DateTimeFormat",
    "NumberFormat", "SuppressWarnings", "Nullable", "NonNull",
    "Parameter", "Schema", "Example", "Examples", "Hidden",
    "ApiParam", "ApiModel", "ApiModelProperty", "ApiImplicitParam",
})
# Object-identity methods never return request data.
_DTO_NON_ACCESSOR_NAMES: frozenset[str] = frozenset({
    "toString", "hashCode", "getClass", "equals", "wait", "notify",
    "notifyAll",
})


def _request_bound_dto_types(graph: ig.Graph) -> set[str]:
    """Fix 179a: simple names of DTO classes that some parameter in the
    graph binds from the HTTP request body.

    Evidence is graph-local (own edges only, Fix 172d doctrine):
      * the parameter carries @RequestBody / @ModelAttribute / @BeanParam; or
      * the parameter is un-annotated (or only validation-annotated) and its
        owner method is a JAX-RS @POST/@PUT/@PATCH resource method (the file
        imports jakarta.ws.rs./javax.ws.rs.) — the un-annotated parameter of
        such a method IS the message-body entity; or
      * the parameter is un-annotated and its owner method is a Spring
        handler mapping method (implicit @ModelAttribute POJO binding).

    The type must be a class declared in the corpus (label 'class'), which
    excludes every JDK/servlet/framework-injected type (String, Map,
    HttpServletRequest, UriInfo, BindingResult, ...) without listing them.
    """
    corpus_classes: set[str] = set()
    file_imports: dict[str, list[str]] = {}
    for v in graph.vs:
        lbl = _vattr(v, "label", "")
        if lbl == "import":
            fp = str(_vattr(v, "file_path", "") or "")
            if fp:
                file_imports.setdefault(fp, []).append(str(_vattr(v, "name", "") or ""))
        elif (lbl == "class" and _vattr(v, "type", "") == "class"
              and _vattr(v, "language", "") == "java"):
            nm = str(_vattr(v, "name", "") or "")
            if nm:
                corpus_classes.add(nm.rsplit(".", 1)[-1].split("<", 1)[0].strip())
    if not corpus_classes:
        return set()

    def _own_children(vid: int, label: str):
        for e in graph.es.select(_source=vid, label="own"):
            tgt = graph.vs[e.target]
            if _vattr(tgt, "label", "") == label:
                yield tgt

    types: set[str] = set()
    for v in graph.vs:
        if _vattr(v, "label", "") != NodeLabel.PARAMETER.value:
            continue
        if _vattr(v, "language", "") != "java":
            continue
        jt = str(_vattr(v, "java_type", "") or "")
        jt = jt.rsplit(".", 1)[-1].split("<", 1)[0].strip()
        if not jt or jt not in corpus_classes:
            continue
        param_annos = {
            str(_vattr(a, "name", "") or "").lstrip("@")
            for a in _own_children(v.index, NodeLabel.ANNOTATION.value)
            if _vattr(a, "scope", "") in ("", "param-annotation")
        }
        if param_annos & _REQUEST_BOUND_PARAM_ANNOS:
            types.add(jt)
            continue
        if any(a not in _REQUEST_BOUND_NEUTRAL_PARAM_ANNOS for a in param_annos):
            # Bound by some other annotation (@QueryParam/@PathParam/
            # @AuthenticationPrincipal/...) — not the body.
            continue
        method_vid = None
        for e in graph.es.select(_target=v.index, label="own"):
            if _vattr(graph.vs[e.source], "label", "") == NodeLabel.FUNCTION.value:
                method_vid = e.source
                break
        if method_vid is None:
            continue
        method_annos = {
            str(_vattr(a, "name", "") or "").lstrip("@")
            for a in _own_children(method_vid, NodeLabel.ANNOTATION.value)
        }
        if not method_annos:
            continue
        bound = False
        if method_annos & _JAXRS_BODY_METHOD_ANNOS:
            imports = file_imports.get(str(_vattr(v, "file_path", "") or ""), ())
            if any(imp.startswith(p) for imp in imports for p in _JAXRS_IMPORT_PREFIXES):
                bound = True
        if not bound and method_annos & _SPRING_HANDLER_MAPPING_ANNOS:
            bound = True
        if bound:
            types.add(jt)
    return types


def _enrich_request_bound_dto_accessors(graph: ig.Graph, language: str) -> int:
    """Fix 179a: zero-arg accessor calls on a receiver DECLARED as a
    request-body-bound DTO type are sources.

    ``advancedSearch(final AdHocQuerySearchRequest request)`` (JAX-RS
    @POST entity parameter) → ``searchReadService.retrieveAdHocQueryMatchingData(
    request)`` → ``request.getOutStandingAmountPercentageCondition()``.  The
    framework deserialises the body into the DTO's fields and the accessors
    are usually Lombok-generated (absent from the source), so no summary or
    receiver trace can ever prove the getter's return derives from the
    request; the request binding itself is the proof.  Receiver type is
    resolved with the Fix 79/133c typed-receiver lookup (declared java_type
    of the receiver identifier/parameter), so only receivers DECLARED as the
    DTO qualify — bare same-name getters on other types never match.
    Setters and Object identity methods are excluded; positional-argument
    calls are not accessors.
    """
    if language != "java":
        return 0
    try:
        types = _request_bound_dto_types(graph)
    except Exception as e:
        logger.debug("[KnowledgeBridge] Fix 179a: request-bound type scan failed: %s", e)
        return 0
    if not types:
        return 0
    # operator vids owning at least one positional ast arg (one linear pass;
    # EdgeSeq.select per node is O(E) on the big Java corpora).
    has_positional_arg: set[int] = set()
    for e in graph.es:
        if e["label"] == "ast" and e.attributes().get("role") == "arg":
            has_positional_arg.add(e.source)
    count = 0
    for v in graph.vs:
        if _vattr(v, "label", "") != NodeLabel.OPERATOR.value:
            continue
        if _vattr(v, "type", "") not in ("call", "method_call", "static_call"):
            continue
        if _vattr(v, "language", "") != "java":
            continue
        if _vattr(v, "taint_type", ""):
            continue
        name = str(_vattr(v, "name", "") or "")
        if "." not in name:
            continue
        short = name.rsplit(".", 1)[-1]
        if short.startswith("set") or short in _DTO_NON_ACCESSOR_NAMES:
            continue
        if v.index in has_positional_arg:
            continue
        typed = _receiver_typed_lookup_name(graph, v.index, short)
        if not typed:
            continue
        recv_type = typed.rsplit(".", 1)[0]
        if recv_type not in types:
            continue
        graph.vs[v.index]["taint_type"] = "source"
        graph.vs[v.index]["taint_origin"] = f"request_body_bound_dto:{recv_type}"
        count += 1
    if count:
        logger.info("[KnowledgeBridge] Fix 179a: marked %d accessor calls as source "
                    "(request-body-bound DTO types: %s)", count, sorted(types))
    return count


def _enrich_framework_safe_methods(graph: ig.Graph, safe_methods: set[str]) -> int:
    """标注框架 safe 方法的 call 节点为 taint_type=safe。

    这些方法的返回值经过安全转换（hash/枚举/常量），不应传播污点。
    """
    count = 0
    for v in graph.vs:
        vlabel = _vattr(v, "label", "")
        vtype = _vattr(v, "type", "")
        if vlabel != NodeLabel.OPERATOR.value or vtype not in ("method_call", "static_call"):
            continue
        if _vattr(v, "taint_type"):
            continue
        name = _vattr(v, "name", "")
        if name in safe_methods:
            graph.vs[v.index]["taint_type"] = "safe"
            count += 1
    return count


def _enrich_repair_calls(graph: ig.Graph, repair_funcs: frozenset[str]) -> int:
    """标注内置 sanitizer 的 call 节点为 taint_type=safe。

    _REPAIR_FUNCTIONS 中的函数（htmlspecialchars, intval, shlex.quote 等）
    是内置 sanitizer。标记它们的 call 节点为 safe，使 function_summary
    能正确识别包含 sanitizer 的 return path 为 safe。
    """
    from core.graph.node_edge_schema import NodeLabel as _NL
    from core.graph.graph_analyzer import _CALL_TYPES, _REPAIR_BARE_BY_LANG
    count = 0
    for v in graph.vs:
        vlabel = _vattr(v, "label", "")
        vtype = _vattr(v, "type", "")
        if vlabel != _NL.OPERATOR.value:
            continue
        if vtype not in _CALL_TYPES:
            continue
        if _vattr(v, "taint_type"):
            continue
        callee = _vattr(v, "callee", "")
        name = _vattr(v, "name", "")
        # Match by callee name (short name like "htmlspecialchars")
        # or full name (like "html.escape", "shlex.quote")
        short = callee or (name.split(".")[-1] if "." in name else name)
        # Fix 162f (CVE-2026-62643): language-scoped bare repair names.
        # The flat set is language-blind — bare 'tag' (Rails helper)
        # stamped taint_type=safe on PHP html::tag() call nodes
        # (raw HTML builder), which function_summary 3a then read as
        # a sanitizer return.  Union the NODE's language entry instead.
        _lang162f = (_vattr(v, "language", "") or "").lower()
        _extra162f = _REPAIR_BARE_BY_LANG.get(_lang162f, frozenset())
        if (short in repair_funcs or name in repair_funcs
                or short in _extra162f or name in _extra162f):
            graph.vs[v.index]["taint_type"] = "safe"
            count += 1
    return count

def _enrich_framework_request_params(graph: ig.Graph, source_registry) -> int:
    """标注图中匹配框架 request 对象名称的 parameter 节点为 source。

    当 source_registry 中有框架的 request_object_names 配置时（如 Symfony 的
    {'request', '$request'}），函数参数名匹配该集合的 parameter 节点被标记为
    taint_type=source。适用于 PHP/Symfony、PHP/Laravel 等通过 DI 注入 request 的框架。

    要求参数同时满足以下至少一个条件，避免参数名碰巧叫 request 的误标：
    - 参数名在 request_object_names 中
    - 参数的 type_hint 包含 'Request'（如 Request, RequestInterface）
    """
    from core.graph.node_edge_schema import NodeLabel

    # 从 source_registry 收集所有框架的 request 对象名称
    request_names: set[str] = set()
    if hasattr(source_registry, 'framework_request_objects'):
        request_names.update(source_registry.framework_request_objects)

    if not request_names:
        return 0

    count = 0
    for v in graph.vs:
        if _vattr(v, "label") != NodeLabel.PARAMETER.value:
            continue
        if _vattr(v, "taint_type"):
            continue
        name = _vattr(v, "name", "")
        if not name:
            continue
        # PHP 参数名含 $ 前缀（如 $request），也检查不含 $ 的版本
        clean = name.lstrip("$")
        name_match = name in request_names or clean in request_names
        if not name_match:
            continue
        # Verify the parameter is actually an HTTP Request object:
        # check type_hint for 'Request' substring (e.g. Request,
        # RequestInterface, ServerRequestInterface, HttpFoundation\Request).
        type_hint = _vattr(v, "type_hint", "")
        if "Request" not in type_hint:
            continue
        graph.vs[v.index]["taint_type"] = "source"
        graph.vs[v.index]["taint_origin"] = "framework_request_param"
        count += 1
    return count


def _enrich_fastapi_upload_params(graph: ig.Graph, source_registry) -> int:
    """Fix 85 (CVE-2026-44566 Open WebUI): FastAPI/Starlette ``UploadFile``
    route parameters are HTTP sources.

    FastAPI uploads arrive as dependency-injected params
    (``file: UploadFile = File(...)``).  The whole object is
    attacker-controlled — filename, content_type and the byte stream —
    and path-traversal chains (``file.filename`` → f-string →
    ``open(path, "wb")``) only become reachable when the parameter node
    seeds taint.  Detection is purely graph-native: the Python
    normalizer stores the annotation on parameter nodes
    (``type_hint``), so no AST re-walk is needed.

    Semantic gate: when the project's requirements explicitly declare a
    DIFFERENT framework (flask/django), an ``UploadFile``-annotated
    parameter is more likely an unrelated user class — skip.  Unknown /
    fastapi / no marker → apply (the annotation is strong evidence).
    """
    # Fix 192c: multi-framework registry — 'fastapi' declared alongside
    # another framework (PraisonAI flask+fastapi) must still apply.
    if not _py_framework_applies(source_registry, "fastapi"):
        return 0

    import re as _re

    count = 0
    for v in graph.vs:
        if _vattr(v, "label") != "parameter":
            continue
        if _vattr(v, "taint_type"):
            continue
        node_lang = _vattr(v, "language", "")
        if node_lang and node_lang != "python":
            continue
        th = _vattr(v, "type_hint", "") or ""
        # \b keeps MyUploadFileX / UploadFileHelper from matching.
        if not _re.search(r"\bUploadFile\b", th):
            continue
        graph.vs[v.index]["taint_type"] = "source"
        graph.vs[v.index]["taint_origin"] = "fastapi_upload_param"
        count += 1
    if count:
        logger.info(
            "[KnowledgeBridge] Fix 85: marked %d FastAPI UploadFile param(s) as sources",
            count,
        )
    return count

def _enrich_fastapi_body_params(graph: ig.Graph, source_registry) -> int:
    """Fix 118 (CVE-2026-42048 langflow <=1.8.4): FastAPI Pydantic body-model
    route parameters are HTTP sources.

    FastAPI binds the JSON request body to a route-handler parameter whose
    annotation is a Pydantic ``BaseModel`` subclass::

        class BulkDeleteRequest(BaseModel):
            kb_names: List[str]

        @router.delete("")
        async def delete_knowledge_bases_bulk(request: BulkDeleteRequest, ...):
            for kb_name in request.kb_names: ...

    Every member read off that parameter is attacker-controlled, yet no
    ``request.args``-style framework member ever appears — member-based
    sources can never fire.  Chains like ``request.kb_names`` →
    ``kb_user_path / kb_name`` → ``shutil.rmtree`` only become reachable
    when the parameter seeds taint.

    Discriminators (all graph-native):
    1. *Model set*: project-local classes whose CRG EXTENDS closure reaches
       ``BaseModel`` (the pydantic root is an external stub node).  Depends
       aliases such as ``CurrentActiveUser = Annotated[User, Depends(...)]``
       are Assign aliases, not ClassDefs — they never join the set.
    2. *Route scope*: only parameters of functions carrying a router
       decorator whose last segment is an HTTP verb (``router.delete``,
       ``app.post``, ``api_router.api_route``…).  Internal helpers typed
       with the same DTO stay untainted.
    3. *Depends exclusion*: an inline ``Annotated[X, Depends(...)`` hint is
       dependency injection, not a body binding — skipped even when X is a
       BaseModel subclass.

    Semantic gate mirrors Fix 85: skip when requirements declare a
    DIFFERENT framework.  Unknown / fastapi → apply.
    """
    # Fix 192c: multi-framework registry — 'fastapi' declared alongside
    # another framework (PraisonAI flask+fastapi) must still apply.
    if not _py_framework_applies(source_registry, "fastapi"):
        return 0

    import re as _re

    # --- 1. BaseModel subclass closure over CRG EXTENDS edges -------------
    _ROOT_BASES = {"BaseModel"}
    # child_class_name -> [base_class_names]
    extends_map: dict[str, list[str]] = {}
    has_type_attr = "type" in graph.es.attributes()
    for e in graph.es:
        if e["label"] != "crg":
            continue
        if not has_type_attr or e["type"] != "extends":
            continue
        child = graph.vs[e.source]
        base = graph.vs[e.target]
        if _vattr(child, "label") != "class" or _vattr(base, "label") != "class":
            continue
        c_name = _vattr(child, "name", "")
        b_name = _vattr(base, "name", "")
        if c_name and b_name:
            extends_map.setdefault(c_name, []).append(b_name)

    model_set = set(_ROOT_BASES)
    changed = True
    while changed:  # fixpoint: class extends anything already in the set
        changed = False
        for c_name, bases in extends_map.items():
            if c_name in model_set:
                continue
            if any(b in model_set for b in bases):
                model_set.add(c_name)
                changed = True
    model_set -= _ROOT_BASES  # the root stub itself is not a project class

    if not model_set:
        return 0

    # --- 2. functions owning a route decorator -----------------------------
    _route_dec = _re.compile(
        r"(?:^|\.)(?:get|post|put|delete|patch|head|options|api_route|route)$")
    route_funcs: set[int] = set()
    for v in graph.vs:
        if _vattr(v, "label") != "annotation":
            continue
        if _vattr(v, "raw_type") != "Decorator":
            continue
        if not _route_dec.search(_vattr(v, "name", "") or ""):
            continue
        for e in graph.incident(v.index, mode="in"):
            edge = graph.es[e]
            if edge["label"] == "own":
                route_funcs.add(edge.source)
    if not route_funcs:
        return 0

    # params of route functions (own edges from function nodes)
    route_params: set[int] = set()
    for fidx in route_funcs:
        for e in graph.incident(fidx, mode="out"):
            edge = graph.es[e]
            if edge["label"] != "own":
                continue
            tgt = graph.vs[edge.target]
            if _vattr(tgt, "label") == "parameter":
                route_params.add(edge.target)

    # --- 3. mark params typed with a project BaseModel subclass ------------
    model_pat = {m: _re.compile(r"\b{}\b".format(_re.escape(m))) for m in model_set}
    count = 0
    for pidx in route_params:
        v = graph.vs[pidx]
        if _vattr(v, "taint_type"):
            continue
        th = _vattr(v, "type_hint", "") or ""
        if not th or "Depends" in th:
            continue
        if not any(pat.search(th) for pat in model_pat.values()):
            continue
        graph.vs[pidx]["taint_type"] = "source"
        graph.vs[pidx]["taint_origin"] = "fastapi_body_param"
        count += 1
    if count:
        logger.info(
            "[KnowledgeBridge] Fix 118: marked %d FastAPI body-model param(s) as sources",
            count,
        )
    return count


def _enrich_fastapi_query_params(graph: ig.Graph, source_registry) -> int:
    """Fix 156a (CVE-2026-133968): FastAPI scalar route parameters are HTTP
    sources.

    FastAPI binds each simple-typed route-handler parameter to a request
    slot — query string, path segment, form field or header — so values
    like ``image: Optional[str] = None`` (PUT /datastore/image) are
    attacker-controlled strings that flow into application code without
    any ``request.*`` member read ever appearing.  Fix 85 covers the
    ``UploadFile`` object and Fix 118 the Pydantic body model; the scalar
    param family stayed invisible, so path-traversal chains seeded by a
    query-param ``image`` (image_id -> _filename -> os.path.join ->
    shutil.copy dest, MONAI Label 0.8.5 CVE-2026-133968) were unreachable.

    Discriminators (all graph-native, mirroring Fix 118):
    1. *Route scope*: only parameters of functions carrying a router
       decorator whose last segment is an HTTP verb (``router.put``,
       ``app.get``, ``api_router.api_route``...).
    2. *Scalar shape*: the type_hint's identifier tokens, after removing
       wrapper/annotation keywords (Optional/Annotated/List/Union/Query/
       Path/Form/Header/Cookie/Body/Depends/None), must ALL be scalar
       names (str/bytes/int/float/bool).  Project classes (User,
       BulkDeleteRequest), framework injection objects (BackgroundTasks,
       Request, UploadFile) and Depends hints fail this test and stay
       untainted — those flows are Fix 85/118 or dependency-injection
       objects, not raw request slots.
    3. *Depends exclusion*: any hint or default containing ``Depends(``
       is dependency injection, not a request binding — skipped.

    Semantic gate mirrors Fix 85/118: skip when the project declares a
    DIFFERENT framework.  Unknown / fastapi → apply.
    """
    # Fix 192c: multi-framework registry — 'fastapi' declared alongside
    # another framework (PraisonAI flask+fastapi) must still apply.
    if not _py_framework_applies(source_registry, "fastapi"):
        return 0

    import re as _re

    # --- 1. functions owning a route decorator -----------------------------
    _route_dec = _re.compile(
        r"(?:^|\.)(?:get|post|put|delete|patch|head|options|api_route|route)$")
    route_funcs: set[int] = set()
    for v in graph.vs:
        if _vattr(v, "label") != "annotation":
            continue
        if _vattr(v, "raw_type") != "Decorator":
            continue
        if not _route_dec.search(_vattr(v, "name", "") or ""):
            continue
        for e in graph.incident(v.index, mode="in"):
            edge = graph.es[e]
            if edge["label"] == "own":
                route_funcs.add(edge.source)
    if not route_funcs:
        return 0

    # params of route functions (own edges from function nodes)
    route_params: set[int] = set()
    for fidx in route_funcs:
        for e in graph.incident(fidx, mode="out"):
            edge = graph.es[e]
            if edge["label"] != "own":
                continue
            tgt = graph.vs[edge.target]
            if _vattr(tgt, "label") == "parameter":
                route_params.add(edge.target)

    # --- 2. scalar-shape test ----------------------------------------------
    _WRAPPERS = {
        "Optional", "Annotated", "List", "list", "Sequence", "Union",
        "Literal", "Query", "Path", "Form", "File", "Header", "Cookie",
        "Body", "Depends", "None", "NoneType", "Ellipsis",
    }
    _SCALARS = {"str", "bytes", "int", "float", "bool"}

    def _is_scalar_hint(th: str) -> bool:
        tokens = _re.findall(r"[A-Za-z_][A-Za-z0-9_]*", th or "")
        if not tokens:
            return True  # untyped route param == query param (FastAPI semantics)
        core = [t for t in tokens if t not in _WRAPPERS]
        if not core:
            # Optional[None]/Query(None)-style degenerate hint — nothing
            # application-typed left; keep FastAPI semantics (query slot).
            return True
        return all(t in _SCALARS for t in core)

    count = 0
    for pidx in route_params:
        v = graph.vs[pidx]
        if _vattr(v, "taint_type"):
            continue
        th = _vattr(v, "type_hint", "") or ""
        dv = _vattr(v, "default_value", "") or ""
        if "Depends" in th or "Depends(" in dv:
            continue
        if not _is_scalar_hint(th):
            continue
        graph.vs[pidx]["taint_type"] = "source"
        graph.vs[pidx]["taint_origin"] = "fastapi_query_param"
        count += 1
    if count:
        logger.info(
            "[KnowledgeBridge] Fix 156a: marked %d FastAPI scalar route param(s) as sources",
            count,
        )
    return count


def _enrich_flask_route_params(graph: ig.Graph, source_registry) -> int:
    """Fix 91 (CVE-2026-33078 roxy-wi): Flask route path parameters are HTTP sources.

    Flask binds URL path variables to view-function parameters
    (``@bp.route('/section/haproxy/<server_ip>/save')`` →
    ``haproxy_section_save(server_ip)``).  Each binding is attacker-
    controlled request-path data, yet no ``request.*`` member appears
    anywhere — member-based sources can never fire.  roxy-wi 8.2.6.3
    chains such a param through ``master_slave_upload_and_restart()``
    into ``is_master()`` where it lands in ``'%s'``-formatted SQL executed
    by ``cursor.execute()`` (fixed in 8.2.6.4 via common.is_ip_or_dns).

    Evidence is graph-native: the Python normalizer (Fix 91) stores the
    router rule string on the Decorator annotation node (``signature``).
    This pass parses ``<var>`` segments and marks the owning view
    function's matching parameter nodes as sources.

    Semantic gate mirrors Fix 85: skip when requirements declare a
    DIFFERENT framework.  Unknown / flask → apply.  When the rule string
    is missing (non-Call decorator / pre-Fix-91 graph) only an explicit
    flask detection allows the mark-all-params fallback — in Flask every
    view parameter is URL-bound.
    """
    fw = getattr(source_registry, "framework", None) if source_registry is not None else None
    # Fix 192c: multi-framework registry — 'flask' declared alongside
    # another framework (PraisonAI flask+fastapi) must still apply.
    if not _py_framework_applies(source_registry, "flask"):
        return 0
    # "explicit Flask detection" for the mark-all-params fallback below:
    # the pre-192c single ``framework == 'flask'`` or, with the multi
    # registry, flask being one of the declared frameworks (unknown /
    # no marker still refuses the fallback).
    _fw_list = getattr(source_registry, "frameworks", None) or []
    flask_declared = ("flask" in _fw_list) if _fw_list else (fw == "flask")

    import re as _re
    _route_name = _re.compile(r"(?:^|\.)route$")
    # <var>, <converter:var>, <any(a, b):var> — Flask URL rule variables.
    _url_var = _re.compile(
        r"<(?:(?:string|int|float|path|uuid|any)(?:\([^)]*\))?:)?([A-Za-z_]\w*)>")

    # annotation node → owning node via incoming own edge (function/class).
    ann_parent: dict[int, int] = {}
    for e in graph.es:
        if e["label"] == "own":
            tgt = _vattr(graph.vs[e.target], "label")
            if tgt == "annotation":
                ann_parent[e.target] = e.source

    count = 0
    for v in graph.vs:
        if _vattr(v, "label") != "annotation":
            continue
        if _vattr(v, "raw_type") != "Decorator":
            continue
        node_lang = _vattr(v, "language", "")
        if node_lang and node_lang != "python":
            continue
        name = _vattr(v, "name", "") or ""
        if not _route_name.search(name):
            continue
        func_vid = ann_parent.get(v.index)
        if func_vid is None:
            continue
        rule = _vattr(v, "signature", "") or ""
        if rule:
            varnames = set(_url_var.findall(rule))
        elif flask_declared:
            varnames = None  # explicit Flask: every view param is URL-bound
        else:
            continue
        for eid in graph.incident(func_vid, mode="out"):
            e = graph.es[eid]
            if e["label"] != "own":
                continue
            pv = graph.vs[e.target]
            if _vattr(pv, "label") != "parameter":
                continue
            if _vattr(pv, "taint_type"):
                continue
            pname = _vattr(pv, "name", "") or ""
            if not pname:
                continue
            if varnames is not None and pname not in varnames:
                continue
            graph.vs[pv.index]["taint_type"] = "source"
            graph.vs[pv.index]["taint_origin"] = "flask_route_path_param"
            count += 1
    if count:
        logger.info(
            "[KnowledgeBridge] Fix 91: marked %d Flask route path param(s) as sources",
            count,
        )
    return count


def _get_simple_name(name: str) -> str:
    """提取短名：'trim' / 'MyClass::method' → 'method'。"""
    if "::" in name:
        return name.split("::")[-1]
    if "\\" in name:
        return name.rsplit("\\", 1)[-1]
    return name


def _is_source_var(name: str, node_language: str | None = None) -> bool:
    """判断是否是 source variable。

    注意：$_SESSION 不在此列表中——session 数据是服务端持久化的状态，
    非用户直接可控输入。$_SERVER 仍保留，因为 graph_analyzer 的 member chain
    检查会按 key 过滤（_SERVER_UNCONTROLLED_KEYS），整体保留 source 标注
    可让 DFG/AST 的污点预传播覆盖 HTTP_* 等可控字段。

    Fix 137a (CVE-2026-83542 OFBiz): JS DOM 源根 {location, document,
    window} 原先无语言门控地标记任意语言的同名 identifier —— Java 项目里
    变量名 `location` 极常见（OFBiz FlexibleLocation.resolveLocation(String
    location) 全链都叫这个名），整族被误标 taint_type=source，再经
    _file_scoped_source_named 兑现成假 source。analyzer 侧的
    _is_source_variable 早已有语言门（且连 JS 裸根都不是 source，只认
    location.hash 等 registry 成员链）——enrich 侧与之对齐：裸 JS 根只对
    JS 家族语言的节点生效。
    """
    if not name:
        return False
    clean = name.lstrip("\\")
    # PHP superglobals ($_SESSION excluded — server-side session data)
    if clean in {
        "$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_SERVER",
        "$_FILES", "$_ENV",
    }:
        return True
    # JS/TS source roots（通过 member chain 访问的根对象）
    # "process" removed: only process.env is a source (via SourceRegistry)
    if clean in {"location", "document", "window"}:
        if node_language is None:
            return True
        _nl = str(node_language).lower()
        # only JS-family nodes (legacy graphs may leave language empty)
        return _nl in ("", "javascript", "typescript", "js", "ts", "jsx", "tsx")
    return False
