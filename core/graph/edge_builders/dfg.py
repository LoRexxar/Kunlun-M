"""数据流边构建器 — 在已构建的 AST 图上生成 dfg 边。

纯结构化分析器，不执行任何漏洞判定或可控性检查。
基于 igraph Graph 中已有的 ast/own/use 边，推导出 5 类数据流（dfg）边：

1. 赋值传播（forward_slice）
2. 参数传递（forward_slice）
3. 返回值传播（forward_slice）
4. 同名变量链接（same）
5. 内置知识 + 函数摘要传递（forward_slice）
"""

from __future__ import annotations

import logging
import os
import re
import sys
from collections import defaultdict
from typing import TYPE_CHECKING, Any, Optional

if TYPE_CHECKING:
    import igraph as ig

from core.graph.edge_builders.base import BaseEdgeBuilder
from core.graph.node_edge_schema import (
    AstRole, CgCallType, CrgType, DfgType, EdgeLabel, FunctionType,
    IdentifierType, NodeLabel, OperatorType,
)
from utils.igraph_compat import _vattr
from core.graph.semantic_view import java_update_target

__all__ = ["DataFlowBuilder"]

logger = logging.getLogger("KunlunLog")

# Fix 79d (CVE-2026-32613): Java collection/stream higher-order methods
# whose functional argument receives ELEMENTS of the receiver.  Comparator
# factories (sorted/comparing) and completion callbacks (thenApply/
# whenComplete) are deliberately excluded — their lambdas do not receive
# receiver elements.
_ELEMENT_DISPATCH_METHODS: frozenset[str] = frozenset({
    "forEach", "forEachRemaining", "map", "flatMap", "filter", "peek",
    "anyMatch", "allMatch", "noneMatch", "removeIf", "replaceAll",
    "mapToInt", "mapToLong", "mapToDouble", "takeWhile", "dropWhile",
})

# Fix 133d (CVE-2026-123551): java immutable value types — a method invoked
# on one of these receivers can never mutate the receiver object (no
# builder-returns-this semantics), so the fluent-API back-flow edge
# (call → receiver) is unsound for them and must not be created.
_JAVA_IMMUTABLE_RECEIVER_TYPES: frozenset[str] = frozenset({
    "String", "Integer", "Long", "Double", "Float", "Short", "Byte",
    "Character", "Boolean", "BigDecimal", "BigInteger", "LocalDate",
    "LocalDateTime", "LocalTime", "OffsetDateTime", "ZonedDateTime",
    "Instant", "Duration", "Period", "Optional", "UUID", "CharSequence",
})

# Fix 137b (CVE-2026-83542 OFBiz): java Map-family container write-back.
# `map.put(k, tainted)` / `map.putAll(taintedMap)` store the argument INTO
# the receiver container — after the call the container carries the
# argument's taint (weak/field-insensitive update, same accepted
# semantics as the PHP array-item write-back in _analyze_assignments).
# Without this edge OFBiz's screen-context flow is invisible:
# UtilHttp.getCombinedMap returns a local map populated via
# putAll(getParameterMap(request)), and populateBasicContext does
# context.put("parameters", parameterMap) — both stores vanish, so the
# DecoratorScreen ${parameters.mainDecoratorLocation} → expandString →
# resolveLocation chain can never reach the HTTP source.
# Gate: receiver DECLARED type (Fix 133d helper) must be a Map family
# member.  The fluent-API _MUTATOR_NAMES exclusion of `put` stays intact
# for non-Map receivers (trackingCode.set(field_A, input) field-
# insensitivity FP precedent).
_JAVA_MAP_RECEIVER_TYPES: frozenset[str] = frozenset({
    "Map", "HashMap", "LinkedHashMap", "TreeMap", "Hashtable",
    "ConcurrentMap", "ConcurrentHashMap", "NavigableMap", "SortedMap",
    "AbstractMap", "MapStack", "Properties", "WeakHashMap", "EnumMap",
    # Fix 154b (CVE-2026-120201 Jpom hutool): cn.hutool.db.Entity /
    # cn.hutool.core.lang.Dict both extend LinkedHashMap — they ARE maps
    # (``Entity entity = new Entity(tableName); entity.putAll(beanToMap)``).
    # Without them the Jpom checkUser→dataBeanToEntity→queryList→db.find
    # chain dies at the putAll container write-back.
    "Entity", "Dict",
})
_JAVA_MAP_WRITE_METHODS: frozenset[str] = frozenset({"put", "putAll"})

# PHP type casts that sanitize taint by destroying string content.
# Must match graph_analyzer._TYPE_CAST_SAFE — when the DFG builder encounters
# one of these as an assign RHS, it must NOT pierce through the cast node.
# Keeping the cast as the RHS lets the BFS trace in graph_analyzer see the
# TYPE_CAST node and stop taint propagation.
_DFG_TYPE_CAST_SAFE: frozenset[str] = frozenset({
    "int", "integer", "float", "double", "real",
    "bool", "boolean", "array", "object",
})

# Call operator types that represent function/method invocations.
_CALL_TYPES_DFG: frozenset[str] = frozenset({
    "call", "method_call", "static_call", "new",
})

# Fix 123 (CVE-2026-111217): path-scoped config store/load helper pair
# (pfSense src/etc/inc/config.lib.inc).  config_set_path('a/b/c', $v)
# writes $v into the global config tree; config_get_path('a/b') reads a
# subtree back.  The value travels through array_set_path/array_get_path
# recursion over explode()-ed dynamic keys, which static DFG cannot
# resolve — the store→load transfer is modeled at the call-site level
# instead (see _analyze_config_path_bridge).
_CONFIG_PATH_STORE = "config_set_path"
_CONFIG_PATH_LOAD = "config_get_path"

# NOTE: Safe-callee detection for assignment RHS is now delegated to the
# per-language builtin_knowledge system.  When an assignment RHS is a call
# whose callee is marked {"safe": True} in builtin_knowledge, no DFG edge
# is created.  This avoids hard-coding function names in this module —
# new framework sanitizers are added to the appropriate builtin_knowledge.py.


# ---------------------------------------------------------------------------
# DataFlowBuilder
# ---------------------------------------------------------------------------

class DataFlowBuilder(BaseEdgeBuilder):
    """在已构建的 AST 图上生成 dfg 边。

    接收一个已完成 ast/own/use 边构建的 igraph Graph，
    通过结构化分析推导数据流关系，批量添加 dfg 边。

    用法::

        builder = DataFlowBuilder()
        builder.build(graph, language="php")
    """

    def __init__(self) -> None:
        self.graph: "ig.Graph | None" = None
        self._dfg_edges: set[tuple[int, int, str]] = set()  # (src, tgt, dfg_type)
        # _dfg_edges 的 target 索引，O(1) 查某个 vid 是否是某条 dfg 边的 target
        self._dfg_tgt_set: set[int] = set()
        # 函数名→vid列表索引（build() 中预构建，用于 _resolve_function O(1) 查找）
        self._func_name_index: dict[str, list[int]] = {}
        self._func_fullname_index: dict[str, list[int]] = {}
        # 边索引：预构建以替代 es.select() 的 O(E) 遍历
        self._edge_src_idx: dict[tuple[str, int], list[int]] = {}  # (label, src_vid) → [tgt_vids]
        self._edge_tgt_idx: dict[tuple[str, int], list[int]] = {}  # (label, tgt_vid) → [src_vids]
        # Fix 96d: 类名→__init__ 函数 vid 索引（懒构建，python 构造器实参绑定）
        self._class_ctor_index: dict[str, int] | None = None
        # Fix 203d: arg vid → 外围类名（java NEW 的 `this` 实参严格类型）
        self._java_this_cls_memo: dict[int, str] = {}

    # -- 边索引查询 helpers (O(1) 替代 es.select 的 O(E)) ------------------

    def _edges_from(self, src_vid: int, label: str) -> list[int]:
        """返回从 src_vid 出发的、标签为 label 的边的目标 vid 列表。"""
        return self._edge_src_idx.get((label, src_vid), [])

    def _edges_to(self, tgt_vid: int, label: str) -> list[int]:
        """返回指向 tgt_vid 的、标签为 label 的边的源 vid 列表。"""
        return self._edge_tgt_idx.get((label, tgt_vid), [])

    def _has_edge_from(self, src_vid: int, label: str) -> bool:
        """快速判断 src_vid 是否有标签为 label 的出边。"""
        return (label, src_vid) in self._edge_src_idx

    def _has_edge_to(self, tgt_vid: int, label: str) -> bool:
        """快速判断 tgt_vid 是否有标签为 label 的入边。"""
        return (label, tgt_vid) in self._edge_tgt_idx

    # -- 公共接口 ------------------------------------------------------------

    def build(self, graph: "ig.Graph", language: str = "php", phase: int = 1, **kwargs) -> int:
        """主入口：生成所有 dfg 边并添加到图中。

        执行顺序：
            1. 赋值传播
            2. 参数传递
            3. 返回值传播
            4. 同名变量链接
            5. 内置知识 + 函数摘要传递
            6. 批量写入 dfg 边

        Args:
            graph: 已包含 ast/own/use 等边的 igraph 有向图。
            language: 目标语言标识，目前仅 ``php`` 支持内置知识。

        Returns:
            新增的 dfg 边数量。
        """
        self.graph = graph
        self._dfg_edges = set()
        self._js_defaults = {}
        self._dfg_tgt_set = set()

        if self.graph.vcount() == 0:
            return 0

        # 预缓存属性数组 — O(V+E) 构建，O(1) 查询 ──
        self._ruby_methods = None
        self._language = language  # saved for _is_safe_callee lookups
        # 预缓存边属性数组
        ec = self.graph.ecount()
        self._elabel = [''] * ec
        self._erole = [''] * ec
        self._earg_index = [None] * ec
        self._eindex_attr = [''] * ec
        has_role = 'role' in self.graph.es.attributes()
        for e in self.graph.es:
            ei = e.index
            self._elabel[ei] = e['label'] or ''
            # 只有声明归属边的图可能没有整列 role；语法边仍要求角色。
            if has_role or self._elabel[ei] == EdgeLabel.AST.value:
                self._erole[ei] = e['role'] or ''
            try:
                self._earg_index[ei] = e['arg_index']
            except KeyError:
                self._earg_index[ei] = None
            self._eindex_attr[ei] = e['index'] or ''

        # 预缓存顶点属性数组
        vc = self.graph.vcount()
        self._vlabel = [''] * vc
        self._vtype = [''] * vc
        self._vname = [''] * vc
        self._vpath = [''] * vc
        self._vfile_path = [''] * vc
        self._vlineno = [0] * vc
        self._vfullname = [''] * vc
        self._vlocation = [''] * vc
        self._vraw_type = [''] * vc
        self._vsource = [''] * vc
        self._java_slots = {}
        self._java_fields = {}
        self._java_receivers = {}
        self._java_pending_fields = {}
        from utils.igraph_compat import _vattr
        for v in self.graph.vs:
            vi = v.index
            self._vlabel[vi] = _vattr(v, 'label', '')
            self._vtype[vi] = _vattr(v, 'type', '')
            self._vname[vi] = _vattr(v, 'name', '')
            self._vpath[vi] = _vattr(v, 'path', '')
            self._vfile_path[vi] = _vattr(v, 'file_path', '')
            self._vlineno[vi] = _vattr(v, 'lineno', 0) or 0
            self._vfullname[vi] = _vattr(v, 'fullname', '')
            self._vlocation[vi] = _vattr(v, 'location', '')
            self._vraw_type[vi] = _vattr(v, 'raw_type', '')
            self._vsource[vi] = _vattr(v, 'source', '')
            if language == "java":
                if _vattr(v, "java_receiver_field", ""):
                    self._java_pending_fields[vi] = _vattr(v, "java_receiver_owner", "")
                for key, index in (("java_local_slot", self._java_slots),
                                   ("java_field_slot", self._java_fields),
                                   ("java_receiver_field_slot", self._java_fields),
                                   ("java_receiver_slot", self._java_receivers)):
                    slot = _vattr(v, key, "")
                    if slot:
                        index[vi] = (self._vfile_path[vi], slot)

        # 预构建边索引：O(E) 一次遍历，替代后续所有 es.select() 的 O(E) 逐次查询
        self._edge_src_idx = defaultdict(list)
        self._edge_tgt_idx = defaultdict(list)
        for e in self.graph.es:
            elabel = self._elabel[e.index]
            self._edge_src_idx[(elabel, e.source)].append(e.target)
            self._edge_tgt_idx[(elabel, e.target)].append(e.source)
        # 转为普通 dict 避免 defaultdict 开销
        self._edge_src_idx = dict(self._edge_src_idx)
        self._edge_tgt_idx = dict(self._edge_tgt_idx)

        # ast 边 role 索引：(src_vid, role) → [tgt_vids]
        # 替代 es.select(_source=vid, label=AST, role=...) 的 O(E) 查询
        self._ast_role_from: dict[tuple[int, str], list[int]] = {}
        for e in self.graph.es:
            if self._elabel[e.index] == EdgeLabel.AST.value:
                role = self._erole[e.index]
                if role:
                    key = (e.source, role)
                    if key not in self._ast_role_from:
                        self._ast_role_from[key] = []
                    self._ast_role_from[key].append(e.target)

        # 节点标签索引：label → [vids]，替代 vs.select(label=...) 的 O(V) 遍历
        self._node_label_idx: dict[str, list[int]] = {}
        for v in self.graph.vs:
            vlabel = self._vlabel[v.index]
            if vlabel:
                self._node_label_idx.setdefault(vlabel, []).append(v.index)

        # (name, label) → [vids] 索引，替代 vs.select(label=X, name=Y) 的 O(V) 查询
        self._name_label_idx: dict[tuple[str, str], list[int]] = {}
        for v in self.graph.vs:
            vlabel = self._vlabel[v.index]
            vname = self._vname[v.index]
            if vlabel and vname:
                self._name_label_idx.setdefault((vname, vlabel), []).append(v.index)

        # path → file vid 索引，替代 _get_scope_parent fallback 中 vs.select 的 O(V) 遍历
        self._path_to_file_vid: dict[str, int] = {}
        for vid in self._node_label_idx.get(NodeLabel.FILE.value, []):
            path = self._vpath[vid]
            if path:
                self._path_to_file_vid[path] = vid

        # Fix 157k (perf, CVE-2026-124444): alias-out index — one O(E)
        # pass replaces the per-call-op incident() fanout scan.  On hub
        # stubs the incident scan is quadratic: sparse-tree oe-sparse has
        # the 'array' builtin stub with 4913 out-edges called from 4913
        # ops (24M edge visits, 9min stall vs 41s baseline).  Empty in
        # phases 1/2 (alias edges don't exist yet — alias builder runs
        # after dfg_phase2/cg); populated for phase 3.
        self._alias_out_idx: dict[int, list[int]] = {}
        for e in self.graph.es:
            if self._elabel[e.index] == EdgeLabel.ALIAS.value:
                self._alias_out_idx.setdefault(e.source, []).append(e.target)

        # 预构建函数名索引：name → [vid1, vid2, ...]
        # 避免在 _resolve_function 中对每个函数调用做 O(V) 全图遍历
        self._func_name_index = {}
        self._func_fullname_index = {}
        # Fix 63c (perf): _resolve_function / _has_function_body / parent
        # lookup are pure functions of the own/ast subgraph, frozen for the
        # whole dfg build (this builder only appends DFG edges, one batch at
        # the end). py-spy on the osticket build phase: _resolve_function's
        # incident() scans = 53% of SELF time, same func_vids re-resolved
        # from multiple call sites. Memoize.
        self._resolve_fn_memo: dict[int, int] = {}
        self._has_body_memo: dict[int, bool] = {}
        # Fix 124b: 函数 → 其 own/ast 子树内全部 return 节点（memoized）
        self._deep_returns_memo: dict[int, list[int]] = {}
        self._parent_memo: dict[int, int | None] = {}
        for v in self.graph.vs:
            if self._vlabel[v.index] != NodeLabel.FUNCTION.value:
                continue
            # fullname 索引（精确匹配）
            fullname = self._vfullname[v.index]
            if fullname:
                self._func_fullname_index.setdefault(fullname, []).append(v.index)
            # 短名索引（仅用于无 fullname 的局部函数）
            fname = self._vname[v.index]
            if fname and not fullname:
                self._func_name_index.setdefault(fname, []).append(v.index)

        # Fix 154e (CVE-2026-120201 Jpom): java overload-resolution
        # caches — bare-name index over ALL file-backed functions
        # (java class methods carry fullname 'Class.method' and are
        # invisible to _func_name_index), crg extends map, method→class
        # memo.  All lazy: php corpora never trigger them (language gate
        # in _resolve_overload).
        self._func_bare_idx: dict[str, list[int]] | None = None
        self._java_extends_cache: dict[str, str] | None = None
        self._fn_class_memo: dict[int, str] = {}
        self._java_this_cls_memo = {}

        # 依次执行各分析步骤（分两阶段）
        # Phase 1: 不依赖 use 边的分析步骤
        # Phase 2: 依赖 use 边的分析步骤（参数传递、返回值传播、fluent API）
        if phase == 1:
            self._analyze_operator_flows()
            self._pending_local_receivers = {}
            self._analyze_method_receiver_flows()
            self._analyze_chained_call_returns()
            self._analyze_member_access_flows()
            self._analyze_assignments()
            # Fix 21b-1: assignment LHS/RHS edges must be accumulated BEFORE
            # scope flows, so the "has dfg-in" guard there sees re-assigns
            # ($d = array_map(hsc,$d)) and skips param→use links that would
            # bypass the sanitizer.
            if language != "lua":
                self._analyze_parameter_scope_flows()
            # NOTE: builtin_and_summary (step 5) must run BEFORE same_variables
            # (step 4) so that param_flow DFG edges (e.g. snprintf output params)
            # are already accumulated in _dfg_edges when same_variables checks
            # for DFG incoming edges on output param identifiers.
            self._analyze_builtin_and_summary(language)
            if language != "lua":
                self._analyze_same_variables()
            # Fix 116b (CVE-2026-126481): PHP `global $x;` write-through capture
            self._analyze_php_global_capture()
            # Fix 21c: foreach array -> keyvar/valvar element flows
            self._analyze_foreach_flows()
            # Fix 96b (CVE-2026-29080): same-name self-field write→read
            # flow within one class (python)
            self._analyze_self_field_flows()
            # Fix 96c (CVE-2026-29080): list mutator (append/extend/
            # insert) argument → container write-back (python)
            self._analyze_container_writeback()
            # Fix 144b (CVE-2026-124463): array_push/array_unshift
            # value-arg → container write-back (php)
            self._analyze_php_array_mutator_writeback()
            # Fix 137b (CVE-2026-83542): java Map-family put/putAll
            # argument → container write-back
            if language == "java":
                self._analyze_java_field_flows()
                self._analyze_java_map_writeback()
                # Fix 154a (CVE-2026-120201): Lombok/@Data bodyless bean
                # setter argument → receiver write-back
                self._analyze_java_bean_setter_writeback()
                # Fix 143e (CVE-2026-129448): ByteArrayOutputStream-family
                # write argument → stream receiver taint
                self._analyze_java_stream_writeback()
                # Fix 143l (CVE-2026-129448): const lookup-table indexed
                # reads (`result = base64ToInt[c]`) — index taint flows
                # into the read value for write-free class-level arrays
                self._analyze_java_const_table_reads()
            # Fix 79d (CVE-2026-32613): collection/stream higher-order
            # dispatch — receiver elements flow into lambda parameters
            self._analyze_lambda_dispatch_flows()
            try:
                self._analyze_cross_file_variables(language)
            except Exception:
                logger.exception(
                    "[DataFlowBuilder] _analyze_cross_file_variables failed, "
                    "skipping cross-file DFG links"
                )
        elif phase == 2:
            if language == "java":
                self._analyze_inherited_receivers()
            self._analyze_parameter_passing()
            self._analyze_return_values()
            self._analyze_fluent_api_returns()
            # Fix 123 (CVE-2026-111217): pfSense config_set_path →
            # config_get_path path-scoped store→load bridge
            self._analyze_config_path_bridge()
            # Fix 141a (CVE-2026-111216): PHP $GLOBALS['k'] cross-function
            # unification (runs after config bridge + return DFG so def
            # sites already carry their incoming dfg edges)
            self._analyze_php_globals_array()
            # Fix 162a (CVE-2026-62643): $_SESSION['K'][...] container
            # store→load bridge (same phase discipline as Fix 141a)
            self._analyze_php_superglobal_session()
            # Fix 162c (CVE-2026-62643): DOM loader receiver-mutator
            # (loadHTML arg → receiver object) so DOM parse roundtrips
            # keep arg taint (runs before summaries are built)
            self._analyze_php_dom_loader_mutators()
            # Fix 137d (CVE-2026-83542): java reference-semantics argument
            # write-back (callee mutation of a reference param is visible
            # on the caller's variable)
            if language == "java":
                self._analyze_java_reference_writeback()
            # Fix 157e (CVE-2026-124444): PHP 8 promoted ctor param
            # implicit property write (param → same-name never-written
            # property reads, class-scoped)
            self._analyze_php_promoted_param_writes()
            # Fix 157g (CVE-2026-124444): PHP dynamic-name property write
            # → base-object weak taint (mass-assignment source leg)
            self._analyze_php_dynamic_prop_writeback()
            # Fix 157h (CVE-2026-124444): PHP method-call receiver →
            # callee $this binding (object-state taint crosses the
            # method boundary)
            self._analyze_php_receiver_this_binding()
        elif phase == 3:
            # Fix 157k (CVE-2026-124444): post-alias arg binding.  The
            # alias builder (runs after dfg_phase2/cg) resolves bodyless
            # use targets to real functions; only now can indirect calls
            # bind their arguments to the real callee's params
            # (DataSet:133 ``->DataAdapter->Select($this->_sql)`` →
            # DataAdapter::Select $sql param).  _get_cg_targets performs
            # the alias fanout; already-bound phase-2 calls are no-ops
            # (edge-set dedup).
            # Restricted pass: ONLY call ops whose use target is a
            # bodyless stub carrying alias edges — the exact ops phase 2
            # could not bind.  Re-running the full 45k-op pass would
            # double parameter-passing cost on 300k-node graphs (sparse
            # tree: phase-2 binding ≈ minutes); builtin hub stubs
            # without alias resolution ('array' × 4913 callers) are
            # skipped entirely.
            if self._alias_out_idx:
                ops: set[int] = set()
                for stub in self._alias_out_idx:
                    for eid in self.graph.incident(stub, mode="in"):
                        if self._elabel[eid] == EdgeLabel.USE.value:
                            ops.add(self.graph.es[eid].source)
                for vid in sorted(ops):
                    if self._vlabel[vid] == NodeLabel.OPERATOR.value:
                        for func_vid in self._get_cg_targets(vid):
                            self._bind_call_args_to(vid, func_vid)

        # 批量写入
        self._apply_dfg_edges()

        for (call, value, index), mode in self._js_defaults.items():
            graph.add_edge(call, value, label="ast", role="default_argument",
                           index=str(index), condition=mode)
        return len(self._dfg_edges)

    # -- 分析步骤 0：表达式操作符数据流 -----------------------------------------

    def _analyze_operator_flows(self) -> None:
        """#0: 表达式操作符 — 操作数 → 操作符的 dfg 边。

        对 binary_op / unary_op / type_cast / cast 等运算操作符，
        所有操作数（ast 子节点）都向操作符本身流出数据。
        这样 parameters_back 遇到拼接表达式时能沿 dfg 回溯到操作数。

        例: mysql_query("SELECT " . $id)
            图上: $id → dfg → binary_op(.)  → dfg → mysql_query 的 arg
            分析: arg=binop → dfg→ $id → dfg→ $_GET → source ✅
        """
        expr_types = {
            OperatorType.BINARY_OP.value,
            OperatorType.UNARY_OP.value,
            OperatorType.TYPE_CAST.value,
        }

        for v in self.graph.vs:
            if self._vlabel[v.index] != NodeLabel.OPERATOR.value:
                continue
            if self._vtype[v.index] not in expr_types:
                continue

            vid = v.index
            if self._language == "kotlin" and _vattr(v, "delivery", ""):
                # 前后缀由归一化器按实际交付值建边，写回不一定是表达式值。
                continue
            if self._language == "lua" and self._vraw_type[vid] == "bracket_index_expression":
                continue
            if vid in self._java_fields:
                # this 和属性名只是寻址语法，真实值由同槽字段写入提供。
                continue
            # 获取所有 ast 子节点（操作数）
            for child_vid in self._edges_from(vid, EdgeLabel.AST.value):
                child_label = self._vlabel[child_vid]
                # 操作数可以是 identifier、const、operator、literal 等
                if child_label in (
                    NodeLabel.IDENTIFIER.value,
                    NodeLabel.CONST.value,
                    NodeLabel.OPERATOR.value,
                ):
                    self._add_dfg_edge(child_vid, vid, DfgType.FORWARD_SLICE.value)

        # call operator: args → call DFG (so parameters_back can trace through sinks)
        # 不像 binary_op 把所有子节点连入，call 只连接 ast[arg] 子节点中
        # 的 identifier/const/operator，让 parameters_back 能从 sink 调用
        # 的 arg 反向追踪到数据来源。
        call_types = {
            OperatorType.CALL.value,
            OperatorType.STATIC_CALL.value,
            OperatorType.METHOD_CALL.value,
            OperatorType.NEW.value,
        }
        for v in self.graph.vs:
            if self._vlabel[v.index] != NodeLabel.OPERATOR.value:
                continue
            if self._vtype[v.index] not in call_types:
                continue
            vid = v.index
            for child_vid in self._ast_role_from.get((vid, AstRole.ARG.value), []):
                child_label = self._vlabel[child_vid]
                if child_label in (
                    NodeLabel.IDENTIFIER.value,
                    NodeLabel.CONST.value,
                    NodeLabel.OPERATOR.value,
                ):
                    self._add_dfg_edge(child_vid, vid, DfgType.FORWARD_SLICE.value)
                elif child_label == NodeLabel.BRANCH.value:
                    # Fix 155b (CVE-2026-61649): a ternary/conditional ARG.
                    # Assign-RHS ternaries already connect their value arms
                    # straight to the LHS, but call args only linked
                    # identifier/const/operator children — a branch-typed
                    # argument (MySugar.php:168 @ 7.15.1:
                    # `new $dashlets[$id]['className']($id,
                    # isset($dashlets[$id]['options']) ?
                    # $dashlets[$id]['options'] : array())`) dropped its
                    # value taint on the floor, so the dynamic-new op node
                    # and the object it produces never carried the
                    # constructor argument's taint.  Connect the branch's
                    # VALUE arms (iftrue/iffalse; condition excluded — the
                    # guard expression does not flow into the result) to
                    # the call op, mirroring the assign-RHS semantics.
                    for value_vid in self._branch_value_arms(child_vid, depth=0):
                        self._add_dfg_edge(
                            value_vid, vid, DfgType.FORWARD_SLICE.value)

    def _branch_value_arms(self, branch_vid: int, depth: int) -> list[int]:
        """Fix 155b: value-arm (iftrue/iffalse) children of a branch node.

        Returns identifier/const/operator children reachable through
        iftrue/iffalse/value roles (nested branches recursed, depth-capped)
        — the data that a ternary's evaluation actually yields.
        """
        if depth > 3:
            return []
        out: list[int] = []
        for role in (AstRole.IFTRUE.value, AstRole.IFFALSE.value,
                     AstRole.VALUE.value):
            for tgt in self._ast_role_from.get((branch_vid, role), []):
                tgt_label = self._vlabel[tgt]
                if tgt_label == NodeLabel.BRANCH.value:
                    out.extend(self._branch_value_arms(tgt, depth + 1))
                elif tgt_label in (
                        NodeLabel.IDENTIFIER.value,
                        NodeLabel.CONST.value,
                        NodeLabel.OPERATOR.value,
                ):
                    out.append(tgt)
        return out

    # -- 分析步骤 0b：method_call receiver 数据流 ------------------------------

    def _analyze_method_receiver_flows(self) -> None:
        """#0b: method_call receiver — receiver 标识符 → method_call operator 的 dfg 边。

        对于 method_call/static_call 类型的 operator，从其 name 中提取
        receiver object 名称（取第一个 '.' 前的部分），在同一函数作用域内
        查找同名的 parameter/identifier 节点，创建 DFG 边。

        例: Go:  r.URL.Query().Get("file")
            图上: parameter(r) → dfg → method_call(r.URL.Query) → dfg → identifier(filename)
            分析: filename ← dfg ← method_call ← dfg ← parameter(r) → entry_param ✅

        例: PHP: $pdo->query($sql)
            图上: parameter($pdo) → dfg → method_call($pdo.query) → dfg → ...
        """
        call_types = {OperatorType.METHOD_CALL.value, OperatorType.STATIC_CALL.value}

        for v in self.graph.vs:
            if self._vlabel[v.index] != NodeLabel.OPERATOR.value:
                continue
            if self._vtype[v.index] not in call_types:
                continue

            vid = v.index

            # 1. 优先沿 callee member 边链回溯 receiver（JS/Go member expression chain）
            #    call --[ast/callee]--> callee_member <--[member]-- chain <--[member]-- identifier
            receiver_vid = None
            for eid in self.graph.incident(vid, mode="out"):
                e = self.graph.es[eid]
                if self._elabel[e.index] != EdgeLabel.AST.value:
                    continue
                if self._erole[e.index] != "callee":
                    continue
                callee_vid = e.target
                current = callee_vid
                visited_chain = {current}
                while True:
                    member_found = False
                    for eid2 in self.graph.incident(current, mode="in"):
                        e2 = self.graph.es[eid2]
                        if self._elabel[e2.index] == EdgeLabel.MEMBER.value:
                            member_source = e2.source
                            if member_source not in visited_chain:
                                visited_chain.add(member_source)
                                src_label = self._vlabel[member_source]
                                if src_label == NodeLabel.IDENTIFIER.value:
                                    receiver_vid = member_source
                                elif src_label == NodeLabel.OPERATOR.value:
                                    # Fix 162g (CVE-2026-62643): nested method
                                    # chain ``$a->foo()->bar()`` — the member edge
                                    # points at the INNER CALL OP
                                    # (``foo``'s call, whose return is ``bar``'s
                                    # receiver).  The op itself carries NO member
                                    # in-edge: the chain continues at the op's
                                    # CALLEE identifier (which holds the op's own
                                    # member chain down to the base receiver).
                                    # Descend there and keep walking; without
                                    # this the outer call got no receiver edge at
                                    # all (Roundcube html::parse_attrib_string
                                    # ``$document->getElementsByTagName('div')
                                    # ->item(0)`` — the DOM roundtrip chain).
                                    _descend = None
                                    for _eid3 in self.graph.incident(
                                            member_source, mode="out"):
                                        _e3 = self.graph.es[_eid3]
                                        if (self._elabel[_e3.index]
                                                == EdgeLabel.AST.value
                                                and self._erole[_e3.index]
                                                == "callee"):
                                            _t3 = _e3.target
                                            if self._vlabel[_t3] == \
                                                    NodeLabel.IDENTIFIER.value:
                                                _descend = _t3
                                                break
                                    if _descend is not None and \
                                            _descend not in visited_chain:
                                        visited_chain.add(_descend)
                                        current = _descend
                                        member_found = True
                                    else:
                                        current = member_source
                                        member_found = True
                                break
                        if receiver_vid is not None:
                            break
                    if receiver_vid is not None or not member_found:
                        break
                if receiver_vid is not None:
                    break

            if receiver_vid is not None:
                self._add_dfg_edge(receiver_vid, vid, DfgType.FORWARD_SLICE.value)
                continue

            if vid in self._java_pending_fields:
                continue  # 由字段声明和写入时序统一处理
            # 2. 回退到 name-based 搜索（PHP/Go 等无 member chain 的情况）
            name = self._vname[v.index] or ""
            dot_pos = name.find(".")
            if dot_pos <= 0:
                continue
            receiver_name = name[:dot_pos]

            # 通过 own 边向上找到 parent function/file
            parent_vid = None
            for eid in self.graph.incident(vid, mode="in"):
                e = self.graph.es[eid]
                if self._elabel[e.index] in (EdgeLabel.OWN.value, EdgeLabel.AST.value):
                    parent_vid = e.source
                    break

            if parent_vid is None:
                continue

            candidates: list = []

            # 沿作用域链（own/ast 父链）向上查找同名 parameter/identifier。
            # 处理方法调用在 if/for/try body 内的场景：parent 是 branch 而非
            # function，receiver（如 Optional）parameter 在上层 method 节点中。
            scope_chain = [parent_vid]
            visited_scopes = {parent_vid}
            current_scope = parent_vid
            while True:
                found_parent = False
                for eid in self.graph.incident(current_scope, mode="in"):
                    e = self.graph.es[eid]
                    if self._elabel[e.index] not in (EdgeLabel.OWN.value, EdgeLabel.AST.value):
                        continue
                    ancestor_vid = e.source
                    if ancestor_vid in visited_scopes:
                        continue
                    ancestor_label = self._vlabel[ancestor_vid]
                    visited_scopes.add(ancestor_vid)
                    scope_chain.append(ancestor_vid)
                    current_scope = ancestor_vid
                    found_parent = True
                    if ancestor_label in (
                        NodeLabel.FUNCTION.value,
                        NodeLabel.FILE.value,
                    ):
                        break
                if not found_parent:
                    break

            for scope_vid in scope_chain:
                for eid in self.graph.incident(scope_vid, mode="out"):
                    e = self.graph.es[eid]
                    if self._elabel[e.index] not in (
                        EdgeLabel.OWN.value, EdgeLabel.AST.value
                    ):
                        continue
                    child = self.graph.vs[e.target]
                    child_name = self._vname[child.index] or ""
                    child_label = self._vlabel[child.index]
                    if child_name == receiver_name and child_label in (
                        NodeLabel.PARAMETER.value,
                        NodeLabel.IDENTIFIER.value,
                    ):
                        candidates.append(
                            (e.target, self._vlineno[child.index] or 0))
                        continue
                    # 搜索 assign/var 子节点的 lhs identifier
                    # （如 var template = new Template(...) → template 在
                    # assign 的 lhs 中而非 function 的直接子节点）
                    if child_label == NodeLabel.OPERATOR.value and self._vtype[child.index] == OperatorType.ASSIGN.value:
                        lhs_nodes = self._get_ast_children(
                            e.target, role=AstRole.LHS.value
                        )
                        for lhs_vid in lhs_nodes:
                            lhs_v = self.graph.vs[lhs_vid]
                            if self._vname[lhs_v.index] == receiver_name:
                                candidates.append(
                                    (lhs_vid, self._vlineno[lhs_vid] or 0))
                if vid in self._java_receivers:
                    candidates = [(i, line) for i, line in candidates
                                  if self._java_slots.get(i) == self._java_receivers[vid] and i < vid]
                if candidates:
                    break

            if not candidates:
                continue

            # Fix 133b (CVE-2026-123551): pick the REACHING definition, not
            # the first same-named node in edge order. For java the decl
            # statement (`String newUrl = null;`) emits the variable's
            # declaration node FIRST in own-order, so first-match bound the
            # receiver edge of `newUrl.substring(...)` to the declaration —
            # whose only dfg in-edge is the `null` initializer. The real
            # value flow lives on the later assignment use node
            # (`newUrl = url;`), and the receiver trace dead-ended in the
            # decl↔call cycle. Among same-scope candidates prefer the latest
            # line ≤ the call line (straight-line reaching def); fall back to
            # discovery order when line info is missing (legacy behavior).
            call_line = self._vlineno[vid] or 0
            receiver_vid = candidates[0][0]
            _best = None
            for _cvid, _cline in candidates:
                if _cline and call_line and _cline <= call_line:
                    if (_best is None or _cline > _best[1]
                            or (_cline == _best[1] and _cvid > _best[0])):
                        _best = (_cvid, _cline)
            if _best is not None:
                receiver_vid = _best[0]

            if vid in self._java_receivers:
                self._pending_local_receivers[vid] = receiver_vid
            else:
                self._add_dfg_edge(receiver_vid, vid, DfgType.FORWARD_SLICE.value)

    def _analyze_chained_call_returns(self) -> None:
        """#0c: Chained call returns — inner call → outer call DFG.

        For method chaining (e.g., Rust `env::var("X").unwrap()` or
        JS `obj.method1().method2()`), the inner call's return value is
        implicitly the receiver/argument of the outer call. We add a
        DFG edge from inner call operator to outer call operator.

        Detection: a call operator has an AST child that is also a
        call operator (reached via callee chain: outer --[ast/callee]-->
        callee_id --[ast]--> inner_call_operator).
        """
        call_types = {
            OperatorType.CALL.value,
            OperatorType.STATIC_CALL.value,
            OperatorType.METHOD_CALL.value,
        }

        # Collect all call operator vids
        call_vids = set()
        for v in self.graph.vs:
            if self._vlabel[v.index] != NodeLabel.OPERATOR.value:
                continue
            if self._vtype[v.index] in call_types:
                call_vids.add(v.index)

        for vid in call_vids:
            # Walk AST children to find any child that is also a call operator
            # The inner call may be nested: outer --[ast/callee]--> callee_id --[ast]--> inner_call
            for child_vid in self._edges_from(vid, EdgeLabel.AST.value):
                child_label = self._vlabel[child_vid]
                child_type = self._vtype[child_vid]

                # Direct: ast child is itself a call operator
                if child_label == NodeLabel.OPERATOR.value and child_type in call_types:
                    self._add_dfg_edge(
                        child_vid, vid, DfgType.FORWARD_SLICE.value
                    )
                    continue

                # Indirect: ast child is an identifier/qualified_id that points to
                # a call operator via its own ast children
                if child_label in (NodeLabel.IDENTIFIER.value, NodeLabel.OPERATOR.value):
                    for inner_vid in self._edges_from(child_vid, EdgeLabel.AST.value):
                        inner_label = self._vlabel[inner_vid]
                        inner_type = self._vtype[inner_vid]
                        if (inner_label == NodeLabel.OPERATOR.value
                                and inner_type in call_types
                                and inner_vid != vid):
                            self._add_dfg_edge(
                                inner_vid, vid, DfgType.FORWARD_SLICE.value
                            )
                            break

    def _analyze_member_access_flows(self) -> None:
        """#0c: member access chain — 创建 identifier(receiver) → identifier(property) 的 DFG 边。

        对于 member 边 (receiver --member--> property)，当 property 是 identifier 且
        receiver 也是 identifier 时，创建 DFG 边使 parameters_back 能沿 member chain 追溯。

        例: request.args → identifier(request) --dfg--> identifier(args)
        例: request.data → identifier(request) --dfg--> identifier(data)

        注意: self/this/$this 的字段访问不创建 DFG 边。
        对象字段 (self._pattern vs self._host) 是独立的，整体传播会导致
        field-insensitivity 误报（如 aiohttp self._pattern 被误判为
        受 self._host = request.headers 污染）。
        """
        # self/this 变量名集合（各语言）
        self_names = {"self", "this", "$this", "Me", "@me"}

        has_access = "access_type" in self.graph.es.attributes()
        for edge in self.graph.es.select(label=EdgeLabel.MEMBER.value):
            src, dst = edge.tuple
            access = edge["access_type"] if has_access else None
            if not access:
                logger.debug("成员边 %s (%s -> %s) 缺少访问类型%s", edge.index, src, dst,
                             "值" if has_access else "列")
                continue
            if access == "array_offset" or self._language == "lua":
                # Lua 表由对应字段提供值，不能用容器或下标代替。
                continue
            if (self._vlabel[src] == self._vlabel[dst] == NodeLabel.IDENTIFIER.value
                    and self._vname[src] not in self_names):
                self._add_dfg_edge(src, dst, DfgType.FORWARD_SLICE.value)

    # -- 分析步骤 1：赋值传播 -------------------------------------------------

    def _assignment_inputs(self):
        assign_types = {OperatorType.ASSIGN.value, OperatorType.AUG_ASSIGN.value}

        for v in self.graph.vs:
            if self._vlabel[v.index] != NodeLabel.OPERATOR.value:
                continue
            if self._vtype[v.index] not in assign_types:
                continue

            vid = v.index

            # 获取 LHS 和 RHS 子节点
            lhs_nodes = self._get_ast_children(vid, role=AstRole.LHS.value)
            rhs_nodes = self._get_ast_children(vid, role=AstRole.RHS.value)

            # 变体：rhs 子节点是 identifier 且有 value 子边（JS VariableDeclaration）
            # 此时 rhs 就是 lhs（被声明的变量），value 是赋值来源
            # Fix 78 (CVE-2026-41478): 解构声明（const {a, b} = src）与
            # for-of/for-in 循环变量为同一个 assign operator 挂多个
            # rhs 声明 identifier——旧逻辑只处理 rhs_nodes[0]，第二个
            # 之后的绑定全部丢 dfg 边。主对走下方正常流（含 safe-callee
            # 检查），其余绑定在此补边（同样跳过安全 callee 调用源）。
            if not lhs_nodes and rhs_nodes:
                _fix78_extra: list[tuple[int, int]] = []
                for _r78 in rhs_nodes[1:]:
                    if self._vlabel[_r78] == NodeLabel.IDENTIFIER.value:
                        _v78 = self._get_ast_children(_r78, role="value")
                        if _v78:
                            _fix78_extra.append((_r78, _v78[0]))
                rhs_vid = rhs_nodes[0]
                rhs_label = self._vlabel[rhs_vid]
                if rhs_label == NodeLabel.IDENTIFIER.value:
                    value_nodes = self._get_ast_children(rhs_vid, role="value")
                    if value_nodes:
                        lhs_nodes = [rhs_vid]
                        rhs_nodes = value_nodes
                        for _lhs78, _src78 in _fix78_extra:
                            _sl78 = self._vlabel[_src78]
                            if _sl78 not in (
                                NodeLabel.IDENTIFIER.value,
                                NodeLabel.CONST.value,
                                NodeLabel.OPERATOR.value,
                            ):
                                continue
                            if _sl78 == NodeLabel.OPERATOR.value:
                                # same safe-callee gate as the main pair:
                                # a sanitizer call as init must not taint
                                # the binding (bare receiver-form kept,
                                # per Fix 69).
                                if self._vtype[_src78] in _CALL_TYPES_DFG:
                                    _c78 = self._get_callee_name(_src78)
                                    _bare78 = ('.' not in (_c78 or '')
                                               and '::' not in (_c78 or '')
                                               and not (_c78 or '').startswith('$')
                                               and self._vtype[_src78] in (
                                                   'method_call', 'member_call'))
                                    if (_c78 and not _bare78
                                            and self._is_safe_callee(
                                                _c78, self._language)):
                                        continue
                            self._add_dfg_edge(_src78, _lhs78,
                                               DfgType.FORWARD_SLICE.value)

            if self._language == "java" and self._vraw_type[vid] == "LocalVariableDeclaration":
                for lhs in lhs_nodes:
                    for init in self._ast_role_from.get((lhs, "value"), ()):
                        yield vid, [lhs], [init]
            elif self._language == "python" and self._vraw_type[vid] == "Assign" and len(rhs_nodes) == 1:
                rhs = rhs_nodes[0]
                items = None
                for edge in self.graph.es.select(_source=vid, label_eq="ast", role_eq="lhs"):
                    mode = edge.attributes().get("binding")
                    if mode == "item":
                        if items is None:
                            items = {int(e["index"]): e.target for e in self.graph.es.select(
                                _source=rhs, label_eq="ast", role_eq="value")}
                        item = items.get(int(edge["index"]))
                        if item is not None:
                            yield vid, [edge.target], [item]
                    elif mode == "whole" or edge.target == lhs_nodes[0]:
                        yield vid, [edge.target], rhs_nodes
            else:
                yield vid, lhs_nodes, rhs_nodes

    def _analyze_assignments(self) -> None:
        """#1: 赋值传播 — 为每个 assign/aug_assign 创建 dfg 边。

        规则：
        - 找到 operator(type=assign) 的 RHS 子节点（ast[role=rhs]）
        - 找到 operator(type=assign) 的 LHS 子节点（ast[role=lhs]）
        - 若 RHS 是 identifier/operator → 创建 dfg(RHS → LHS)
        - aug_assign 同理

        变体：部分语言（JS）的 VariableDeclaration 用 rhs+value 结构
        （rhs→declarator(identifier) → value→init），此时 rhs 子节点本身
        就是 lhs（declarator identifier），value 是实际数据来源。
        """
        for vid, lhs_nodes, rhs_nodes in self._assignment_inputs():
            if self._language == "go" and len(lhs_nodes) == 1 and self._vname[lhs_nodes[0]] == "_":
                continue
            if self._language == "go" and (len(lhs_nodes) > 1 or len(rhs_nodes) > 1):
                from core.graph.go import ordered
                left = ordered(self.graph, vid, "lhs")
                right = ordered(self.graph, vid, "rhs")
                # 单个多值调用要等 use 目标确定后才按返回槽连接。
                if len(left) == len(right):
                    for lhs, rhs in zip(left, right):
                        if self._vname[lhs] != "_":
                            self._add_dfg_edge(rhs, lhs, DfgType.FORWARD_SLICE.value)
                continue
            if self._language == "lua":
                pairs = {"lhs": {}, "rhs": {}}
                for eid in self.graph.incident(vid, mode="out"):
                    if self._erole[eid] in pairs:
                        pairs[self._erole[eid]][self._eindex_attr[eid]] = self.graph.es[eid].target
                for index, lhs in pairs["lhs"].items():
                    if index in pairs["rhs"]:
                        self._add_dfg_edge(pairs["rhs"][index], lhs, DfgType.FORWARD_SLICE.value)
                continue
            # 变体：穿透 type_cast / subscript_expression
            # type_cast: TS as-expression, C cast 等 — identity
            # subscript: arr[key] — 取 object operand 作为真正的 rhs
            if rhs_nodes:
                real_rhs = rhs_nodes
                changed = True
                while changed:
                    changed = False
                    for rvid in list(real_rhs):
                        rlabel = self._vlabel[rvid]
                        rtype = self._vtype[rvid]
                        raw_type = self._vraw_type[rvid]
                        if rlabel == NodeLabel.OPERATOR.value and rtype == OperatorType.TYPE_CAST.value:
                            cast_name = self._vname[rvid] or ""
                            if cast_name in _DFG_TYPE_CAST_SAFE:
                                # Sanitizer cast (e.g. PHP (int), (float)) — do NOT pierce.
                                # Keep the TYPE_CAST node as RHS so graph_analyzer BFS
                                # can detect it and stop taint propagation.
                                continue
                            operand_nodes = self._get_ast_children(rvid, role=AstRole.OPERAND.value)
                            if operand_nodes:
                                real_rhs = operand_nodes
                                changed = True
                                break
                        elif (rlabel == NodeLabel.OPERATOR.value
                              and raw_type in ("subscript_expression",
                                                "element_access_expression")):
                            # subscript: 取第一个 operand (the object) 作为 DFG source
                            # Fix 198b (CVE-2026-45744 Termix): the old code took
                            # EVERY operand (object AND index) and then replaced
                            # the whole real_rhs list with the first pierce's
                            # children — `const c = table[req.query.k as string]`
                            # pierced to [table, as] → [k] and linked ONLY the
                            # tainted KEY to c, dropping the value's object.
                            # The value of `obj[key]` comes from obj; the key
                            # only selects.  Take the object operand and keep
                            # the other RHS candidates.
                            operand_nodes = self._get_ast_children(rvid, role=AstRole.OPERAND.value)
                            if operand_nodes:
                                real_rhs = ([operand_nodes[0]]
                                            + [x for x in real_rhs if x != rvid])
                                changed = True
                                break
                rhs_nodes = real_rhs

            if not lhs_nodes or not rhs_nodes:
                continue

            lhs_vid = lhs_nodes[0]
            rhs_vid = rhs_nodes[0]

            # LHS 应为 identifier 或 const
            lhs_label = self._vlabel[lhs_vid]
            if lhs_label not in (NodeLabel.IDENTIFIER.value, NodeLabel.CONST.value):
                # Fix 210 (CVE-2026-133679 OFBiz): java member assignment
                # `this.<field> = <expr>`.  The java normalizer models an
                # explicit-receiver member target as an OPERATOR
                # (method_call, name='this.<field>') whose field identifier is
                # an ast role=right child — so this guard dropped the pair
                # outright, the stored value never reached the field, and a
                # READ of that field in another method dead-ended on an
                # untainted property node:
                #   ProductStoreSurveyWrapper:50
                #     this.surveyTemplate = productStoreSurveyAppl.getString()
                #   -> :98 this.render(surveyTemplate)
                #   -> SurveyWrapper:185 FlexibleLocation.resolveLocation()
                #      (the CVE's path-traversal sink, reported unreachable)
                # Handled here (the generic identifier/CONST pair below cannot
                # express it); the helper applies the same safe-callee gate.
                if (lhs_label == NodeLabel.OPERATOR.value
                        and self._language == "java"):
                    self._java_member_assign_flow(lhs_vid, rhs_nodes)
                # 已解析的 this 成员也使用普通赋值的值传播和赋值表达式返回路径。
                if lhs_vid not in self._java_fields:
                    continue

            # RHS 可以是 identifier、const 或 operator（如函数调用）
            rhs_label = self._vlabel[rhs_vid]
            # Check if RHS is a safe/sanitizer function call.
            # If so, do NOT create a DFG edge — the return value is
            # framework-generated, not user-controlled data.
            # Safe-callee detection uses the per-language builtin_knowledge
            # system (same source as enrich_taint and _analyze_builtin_and_summary).
            if rhs_label == NodeLabel.OPERATOR.value:
                rhs_type = self._vtype[rhs_vid]
                if rhs_type in _CALL_TYPES_DFG:
                    callee = self._get_callee_name(rhs_vid)
                    if callee and self._is_safe_callee(callee, self._language):
                        # Fix 69: a BARE safe method name ('get') on a
                        # receiver is framework-ambiguous — Laravel ->get()
                        # (collection fetch, safe) vs WP $wp_query->get()
                        # (query-var read, SOURCE).  dfg-time there is no
                        # source registry, so severing the edge decides the
                        # question globally and blinds framework sources.
                        # Keep the edge for bare receiver-form calls; the
                        # analyzer's registry-aware repair check (Fix 69
                        # veto) still marks Laravel getters safe there.
                        _bare69 = ('.' not in callee and '::' not in callee
                                   and not callee.startswith('$')
                                   and rhs_type in ('method_call', 'member_call'))
                        if not _bare69:
                            continue  # skip DFG edge
            if rhs_label in (
                NodeLabel.IDENTIFIER.value,
                NodeLabel.CONST.value,
                NodeLabel.OPERATOR.value,
            ):
                self._add_dfg_edge(rhs_vid, lhs_vid, DfgType.FORWARD_SLICE.value)
                if ((self._language, self._vraw_type[vid]) in {
                        ("java", "Assignment"), ("python", "NamedExpr")}
                        and any(self._elabel[i] == "ast" for i in self.graph.incident(vid, mode="in"))):
                    self._add_dfg_edge(rhs_vid, vid, DfgType.FORWARD_SLICE.value)
                # CVE-2026-62007 (Unlimited Elements ≤2.0.26): array-item
                # write-back blind spot.  For `$arr['k'] = $tainted; return
                # $arr;` the LHS node is the compound `$arr['k']` operator
                # whose identifier child is the CONTAINER.  Rule #1 above
                # links RHS→item-op, but the container variable's later
                # read-only uses link back only to its ORIGINAL initializer
                # (`$arr = array()`), so the taint never reaches `return
                # $arr` — getSuggestion was summarized 'safe' and the safe-
                # passthrough cleanup severed the echo chain.  Mirror
                # container writes: also link RHS → container identifier so
                # backward traces from any later `$arr` use see the item's
                # taint.  Same-edge (not forward_slice) so the analyzer
                # treats it as a name-flow, not a re-assignment.
                _cont_vid = None
                if lhs_label == NodeLabel.IDENTIFIER.value:
                    _cont_vid = lhs_vid
                else:
                    for _ch_vid in self._get_ast_children(lhs_vid):
                        if self._vlabel[_ch_vid] in (
                            NodeLabel.IDENTIFIER.value, NodeLabel.CONST.value):
                            _cont_vid = _ch_vid
                            break
                if _cont_vid is not None and _cont_vid != lhs_vid and lhs_vid not in self._java_fields:
                    self._add_dfg_edge(rhs_vid, _cont_vid, DfgType.SAME.value)

            # TernaryOp (branch type): iftrue/iffalse values flow to LHS.
            # The condition must NOT flow — it controls which branch is taken,
            # but its value does not become the result.
            if rhs_label == NodeLabel.BRANCH.value:
                rhs_type = self._vtype[rhs_vid].lower()
                if self._language == "rust" and self._vraw_type[rhs_vid] == "MatchExpression":
                    self._add_dfg_edge(rhs_vid, lhs_vid, DfgType.FORWARD_SLICE.value)
                    continue
                if self._language == "kotlin" and self._vraw_type[rhs_vid] in (
                    "IfExpression", "WhenExpression"
                ):
                    # 分支节点交付选中出口的值。保留选择关系，不把条件或各路值平铺给左值。
                    self._add_dfg_edge(rhs_vid, lhs_vid, DfgType.FORWARD_SLICE.value)
                    continue
                # Fix 50-9: TS normalizer 的 ternary emit 为 type='if' +
                # raw_type='ternary_expression'(BranchType 无 ternary 枚举)。
                # 按 raw_type 兼容识别。
                _is_ternary = rhs_type == "ternary" or \
                    self._vraw_type[rhs_vid] == "ternary_expression"
                if _is_ternary:
                    # Only iftrue/iffalse children (skip condition) dfg to LHS
                    for branch_role in ("iftrue", "iffalse"):
                        for child_vid in self._ast_role_from.get((rhs_vid, branch_role), []):
                            child_label = self._vlabel[child_vid]
                            if child_label in (
                                NodeLabel.IDENTIFIER.value,
                                NodeLabel.CONST.value,
                                NodeLabel.OPERATOR.value,
                            ):
                                self._add_dfg_edge(
                                    child_vid, lhs_vid, DfgType.FORWARD_SLICE.value
                                )

    def _java_member_assign_flow(self, lhs_vid: int,
                                 rhs_nodes: list) -> None:
        """Fix 210 (CVE-2026-133679 OFBiz): java member-assignment value flow.

        ``this.<field> = <expr>`` (and the non-this ``obj.<field> = <expr>``)
        is emitted by the java normalizer as an assign whose LHS child is an
        OPERATOR (method_call, name='this.<field>') carrying the field
        identifier as an ast role=right child.  ``_analyze_assignments`` bails
        out on a non-identifier LHS, so the stored value was never connected to
        the field at all: ProductStoreSurveyWrapper:50
        ``this.surveyTemplate = productStoreSurveyAppl.getString(..)`` left the
        field untainted, the :98 read ``this.render(surveyTemplate)`` and the
        inherited call SurveyWrapper:185
        ``FlexibleLocation.resolveLocation(templatePath)`` therefore traced
        back to an "unresolved entry parameter" and the CVE's path-traversal
        sink stayed dark.

        Only the member NAME roles are linked (right/callee/value), never an
        indexed target's index operand, and the RHS keeps the same
        safe-callee veto as the generic pair so a sanitizer call stored into a
        field stays clean.
        """
        for rhs_vid in rhs_nodes:
            rhs_label = self._vlabel[rhs_vid]
            if rhs_label not in (NodeLabel.IDENTIFIER.value,
                                 NodeLabel.CONST.value,
                                 NodeLabel.OPERATOR.value):
                continue
            if (rhs_label == NodeLabel.OPERATOR.value
                    and self._vtype[rhs_vid] in _CALL_TYPES_DFG):
                callee = self._get_callee_name(rhs_vid)
                if callee and self._is_safe_callee(callee, self._language):
                    # Fix 69 parity: a BARE receiver-form method ('get') is
                    # framework-ambiguous and keeps its edge.
                    _bare = ('.' not in callee and '::' not in callee
                             and not callee.startswith('$')
                             and self._vtype[rhs_vid] in
                             ('method_call', 'member_call'))
                    if not _bare:
                        continue
            for _role in ("right", "callee", "value"):
                for _ch in self._ast_role_from.get((lhs_vid, _role), []):
                    if self._vlabel[_ch] != NodeLabel.IDENTIFIER.value:
                        continue
                    if self._vname[_ch] in ("this", "self", "$this"):
                        continue
                    if _ch == rhs_vid:
                        continue
                    self._add_dfg_edge(rhs_vid, _ch, DfgType.SAME.value)

    # -- 分析步骤 2：参数传递 -------------------------------------------------

    def _analyze_parameter_passing(self) -> None:
        """#2: 参数传递 — 将调用参数与函数定义参数关联。

        规则：
        - 找到 operator(type=call/static_call/method_call) 的 use 目标（函数节点）
        - 若 use 目标是占位节点（无 own 子节点），尝试通过同名解析到真正的函数定义
        - 调用者的 ast[arg, arg_index=N] 对应函数定义的 own[index=N] 参数
        - 创建 dfg(arg_identifier → parameter)
        - 若无 use 目标（外部函数），则跳过
        """
        call_types = {
            OperatorType.CALL.value,
            OperatorType.STATIC_CALL.value,
            OperatorType.METHOD_CALL.value,
        }
        # Fix 157j (CVE-2026-124444): PHP ``new CtorClass($a, $b)`` — the
        # NEW op's use edge points at a body-less placeholder named like
        # the class, so its args were never bound to __construct params
        # and ctor-arg taint died at the instantiation site (Phreeze
        # ``new DataSet($this, $objectclass, $sql, ...)``: the SQL string
        # never reached the ctor param).  Python reaches the same fix via
        # CALL (Fix 96d); Java has its own ctor enrich (Fix 143r).  PHP
        # only — keeps other languages' NEW handling untouched.
        if self._language == "php":
            call_types.add(OperatorType.NEW.value)
        # Fix 203a (CVE-2026-129841): java ``new X(args)`` ctor arg→param
        # binding.  The java normalizer emits the NEW op with arg_index ast
        # children and a use edge straight to the real ctor function, but
        # NEW was only ever added for php (Fix 157j) — java ctor params
        # never received call-site taint, so PB died at every ctor-wrapped
        # flow with "unresolved entry parameter '<param>'" (OFBiz
        # ModelMenuItem ctor: portalPage entity field →
        # FlexibleStringExpander.getInstance, the CVE-2026-129841 ELi
        # boundary).  Java ctors declare no receiver param, so arg_index N
        # ↔ own param N aligns directly; the self/this shift below keys on
        # declared param names and stays a no-op for java ctors.  Python
        # keeps Fix 96d (CALL→__init__ redirect), php keeps Fix 157j
        # (NEW→__construct redirect); other languages untouched.
        elif self._language == "java":
            call_types.add(OperatorType.NEW.value)

        for v in self.graph.vs:
            if self._vlabel[v.index] != NodeLabel.OPERATOR.value:
                continue
            if self._vtype[v.index] not in call_types:
                continue

            vid = v.index

            # 通过 use 边找到函数节点
            # Fix 97 (CVE-2026-29080): 一个调用可有多条 use 边（python
            # duck-typing 多目标虚分发，见 use.py Fix 97），逐个目标
            # 绑定实参——单条 use 边时行为与原先完全一致。
            for func_vid in self._get_cg_targets(vid):
                self._bind_call_args_to(vid, func_vid)

            # Fix 211b (CVE-2026-133679 OFBiz): java explicit constructor
            # delegation ``this(...)`` (Fix 211a emits the op).  The callee
            # identifier is 'this', so no use/cg target ever resolves and the
            # generic loop above is a no-op — the delegating ctor's arguments
            # must be bound here, to the selected ctor of the ENCLOSING class.
            # OFBiz ProductStoreSurveyWrapper: the 3-arg ctor :65 delegates
            # into the 4-arg ctor :42 whose body holds the
            # ``this.surveyTemplate = appl.getString(...)`` field write; the
            # 4-arg ctor's parameter otherwise stays an entry parameter and
            # parameters_back died at the :50 receiver ("unresolved method
            # 'getString'").
            if (self._language == "java"
                    and self._vtype[vid] == OperatorType.METHOD_CALL.value
                    and self._is_java_ctor_delegation(vid)):
                self._bind_ctor_delegation(vid)

    def _is_java_ctor_delegation(self, vid: int) -> bool:
        """Fix 211b: is this java METHOD_CALL op an explicit constructor
        delegation ``this(...)``?  The normalizer names the op 'this' with
        raw_type ExplicitConstructorInvocation; the raw_type check is the
        authoritative signal, the name check guards against foreign ops
        that merely carry a 'this' name."""
        if str(_vattr(self.graph.vs[vid], "raw_type", "")) != \
                "ExplicitConstructorInvocation":
            return False
        for cv in self._ast_role_from.get((vid, "callee"), []):
            if self._vlabel[cv] == NodeLabel.IDENTIFIER.value \
                    and self._vname[cv] == "this":
                return True
        return False

    def _bind_ctor_delegation(self, vid: int) -> None:
        """Fix 211b (CVE-2026-133679 OFBiz): bind ``this(...)`` delegation
        arguments into the selected ctor of the enclosing class.

        Candidate set = file-backed constructors of the enclosing class
        (ctor fullname 'Cls.Cls' in the Fix 203e fullname index).  Selection
        applies the Fix 203d strict rule — known arg/param java_type
        mismatch disqualifies, unknown pairs are neutral, a KNOWN match
        scores +2 — and binds NOTHING on a tie or when no candidate
        survives (a wrong ctor boundary is worse than a missing one).  The
        scoring is deliberately mirrored here instead of shared with
        _resolve_java_ctor_overload: that path is gate-proven for NEW ops
        (CVE-2026-129841) and must stay byte-identical.

        Java ctors declare no receiver param, so arg_index N ↔ own param N
        aligns directly (same shape as the NEW binding)."""
        cls = self._java_enclosing_class_name(vid)
        if not cls:
            return
        cands = [
            c for c in self._func_fullname_index.get(f"{cls}.{cls}", [])
            if self._vfile_path[c]
            and _vattr(self.graph.vs[c], "type", "") == "constructor"
        ]
        if not cands:
            return
        arg_children = self._get_ast_children_by_arg_index(vid)
        if not arg_children:
            return
        arg_types = [self._java_new_arg_strict_type(av)
                     for _idx, av in sorted(arg_children.items())]
        survivors: list[tuple[int, int]] = []
        for cand in cands:
            params = self._get_own_children_by_index(cand)
            pts = [_vattr(self.graph.vs[params[k]], "java_type", "")
                   for k in sorted(params.keys())]
            n_args, n_params = len(arg_types), len(pts)
            if n_args != n_params:
                varargs = bool(pts) and ("..." in pts[-1]
                                         or pts[-1].endswith("[]"))
                if not (varargs and n_args >= n_params - 1):
                    continue
            score = 0
            ok = True
            for i in range(min(n_args, n_params)):
                ct, pt = arg_types[i], pts[i]
                if not ct or not pt:
                    score += 1  # unknown pair → neutral
                elif ct.split(".")[-1] == pt.split(".")[-1]:
                    score += 2  # known match
                else:
                    ok = False  # known mismatch → ctor not applicable
                    break
            if ok:
                survivors.append((score, cand))
        if not survivors:
            return
        survivors.sort(key=lambda t: -t[0])
        if len(survivors) > 1 and survivors[0][0] == survivors[1][0]:
            return  # ambiguous → bind nothing
        ctor_vid = survivors[0][1]
        param_map = self._get_own_children_by_index(ctor_vid)
        for arg_idx, arg_vid in arg_children.items():
            param_vid = param_map.get(arg_idx)
            if param_vid is not None:
                # Mirror the generic binding tail's overload guard: skip a
                # KNOWN arg/param type mismatch (never fires for a ctor the
                # strict selection above already vetted, kept for symmetry).
                param_jt = _vattr(self.graph.vs[param_vid], "java_type", "")
                if param_jt and param_jt not in ("", "Object"):
                    arg_jt = _vattr(self.graph.vs[arg_vid], "java_type", "")
                    if not arg_jt:
                        arg_jt = self._resolve_arg_java_type(arg_vid)
                    if arg_jt and arg_jt not in ("", "Object"):
                        if not self._java_type_compatible(arg_jt, param_jt):
                            continue
                self._add_dfg_edge(arg_vid, param_vid,
                                   DfgType.FORWARD_SLICE.value)

    def _bind_call_args_to(self, vid: int, func_vid: int) -> None:
        """Fix 97 (CVE-2026-29080): 单个 use 目标的实参→形参绑定。

        从 _analyze_parameter_passing 原文整段搬移（含 Fix 96d/96e 与
        Java overload 分支），使多目标虚分发的每个 callee 都走一遍
        完整绑定逻辑。
        """
        # 尝试解析到真正的函数定义（占位节点无 own 子节点）
        selected_java = (self._language == "java" and self._vraw_type[vid] == "MethodInvocation"
                         and self._vraw_type[func_vid] == "MethodDeclaration")
        if self._language == "ruby" and self._vraw_type[func_vid] == "method":
            from core.graph.ruby import call_bindings
            for slot in call_bindings(self.graph, vid):
                if slot.value is not None:
                    self._add_dfg_edge(slot.value, slot.parameter, DfgType.FORWARD_SLICE.value)
            return
        if self._language == "kotlin" and _vattr(self.graph.vs[vid], "kt_target", ""):
            from core.graph.kotlin import call_bindings
            for _, param, _, value in call_bindings(self.graph, vid):
                self._add_dfg_edge(value, param, DfgType.FORWARD_SLICE.value)
            return
        if self._language == "csharp" and _vattr(self.graph.vs[vid], "cs_target", "") == "direct":
            from core.graph.csharp import call_bindings
            for _, param, _, value in call_bindings(self.graph, vid):
                self._add_dfg_edge(value, param, DfgType.FORWARD_SLICE.value)
            return
        resolved_vid = func_vid if selected_java else self._resolve_function(func_vid)

        # Fix 203d (CVE-2026-129841): java NEW ops select their ctor
        # overload strictly (known-type mismatches disqualify, ties bind
        # NOTHING — a wrong ctor boundary is worse than a missing one).
        # Every other op keeps the generic overload redirect below.
        if (self._language == "java"
                and self._vtype[vid] == OperatorType.NEW.value):
            ctor_vid = self._resolve_java_ctor_overload(vid, resolved_vid)
            if ctor_vid is None:
                return
            resolved_vid = ctor_vid
        elif not selected_java:
            # Java overload resolution: if the resolved function's parameter
            # types don't match the call site arg types, try other overloads
            # with the same name in the same file.
            resolved_vid = self._resolve_overload(vid, resolved_vid)

        # Fix 96d (CVE-2026-29080): python constructor arg binding.
        # `fe = FilterEngine(filters)` resolves its use target to a
        # body-less placeholder FUNCTION node named like the class —
        # class nodes (label=class) are never in the function index,
        # so args never bound to __init__ params and taint died at
        # the constructor call (rucio FilterEngine).  Redirect to the
        # class's __init__ so the generic arg→param binding below
        # applies; the self-offset treats it like a method call.
        is_ctor_call = False
        # Fix 157j (CVE-2026-124444): php joins python — a body-less use
        # target named like a class redirects to the class ctor
        # (__construct) so the generic arg→param binding applies.  PHP
        # __construct does NOT declare a $this param, so the self-offset
        # below is a no-op for php (first-param name never matches).
        if (self._language in ("python", "php")
                and resolved_vid is not None
                and not self._has_function_body(resolved_vid)):
            ctor_vid = self._find_class_ctor(resolved_vid)
            if ctor_vid is not None:
                resolved_vid = ctor_vid
                is_ctor_call = True

        # 获取该调用的所有 arg 子节点
        arg_children = self._get_ast_children_by_arg_index(vid)

        # 获取函数定义的参数（按 own index）
        param_map = self._get_own_children_by_index(resolved_vid)

        # 对于 method_call，函数定义的第一个参数是 self/this，
        # 但调用参数中不包含 receiver（receiver 通过 member chain 传递）。
        # 因此 arg_index 需要 +1 来对齐函数定义的参数 index。
        is_method_call = self._vtype[vid] == OperatorType.METHOD_CALL.value
        if self._language == "python" and param_map and arg_children:
            from core.graph.normalizers.python.declarations import binding

            # 构造入口隐式传入实例，点调用由声明和接收者的语法信息决定。
            params = [param_map[i] for i in sorted(param_map)]
            result = binding(self.graph, vid, params, receiver=True if is_ctor_call else None)
            pairs = result.pairs if result.status == 'bound' else ()
            explicit = [(s.node, target) for s, target in pairs if s.origin == 'argument']
            arg_children = {i: source for i, (source, _) in enumerate(explicit)}
            param_map = {i: target for i, (_, target) in enumerate(explicit)}
        elif is_ctor_call:
            # Fix 96d: __init__'s param 0 is `self` and the call args
            # do NOT include the receiver — drop self and shift the
            # remaining params down one so arg 0 ↔ param 1.  (The
            # generic method_call shift below moves keys the other
            # way and would misalign.)
            if param_map:
                first_param_vid = param_map.get(0)
                if first_param_vid is not None and self._vname[first_param_vid] in ("self", "cls", "this"):
                    param_map = {k - 1: v for k, v in param_map.items() if k > 0}
        # 检查第一个参数是否是 self/this（确认需要偏移）
        if self._language != "python" and is_method_call and param_map:
            first_param_vid = param_map.get(0)
            if first_param_vid is not None:
                first_param_name = self._vname[first_param_vid]
                if first_param_name in ("self", "this", "$this", "Me"):
                    # 重建偏移后的 param_map
                    # Fix 96e (CVE-2026-29080): 调用实参不含 receiver
                    # （receiver 走 member chain），意图是 arg 0 ↔ 形参
                    # 1。原实现 {k+1} 把 self 挪到 1、其余上移，arg 0
                    # 反而查不到任何形参——python 方法定义 self 是声
                    # 明形参 0，该分支一触发绑定必断（rucio e6/e8
                    # mini）。按注释本意改为剔除 receiver 形参后整体
                    # 下移一位。PHP/Java 方法不声明 receiver 形参，
                    # 守卫条件不命中，行为不变。
                    param_map = {k - 1: v for k, v in param_map.items() if k > 0}

        # 普通方法沿用 use 选定的声明。展开实参共享最后一个数组形参。
        if selected_java and param_map and _vattr(self.graph.vs[resolved_vid], "java_varargs", "") == "True":
            tail = max(param_map)
            param_map = {**param_map, **{i: param_map[tail] for i in arg_children if i > tail}}

        if self._language in ("javascript", "typescript"):
            from core.graph.javascript import parameter_sources

            supplied = arg_children.copy()
            for index, param in param_map.items():
                defaults = self._get_ast_children(param, role="default")
                if not defaults:
                    continue
                binding = parameter_sources(self.graph, param, supplied, vid)
                if binding.mode in ("default", "possible"):
                    self._js_defaults[vid, defaults[0], index] = binding.mode
                if binding.mode == "default":
                    arg_children.pop(index, None)

        # 匹配 arg_index → parameter own index
        for arg_idx, arg_vid in arg_children.items():
            param_vid = param_map.get(arg_idx)
            if param_vid is not None:
                # Overload resolution: skip if arg java_type doesn't
                # match param java_type (e.g. String arg → File param).
                param_jt = _vattr(self.graph.vs[param_vid], "java_type", "")
                if not selected_java and param_jt and param_jt not in ("", "Object"):
                    arg_jt = _vattr(self.graph.vs[arg_vid], "java_type", "")
                    if not arg_jt:
                        # Try resolving type from callee (method return type)
                        arg_jt = self._resolve_arg_java_type(arg_vid)
                    if arg_jt and arg_jt not in ("", "Object"):
                        # Check type compatibility (handle autoboxing)
                        if not self._java_type_compatible(arg_jt, param_jt):
                            logger.debug("[DFG] overload skip: arg java_type=%s → param java_type=%s (mismatch)", arg_jt, param_jt)
                            continue  # Skip: type mismatch → wrong overload
                # 构造入口在别名阶段可能再次解析到同一声明，避免重复写入同一实参关系。
                if self._language == "python" and is_ctor_call and any(
                    edge.target == param_vid and edge["label"] == EdgeLabel.DFG.value
                    and edge["type"] == DfgType.FORWARD_SLICE.value
                    for edge in self.graph.vs[arg_vid].out_edges()
                ):
                    continue
                self._add_dfg_edge(arg_vid, param_vid, DfgType.FORWARD_SLICE.value)

    def _resolve_overload(self, call_vid: int, resolved_vid: int) -> int:
        """Java overload resolution: find the correct overload by matching
        call site argument types to parameter java_type.

        If the resolved function's parameter types don't match the call args,
        search for other same-name overloads in the same file and return the
        best-matching one.
        """
        # Only applicable to Java
        call_lang = _vattr(self.graph.vs[call_vid], "language", "")
        if call_lang != "java":
            return resolved_vid

        # Get call site arg types
        arg_children = self._get_ast_children_by_arg_index(call_vid)
        call_arg_types = []
        for _idx in sorted(arg_children.keys()):
            arg_vid = arg_children[_idx]
            arg_jt = _vattr(self.graph.vs[arg_vid], "java_type", "")
            if not arg_jt:
                arg_jt = self._resolve_arg_java_type(arg_vid)
            call_arg_types.append(arg_jt)

        if not call_arg_types:
            return resolved_vid  # No args → no overload ambiguity

        # Get resolved function's parameter types
        resolved_name = self._vname[resolved_vid]
        resolved_params = self._get_own_children_by_index(resolved_vid)
        param_types = []
        for _idx in sorted(resolved_params.keys()):
            param_jt = _vattr(self.graph.vs[resolved_params[_idx]], "java_type", "")
            param_types.append(param_jt)

        # Check if current resolution matches
        if self._types_match(call_arg_types, param_types):
            return resolved_vid  # Good match, keep it

        # Search for other overloads with the same name
        candidates = self._func_name_index.get(resolved_name, [])
        # Fix 154e (CVE-2026-120201 Jpom): _func_name_index only holds
        # fullname-LESS functions — every java class method carries
        # fullname 'Class.method', so for java calls the candidate list
        # was empty and overload resolution never redirected anything:
        # this.queryList(where) stayed bound to the last-registered
        # overload queryList(String, Object...) whose params swallowed
        # the arg binding, while the real target — the inherited
        # queryList(Entity) in BaseDbCommonService — never received the
        # taint and its db.find sink stayed dark.  Add the java
        # class-method candidates via a bare-name index over ALL
        # file-backed functions, scoped to the resolved function's own
        # class + extends chain (plus same-file, the original intent).
        if self._func_bare_idx is None:
            self._func_bare_idx = {}
            for v in self.graph.vs:
                i = v.index
                if (self._vlabel[i] == NodeLabel.FUNCTION.value
                        and self._vfile_path[i]):
                    _nm = self._vname[i]
                    if _nm:
                        self._func_bare_idx.setdefault(_nm, []).append(i)
        _extra = self._java_overload_candidates(resolved_vid, resolved_name)
        if _extra:
            _known = set(candidates)
            for _c in _extra:
                if _c not in _known:
                    _known.add(_c)
                    candidates = candidates + [_c]
        best_match = resolved_vid
        best_score = 0
        for cand_vid in candidates:
            if cand_vid == resolved_vid:
                continue
            if not self._has_function_body(cand_vid):
                continue
            cand_params = self._get_own_children_by_index(cand_vid)
            # For method calls, skip the self/this param offset
            cand_param_types = []
            for _idx in sorted(cand_params.keys()):
                cand_param_types.append(
                    _vattr(self.graph.vs[cand_params[_idx]], "java_type", ""))
            # Adjust for self/this offset
            if self._vtype[call_vid] == OperatorType.METHOD_CALL.value and cand_params:
                first_pname = self._vname[cand_params.get(0, -1)] if 0 in cand_params else ""
                if first_pname in ("self", "this", "$this", "Me"):
                    cand_param_types = cand_param_types[1:]
            score = self._match_score(call_arg_types, cand_param_types)
            if score > best_score:
                best_score = score
                best_match = cand_vid

        if best_match != resolved_vid:
            logger.debug("[DFG] overload resolved: %s → %s (score=%d)",
                        resolved_name, _vattr(self.graph.vs[best_match], "signature", ""), best_score)
        return best_match

    def _resolve_java_ctor_overload(self, call_vid: int,
                                    resolved_vid: int) -> int | None:
        """Fix 203d (CVE-2026-129841): strict ctor-overload selection for
        java ``new X(args)``.

        All ctors of a class share one fullname (''Class.Class''), so the
        generic _resolve_overload path (arity-neutral when call args carry
        no java_type) tied every same-arity ctor and returned the FIRST
        candidate in vertex order.  OFBiz ModelMenuItem (5 ctor overloads
        in declaration order :92/:96/:169/:204/:233): ``new
        ModelMenuItem(portalPage, this, locale)`` (3 args, no resolvable
        arg types) tied :96/:169/:204 at score 3 and redirected the
        binding into :96 — the Element ctor — feeding Fix 202 entity-source
        taint into its :101-:128 ``getInstance(getAttribute(...))`` sinks
        (4 FP rows in the 07:16 scan4) while the GT ctor :204
        (GenericValue portalPage, holding the :219/:223
        FlexibleStringExpander.getInstance GT sinks) never received a
        binding.

        Selection rule: candidates = file-backed ctors sharing the callee
        class's ctor fullname (derived from a resolved ctor, else from the
        NEW op's ast callee ``class_name`` identifier — placeholder use
        targets resolve too).  Call args get STRICT types: the node's
        java_type; ``this`` → enclosing class simple name; call args →
        callee declared return type.  A KNOWN arg type that differs from
        the same-position param java_type disqualifies the ctor; unknown
        pairs are neutral (+1), known matches score +2.  A unique top
        score binds; any tie — or no survivor — binds NOTHING (return
        None): the old first-in-vertex-order tie-break fabricated both
        the FP wave and the GT loss above.  No ctor candidate set at all
        (name not resolvable to a class) keeps the previous behavior.
        """
        cls = ""
        cands: list[int] = []
        if (resolved_vid is not None
                and self._vlabel[resolved_vid] == NodeLabel.FUNCTION.value
                and self._vfile_path[resolved_vid]):
            nm = self._vname[resolved_vid] or ""
            full = self._vfullname[resolved_vid] or ""
            if nm and full == f"{nm}.{nm}":
                cls = nm
                cands = list(self._func_fullname_index.get(full, []))
        if not cands:
            # Body-less placeholder / unresolved target: take the class
            # name from the NEW op's ast callee identifier (type
            # 'class_name', e.g. ``new ModelMenuItem(...)``) and index the
            # ctor set by its canonical ctor fullname.
            for cv in self._ast_role_from.get((call_vid, "callee"), []):
                if _vattr(self.graph.vs[cv], "type", "") == "class_name":
                    cls = (self._vname[cv] or "").strip("'\"")
                    break
            if cls:
                cands = list(self._func_fullname_index.get(
                    f"{cls}.{cls}", []))
        if not cands:
            return resolved_vid
        cands = [c for c in cands
                 if self._vfile_path[c]
                 and _vattr(self.graph.vs[c], "type", "") == "constructor"]
        if not cands:
            return resolved_vid

        arg_children = self._get_ast_children_by_arg_index(call_vid)
        arg_types = [self._java_new_arg_strict_type(av)
                     for _idx, av in sorted(arg_children.items())]

        survivors: list[tuple[int, int]] = []
        for cand in cands:
            params = self._get_own_children_by_index(cand)
            pts = [_vattr(self.graph.vs[params[k]], "java_type", "")
                   for k in sorted(params.keys())]
            n_args, n_params = len(arg_types), len(pts)
            if n_args != n_params:
                # varargs tail (`Object... rest` / `Object[] rest`) accepts
                # n_args >= n_params - 1
                varargs = bool(pts) and ("..." in pts[-1]
                                         or pts[-1].endswith("[]"))
                if not (varargs and n_args >= n_params - 1):
                    continue
            score = 0
            ok = True
            for i in range(min(n_args, n_params)):
                ct, pt = arg_types[i], pts[i]
                if not ct or not pt:
                    score += 1  # unknown pair → neutral
                elif ct.split(".")[-1] == pt.split(".")[-1]:
                    score += 2  # known match
                else:
                    ok = False  # known mismatch → ctor not applicable
                    break
            if ok:
                survivors.append((score, cand))
        if not survivors:
            return None
        survivors.sort(key=lambda t: -t[0])
        if len(survivors) > 1 and survivors[0][0] == survivors[1][0]:
            return None  # ambiguous → bind nothing
        return survivors[0][1]

    def _java_new_arg_strict_type(self, arg_vid: int) -> str:
        """Strict java_type of a NEW-call argument (Fix 203d).

        Declared java_type wins; ``this`` resolves to the enclosing class
        simple name; call args fall back to the callee's declared return
        type.  Everything else stays unknown ('') — unknown never
        disqualifies, it only fails to score.
        """
        v = self.graph.vs[arg_vid]
        jt = _vattr(v, "java_type", "")
        if jt:
            return jt
        if _vattr(v, "type", "") == "this":
            got = self._java_this_cls_memo.get(arg_vid)
            if got is None:
                got = self._java_enclosing_class_name(arg_vid)
                self._java_this_cls_memo[arg_vid] = got
            return got
        if (v["label"] == NodeLabel.OPERATOR.value
                and _vattr(v, "type", "") in (
                    "call", "method_call", "static_call")):
            return self._resolve_arg_java_type(arg_vid)
        return ""

    def _java_enclosing_class_name(self, vid: int) -> str:
        """Simple name of the CLASS node enclosing ``vid`` (own/ast walk)."""
        cur = vid
        for _ in range(16):
            nxt = None
            for eid in self.graph.incident(cur, mode="in"):
                e = self.graph.es[eid]
                if self._elabel[e.index] in (
                        EdgeLabel.OWN.value, EdgeLabel.AST.value):
                    nxt = e.source
                    break
            if nxt is None:
                return ""
            if self._vlabel[nxt] == NodeLabel.CLASS.value:
                return self._vname[nxt] or ""
            cur = nxt
        return ""

    def _java_overload_candidates(self, resolved_vid: int,
                                   name: str) -> list[int]:
        """Fix 154e (CVE-2026-120201): java class-method overload
        candidates for *name*, scoped to the resolved function's own
        class + extends chain (crg extends edges, name-keyed) and its
        file — the legal Java overload space for an instance call on
        that receiver.  External stubs are excluded (no file_path).
        """
        base = self._func_bare_idx.get(name, [])
        if not base:
            return []
        cls = self._java_fn_own_class(resolved_vid)
        chain: set[str] = set()
        if cls:
            chain.add(cls)
            emap = self._java_extends_map()
            cur = cls
            for _ in range(6):
                parent = emap.get(cur)
                if not parent or parent in chain:
                    break
                chain.add(parent)
                cur = parent
        rfile = self._vfile_path[resolved_vid]
        if not chain and not rfile:
            return []
        out: list[int] = []
        for c in base:
            if c == resolved_vid:
                continue
            if rfile and self._vfile_path[c] == rfile:
                out.append(c)
                continue
            if chain and self._java_fn_own_class(c) in chain:
                out.append(c)
        return out

    def _java_fn_own_class(self, fn_vid: int) -> str:
        """Owning class name of a corpus method (own-parent walk, memo)."""
        if fn_vid in self._fn_class_memo:
            return self._fn_class_memo[fn_vid]
        cur, result, seen = fn_vid, "", set()
        for _ in range(6):
            if cur in seen:
                break
            seen.add(cur)
            nxt = None
            for eid in self.graph.incident(cur, mode="in"):
                if self._elabel[eid] != EdgeLabel.OWN.value:
                    continue
                nxt = self.graph.es[eid].source
                break
            if nxt is None:
                break
            if self._vlabel[nxt] == NodeLabel.CLASS.value:
                result = self._vname[nxt] or ""
                break
            cur = nxt
        self._fn_class_memo[fn_vid] = result
        return result

    def _java_extends_map(self) -> dict[str, str]:
        """Child-class → parent-class names from crg extends edges."""
        if self._java_extends_cache is None:
            m: dict[str, str] = {}
            for e in self.graph.es:
                if self._elabel[e.index] != EdgeLabel.CRG.value:
                    continue
                if _vattr(e, "type", "") != "extends":
                    continue
                s, t = e.source, e.target
                if (self._vlabel[s] == NodeLabel.CLASS.value
                        and self._vlabel[t] == NodeLabel.CLASS.value
                        and self._vname[s]):
                    m[self._vname[s]] = self._vname[t]
            self._java_extends_cache = m
        return self._java_extends_cache

    @staticmethod
    def _types_match(call_types: list[str], param_types: list[str]) -> bool:
        """Check if call arg types are compatible with param types."""
        if len(call_types) != len(param_types):
            return False
        for ct, pt in zip(call_types, param_types):
            if not ct or not pt:
                continue  # Unknown types → assume compatible
            if not DataFlowBuilder._java_type_compatible(ct, pt):
                return False
        return True

    @staticmethod
    def _match_score(call_types: list[str], param_types: list[str]) -> int:
        """Score how well call types match param types (higher = better)."""
        if len(call_types) != len(param_types):
            return 0
        score = 0
        for ct, pt in zip(call_types, param_types):
            if not ct or not pt:
                score += 1  # Unknown → partial match
            elif DataFlowBuilder._java_type_compatible(ct, pt):
                score += 2
            else:
                return 0  # Mismatch → no match
        return score

    def _resolve_arg_java_type(self, arg_vid: int) -> str:
        """Try to determine the java_type of a call argument.

        For method call args (e.g. obj.getMethod()), resolve the return
        type of the callee by following use → function → java_return_type.
        """
        arg_v = self.graph.vs[arg_vid]
        arg_type = _vattr(arg_v, "type", "")
        arg_label = _vattr(arg_v, "label", "")
        # Direct identifier with java_type
        jt = _vattr(arg_v, "java_type", "")
        if jt:
            return jt
        # Method call: resolve return type via use edge
        if arg_label == NodeLabel.OPERATOR.value and arg_type in (
            "call", "method_call", "static_call"
        ):
            for eid in self.graph.incident(arg_vid, mode="out"):
                e = self.graph.es[eid]
                if self._elabel[e.index] == EdgeLabel.USE.value:
                    fv = self.graph.vs[e.target]
                    ret_type = _vattr(fv, "return_type", "") or _vattr(fv, "java_return_type", "")
                    if ret_type:
                        return ret_type
        return ""

    @staticmethod
    def _java_type_compatible(arg_type: str, param_type: str) -> bool:
        """Check if arg java_type is assignment-compatible with param java_type.

        Handles autoboxing (int→Integer) and inheritance for common cases.
        Returns True if compatible (or if either type is unknown/generic).
        """
        if not arg_type or not param_type:
            return True
        if arg_type == param_type:
            return True
        # Autoboxing pairs
        box_pairs = {
            "int": "Integer", "Integer": "int",
            "long": "Long", "Long": "long",
            "boolean": "Boolean", "Boolean": "boolean",
            "char": "Character", "Character": "char",
            "byte": "Byte", "Byte": "byte",
            "short": "Short", "Short": "short",
            "float": "Float", "Float": "float",
            "double": "Double", "Double": "double",
        }
        if box_pairs.get(arg_type) == param_type:
            return True
        # String → char[] or char[] → String is NOT compatible
        # (Java does not auto-convert these)
        string_types = {"String", "java.lang.String"}
        file_types = {"File", "java.io.File"}
        char_array_types = {"char[]", "char[]", "[C"}
        if arg_type in string_types and param_type in file_types:
            return False
        if arg_type in string_types and param_type in char_array_types:
            return False
        if arg_type in file_types and param_type in string_types:
            return False
        if arg_type in char_array_types and param_type in string_types:
            return False
        # Same simple name (ignore package prefix)
        if arg_type.split(".")[-1] == param_type.split(".")[-1]:
            return True
        # Default: allow if we can't determine (avoid false negatives)
        return True

    # -- 分析步骤 3：返回值传播 -----------------------------------------------

    def _collect_return_vids_deep(self, resolved_vid: int) -> list[int]:
        """Fix 124b: 收集函数 own/ast 子树内**所有深度**的 return 节点。

        旧行为只取函数的直接 own 子 return（`function -own-> return`），
        而普通 PHP/Java 函数体的 return 几乎总在分支/循环/switch 子树里
        （`function -own-> branch -own-> return`），导致绝大多数函数的
        返回值集合为空。逐函数 memoize，子树遍历只做一次。
        """
        got = self._deep_returns_memo.get(resolved_vid)
        if got is not None:
            return got
        result = self._get_own_children_by_label(resolved_vid, NodeLabel.RETURN.value)
        stack = [resolved_vid]
        seen = set()
        while stack:
            x = stack.pop()
            if x in seen:
                continue
            seen.add(x)
            if x != resolved_vid and self._vlabel[x] == NodeLabel.RETURN.value:
                result.append(x)
            # C++ 捕获和 C# 属性读取可指向另一个函数，返回值不能越过该边界。
            if (self._language in ("cpp", "csharp") and x != resolved_vid
                    and self._vlabel[x] == NodeLabel.FUNCTION.value):
                continue
            # Fix 173 (CVE-2026-45568 zrok): a nested python def owns its own
            # returns — do not descend into it.  Without this gate the route
            # handler's `return Response(...)` was bound as a return value of
            # the app-factory `_create_app` (dfg Response@174 → `self._app`),
            # and every consumer of the returned Flask app inherited the
            # handler's request.* taint.  Mirrors the gates in
            # function_summary.py and graph_analyzer.analyze_function_return.
            if (x != resolved_vid
                    and self._vlabel[x] == NodeLabel.FUNCTION.value
                    and self._vraw_type[x] in ("FunctionDef", "AsyncFunctionDef")
                    and _vattr(self.graph.vs[x], "language", "") == "python"):
                continue
            # Fix 177c (CVE-2025-30220 GeoTools): a java nested method (an
            # anonymous / local class body, `new SchemaLocationResolver(this)
            # { resolveSchemaLocation(...) { ... return locationUri; } }`) and
            # a lambda own their returns exactly like a python nested def.
            # The deep walk above descended into the anonymous class method
            # and bound ITS `return locationUri` as a return value of the
            # factory `createSchemaLocationResolver()`, so every LHS of that
            # factory call (`resolver` in XSD.buildSchema, feeding the
            # `resolvers` list argument of Schemas.parse :238) inherited the
            # anonymous method's parameter taint -> a 6085 row on a schema
            # location nobody controls.  Java census on the GeoTools graph:
            # nested FUNCTION nodes are only MethodDeclaration (anonymous /
            # local class methods) and LambdaExpression — both own their
            # returns.  Java only: the PHP closure expansion is a 98a-gate
            # precedent left to its own campaign.
            if (x != resolved_vid
                    and self._vlabel[x] == NodeLabel.FUNCTION.value
                    and _vattr(self.graph.vs[x], "language", "") == "java"):
                continue
            stack.extend(self._edges_from(x, EdgeLabel.OWN.value))
            stack.extend(self._edges_from(x, EdgeLabel.AST.value))
        result = list(dict.fromkeys(result))
        self._deep_returns_memo[resolved_vid] = result
        return result

    def _ruby_local_call(self, vid):
        """只有直接调用已解析到同文件唯一顶层定义时才使用其函数体。"""
        if self._language != "ruby" or self._vtype[vid] != OperatorType.CALL.value:
            return False
        targets = self._get_cg_targets(vid)
        if len(targets) != 1:
            return False
        target = targets[0]
        if self._ruby_methods is None:
            from collections import Counter
            self._ruby_methods = Counter(
                (self._vfile_path[i], self._vfullname[i])
                for i, kind in enumerate(self._vraw_type) if kind == "method"
            )
        key = self._vfile_path[vid], self._vname[vid]
        return (self._vraw_type[target] == "method" and self._ruby_methods[key] == 1
                and key == (self._vfile_path[target], self._vfullname[target])
                and self._has_function_body(target))

    def _analyze_return_values(self) -> None:
        """#3: 返回值传播 — 将 return 值连接到调用者的赋值目标。

        规则：
        - 遍历所有 call/static_call/method_call operator
        - 通过 use 边找到函数节点，再解析到真正的函数定义
        - 找到函数定义体内的 return 节点的 ast[value] 子节点
        - 若调用 operator 被赋值（其作为某个 assign 的 RHS），则创建 dfg(return_value → LHS)
        - Fix 124c：未被赋值时，绑定 dfg(return_value → 调用 op 自身)——
          调用 op 即该表达式的值载体，覆盖 `return fn();`（尾调用）、
          `foo(bar())`（实参）、`fn() . $x`（操作数）等形态，后续
          op→LHS / op→形参 / 操作数→二元op 边自然承接。

        Fix 124a (CVE-2026-111217)：原实现把 ``resolved_vid == func_vid``
        当作"占位节点无法解析"而跳过——但 use 边的 target 本就是函数
        定义节点（use.py `_find_or_create_function` 的 fullname 精确命中
        返回真实定义），`_resolve_function` 对带 body 的节点原样返回，
        于是**所有同库函数调用的返回值传播被整体跳过**（实测 corpus
        全灭：pfSense 3219 个带值 return 0 条传播、osticket 8013 个仅
        1 条）。正确判据是"解析结果是否有函数体"，无 body 才是占位。
        """
        call_types = {
            OperatorType.CALL.value,
            OperatorType.STATIC_CALL.value,
            OperatorType.METHOD_CALL.value,
        }

        for v in self.graph.vs:
            if self._vlabel[v.index] != NodeLabel.OPERATOR.value:
                continue
            if self._vtype[v.index] not in call_types:
                continue

            caller_vid = v.index

            # Skip functions already handled by builtin_knowledge.
            # When a function has a passthrough/param_flow entry, its
            # arg→return data flow is precisely controlled by step 5
            # (_analyze_builtin_and_summary). Tracing the function body's
            # return statements here would re-introduce taint paths that
            # builtin_knowledge was designed to suppress (e.g. apply_filters
            # where arg0 flows into return via internal variable usage).
            callee_name = self._get_callee_name(caller_vid)
            local_builtin_name = False
            if callee_name:
                bk = self._load_builtin_knowledge(self._language)
                if bk and callee_name in bk:
                    if not self._ruby_local_call(caller_vid):
                        continue
                    local_builtin_name = True

            # 通过 use 边找到函数节点，并解析到真正的定义
            # Fix 97 (CVE-2026-29080): 多目标虚分发——逐个 use 目标回传
            # 返回值（单目标时行为与原先一致）。
            for func_vid in self._get_cg_targets(caller_vid):
                resolved_vid = self._resolve_function(func_vid)
                # Fix 124a: 带 body 的节点就是真实定义；无 body 才是
                # 无法解析的外部占位节点。
                if not self._has_function_body(resolved_vid):
                    continue

                # Fix 124b: 函数体内任意深度的 return 节点
                return_vids = self._collect_return_vids_deep(resolved_vid)

                if not return_vids:
                    continue

                assign_lhs = self._find_assign_lhs_for_callee(caller_vid)
                # 第一阶段尚无 use。确认实际定义后补回被同名内置规则跳过的赋值边。
                if (local_builtin_name and assign_lhs is not None
                        and self._is_safe_callee(callee_name, self._language)):
                    self._add_dfg_edge(caller_vid, assign_lhs, DfgType.FORWARD_SLICE.value)
                if self._language == "go":
                    from core.graph.go import call_targets, result_slots
                    targets = call_targets(self.graph, caller_vid)
                    if targets is not None and len(targets) != 1:
                        for slot in result_slots(self.graph, caller_vid):
                            if self._vname[slot.target] != "_":
                                self._add_dfg_edge(slot.value, slot.target, DfgType.FORWARD_SLICE.value)
                        continue
                    if targets:
                        assign_lhs = targets[0]
                        if self._vname[assign_lhs] == "_":
                            continue

                for ret_vid in return_vids:
                    value_children = self._get_ast_children(ret_vid, role=AstRole.VALUE.value)
                    if not value_children:
                        continue
                    return_value_vid = value_children[0]

                    if assign_lhs is not None:
                        self._add_dfg_edge(
                            return_value_vid, assign_lhs, DfgType.FORWARD_SLICE.value
                        )
                    else:
                        # Fix 124c: 调用 op 自身作为值载体
                        self._add_dfg_edge(
                            return_value_vid, caller_vid, DfgType.FORWARD_SLICE.value
                        )

    # -- 分析步骤 3b：Fluent API / Builder 模式 DFG 回传 -------------------------

    def _receiver_declared_java_type(self, call_vid: int, name: str) -> str:
        """Fix 133d: resolve the DECLARED java_type of a receiver name.

        The dfg receiver in-edge source is a reaching-definition USE node,
        which carries no java_type — the declared type lives on the
        declaration/parameter node. Walk the call's scope chain (own/ast
        parents up to function/file) and return the first same-named
        identifier/parameter/assign-lhs declared type. "" when unresolvable
        (PHP/JS graphs have no java_type at all — guard stays inert there).
        """
        if not name:
            return ""
        graph = self.graph
        if graph is None:
            return ""
        if call_vid in self._java_receivers or call_vid in self._java_fields:
            from utils.igraph_compat import _vattr
            return str(_vattr(graph.vs[call_vid], "java_receiver_type", "") or "").split("<")[0].strip()
        memo = getattr(self, "_recv_jt_memo", None)
        if memo is None:
            memo = self._recv_jt_memo = {}

        def _jt_of(vid: int) -> str:
            try:
                return str(graph.vs[vid]["java_type"] or "").split("<")[0].strip()
            except Exception:
                return ""

        # scope chain: own/ast parents of the call, bounded depth
        scopes = []
        cur = call_vid
        for _ in range(8):
            parent = None
            for eid in graph.incident(cur, mode="in"):
                e = graph.es[eid]
                if self._elabel[e.index] in (EdgeLabel.OWN.value, EdgeLabel.AST.value):
                    parent = e.source
                    break
            if parent is None or parent in scopes:
                break
            scopes.append(parent)
            cur = parent
            if self._vlabel[parent] in (NodeLabel.FUNCTION.value, NodeLabel.FILE.value):
                break
        for scope_vid in scopes:
            key = (scope_vid, name)
            if key in memo:
                return memo[key]
            for eid in graph.incident(scope_vid, mode="out"):
                e = self.graph.es[eid]
                if self._elabel[e.index] not in (EdgeLabel.OWN.value, EdgeLabel.AST.value):
                    continue
                child = e.target
                if self._vname[child] == name and self._vlabel[child] in (
                        NodeLabel.PARAMETER.value, NodeLabel.IDENTIFIER.value):
                    jt = _jt_of(child)
                    if jt:
                        memo[key] = jt
                        return jt
                # assign lhs: `Type x = ...` declarations
                if (self._vlabel[child] == NodeLabel.OPERATOR.value
                        and self._vtype[child] == OperatorType.ASSIGN.value):
                    for lhs_vid in self._get_ast_children(child, role=AstRole.LHS.value):
                        if self._vname[lhs_vid] == name:
                            jt = _jt_of(lhs_vid)
                            if jt:
                                memo[key] = jt
                                return jt
            memo[key] = ""
        return ""

    def _analyze_fluent_api_returns(self) -> None:
        """#3b: Fluent API — method_call 返回值回传到 receiver 对象。

        对于 mutable builder 模式（如 StringBuilder.append、StringBuilder.insert），
        method_call 会修改 receiver 对象并返回 this。数据流应从 call 回传到 receiver，
        使得后续对同一 receiver 的调用能追踪到之前传入的数据。

        规则：
        - 遍历所有 method_call/static_call operator
        - 如果已有 DFG 入边来自某个 receiver identifier/variable
        - 且该 receiver 在同一作用域内多次作为相同或不同方法的 receiver
        - 则创建 dfg(call → receiver) 边，表示 call 的返回值回到 receiver

        例: cart.append("..." + field1 + "...")
            图上: field1 → dfg → cart.append → dfg → cart
            效果: cart.toString() → dfg → output() 时，可回溯到 field1
        """
        call_types = {
            OperatorType.METHOD_CALL.value,
            OperatorType.STATIC_CALL.value,
        }

        for v in self.graph.vs:
            if self._vlabel[v.index] != NodeLabel.OPERATOR.value:
                continue
            if self._vtype[v.index] not in call_types:
                continue

            vid = v.index

            # 找到流入此 call 的 DFG receiver 来源
            receiver_vid = None
            for eid in self.graph.incident(vid, mode="in"):
                e = self.graph.es[eid]
                if self._elabel[e.index] != EdgeLabel.DFG.value:
                    continue
                src = self.graph.vs[e.source]
                src_label = self._vlabel[src.index]
                if src_label in (
                    NodeLabel.IDENTIFIER.value,
                    NodeLabel.PARAMETER.value,
                ):
                    # 确认此来源确实是 receiver（同名检查）
                    src_name = self._vname[src.index]
                    op_name = self._vname[v.index]
                    # receiver name 是 op_name 的第一段（如 "cart" in "cart.append"）
                    dot_pos = op_name.find(".")
                    if dot_pos > 0:
                        receiver_name = op_name[:dot_pos]
                        if src_name == receiver_name:
                            receiver_vid = src.index
                            break

            if receiver_vid is None:
                continue

            # 跳过 static field receiver（如 Logger LOGGER）。
            # static field 是类级成员，不参与 fluent API 链。
            # 例: LOGGER.debug(x) — LOGGER 是 static final field，
            #    debug() 是 void 方法，不存在返回值回传语义。
            receiver_type = self._vtype[receiver_vid]
            if receiver_type == 'field':
                continue

            # Fix 133d (CVE-2026-123551): java immutable-typed receivers can
            # never be mutated by their methods — the fluent back-edge
            # (call → receiver) models builder-returns-this mutation and is
            # unsound for them. Live case: `String newUrl = url; ...
            # newUrl.substring(i)` back-flowed the call return into the
            # reaching-def use node, so every later read of newUrl traced
            # into the call ('unresolved substring' killed the URL(newUrl)
            # SSRF chain). Resolve the receiver's DECLARED type (the use
            # node itself carries none) from same-name nodes in the call's
            # scope chain.
            receiver_name = self._vname[receiver_vid]
            _jt133d = self._receiver_declared_java_type(vid, receiver_name)
            if _jt133d in _JAVA_IMMUTABLE_RECEIVER_TYPES:
                continue

            # 检查此 receiver 是否在同作用域内有其他 method_call（多次使用）
            receiver_name = self._vname[receiver_vid]
            other_calls = 0
            for eid2 in self.graph.incident(receiver_vid, mode="out"):
                e2 = self.graph.es[eid2]
                if self._elabel[e2.index] == EdgeLabel.DFG.value:
                    tgt = self.graph.vs[e2.target]
                    if (tgt.index != vid
                            and self._vlabel[tgt.index] == NodeLabel.OPERATOR.value
                            and self._vtype[tgt.index] in call_types):
                        other_calls += 1

            # 只有当 receiver 被多次使用时才回传（避免对单次调用过度传播）
            if other_calls == 0:
                continue

            # 检查是否已有此 DFG 边（避免重复）
            if (vid, receiver_vid) in self._dfg_edges:
                continue

            # 跳过已知的 mutator 方法名 — 这些方法修改对象但不返回 this，
            # 不应创建 fluent API 回传边。
            # 例: trackingCode.set("field", value) — set() 是 void mutator，
            # 不会返回 trackingCode 对象用于链式调用。
            # 创建回传边会导致 field-insensitivity FP：
            # set(field_A, user_input) 的 DFG 回传到 trackingCode，
            # 使 getString(field_B) 的返回值被误判为受污染。
            _MUTATOR_NAMES = frozenset({
                "set", "put", "remove", "clear", "delete",
                "addCookie", "setHeader", "setAttribute",
            })
            callee_short = self._vname[vid]
            dot = callee_short.rfind(".")
            if dot >= 0:
                method_short = callee_short[dot + 1:]
            else:
                method_short = callee_short
            if method_short in _MUTATOR_NAMES:
                continue

            # Skip getter methods (getXxx, isXxx, hasXxx) — these return
            # a property value (String, int, etc.), NOT the receiver object.
            # Creating a call→receiver back-edge for getters causes the
            # getter's return value to pollute the receiver, linking
            # unrelated data flows across method boundaries.
            if (method_short.startswith("get")
                    or method_short.startswith("is")
                    or method_short.startswith("has")):
                continue

            # 创建 call → receiver 的 DFG 回传边
            self._add_dfg_edge(vid, receiver_vid, DfgType.FORWARD_SLICE.value)

    # -- 分析步骤 4：同名变量链接 ---------------------------------------------

    # -- Fix 123 (CVE-2026-111217): config path 桥 -----------------------------

    def _const_prefix_of(self, expr_vid: int) -> tuple[str, bool]:
        """表达式头部的字面量前缀，返回 (前缀文本, 是否纯字面量)。

        - const 节点：剥离 PHP 引号后整体返回；
        - ``.`` 拼接（含 "a/b/{$x}" 规范化产物）：沿 AST 取头部字面量，
          遇到非字面量即停（其后动态部分不属于前缀）；纯字面量标志
          沿右链传播，用于区分「整串字面量」与「字面量前缀」。
        """
        vlabel = self._vlabel[expr_vid]
        vname = self._vname[expr_vid] or ""
        if vlabel == NodeLabel.CONST.value:
            if len(vname) >= 2 and vname[0] in ("'", '"') and vname[-1] == vname[0]:
                vname = vname[1:-1]
            return vname, True
        if vlabel == NodeLabel.OPERATOR.value and vname == ".":
            left = self._ast_role_from.get((expr_vid, "left"), [])
            right = self._ast_role_from.get((expr_vid, "right"), [])
            if not left:
                return "", False
            ltext, _ = self._const_prefix_of(left[0])
            if not right:
                return ltext, True
            rtext, rpure = self._const_prefix_of(right[0])
            return ltext + rtext, rpure
        return "", False

    @staticmethod
    def _path_components(prefix: str) -> list[str]:
        return [c for c in prefix.split("/") if c]

    @staticmethod
    def _path_compatible(store_comps: list[str], load_comps: list[str]) -> bool:
        """按 '/' 组件判前缀兼容（任一侧为前缀即兼容）。

        空组件 = 整树读写（config_set_path('', $arr) 全量替换 /
        config_get_path('')），与任意路径兼容。
        """
        if not store_comps or not load_comps:
            return True
        n = min(len(store_comps), len(load_comps))
        return store_comps[:n] == load_comps[:n]

    def _analyze_php_globals_array(self) -> None:
        """Fix 141a (CVE-2026-111216): PHP ``$GLOBALS['k']`` cross-function unification.

        ``$GLOBALS['k']`` is the process-global variable — writable and
        readable from ANY function without a ``global`` declaration.  The
        graph represents each access as a function-local ``$GLOBALS``
        identifier with a ``member`` edge to the key node (assignments
        additionally create a flattened ``$GLOBALS[k]`` operator as the LHS
        marker), so a value stored by one function never reaches readers in
        other functions.

        GT break (task6957 graph forensics): refresh_gateways() writes
        ``$GLOBALS['GatewaysCache'] = return_gateways_array(...)`` and
        get_gateways() reads ``$gateways = $GLOBALS['GatewaysCache']`` —
        the two bare ``$GLOBALS`` identifiers (523/552) had no connecting
        edge, killing the gateway-Monitor-IP taint chain before
        setup_gateways_monitor() -> start_dpinger() -> mwexec() -> exec().

        This pass links, per literal key K, def sites (``$GLOBALS`` node
        with a member-K child AND an incoming dfg edge — the assigned
        value) to use sites (``$GLOBALS`` node with a member-K child and an
        outgoing dfg edge, in a different enclosing scope than the def)
        with dfg(superglobal) edges.  Buckets are keyed by member name, so
        unrelated ``$GLOBALS`` keys never connect.

        Scope discipline (FP containment):
        - Cross-scope pairs only: same-scope ``$GLOBALS`` accesses are
          already linked by the same-name machinery (_analyze_same_variables).
        - Def side requires an incoming dfg edge (a concrete assigned
          value), use side requires an outgoing dfg edge (a consumed
          value) — no speculative fan-out.
        """
        if (self._language or "").lower() != "php":
            return

        def _scope_of(vid: int):
            """Nearest function/file ancestor along own/ast edges."""
            cur, seen = vid, {vid}
            for _ in range(32):
                nxt = None
                for lbl in ("own", "ast"):
                    parents = self._edges_to(cur, lbl)
                    if parents:
                        nxt = parents[0]
                        break
                if nxt is None or nxt in seen:
                    return None
                seen.add(nxt)
                cur = nxt
                if self._vlabel[cur] in (NodeLabel.FUNCTION.value,
                                         NodeLabel.FILE.value):
                    return cur
            return None

        def _literal_key(name: str) -> str:
            """'GatewaysCache' / "'GatewaysCache'" → GatewaysCache; else ''."""
            if not name:
                return ""
            k = name.strip("'\"")
            if not k or k.startswith("$"):
                return ""
            return k

        # Bucket $GLOBALS access nodes by literal member key.
        ident_label = NodeLabel.IDENTIFIER.value
        op_label = NodeLabel.OPERATOR.value
        buckets: dict[str, list[int]] = {}
        for v in self.graph.vs:
            if self._vlabel[v.index] == ident_label and v["name"] == "$GLOBALS":
                for child in self._edges_from(v.index, "member"):
                    k = _literal_key(self._vname[child])
                    if k:
                        buckets.setdefault(k, []).append(v.index)
            elif self._vlabel[v.index] == op_label and (v["name"] or "").startswith("$GLOBALS["):
                inner = v["name"][len("$GLOBALS["):-1]
                k = _literal_key(inner)
                if k:
                    buckets.setdefault(k, []).append(v.index)

        added = 0
        for key, vids in buckets.items():
            if len(vids) < 2:
                continue
            scope_of: dict[int, object] = {vid: _scope_of(vid) for vid in vids}
            has_dfg_in = {
                vid: self._has_edge_to(vid, "dfg") for vid in vids
            }
            has_dfg_out = {
                vid: self._has_edge_from(vid, "dfg") for vid in vids
            }
            # Snapshot defs BEFORE adding edges so this pass's own edges
            # cannot manufacture new defs.
            defs = [vid for vid in vids if has_dfg_in[vid]]
            uses = [vid for vid in vids if has_dfg_out[vid]]
            for d in defs:
                for u in uses:
                    if d == u or scope_of[d] is None or scope_of[u] is None:
                        continue
                    if scope_of[d] == scope_of[u]:
                        continue  # same scope — same-name machinery owns it
                    self._add_dfg_edge(d, u, DfgType.SUPERGLOBAL.value)
                    added += 1
        if added:
            logger.debug(
                "[DFG] Fix141a $GLOBALS[k] cross-function links: %d edges",
                added,
            )

    def _analyze_php_superglobal_session(self) -> None:
        """Fix 162a (CVE-2026-62643): PHP ``$_SESSION['K']`` store→load bridge.

        ``$_SESSION`` is the process-global session store: a value stored
        by one handler (Roundcube washtml_link_callback:
        ``$_SESSION['modcssurls'][$tempurl] = $attrib['href']``) is read
        back by another handler (modcss.php:
        ``$realurl = $_SESSION['modcssurls'][$url]``).  The graph keeps
        per-site ``$_SESSION`` identifier nodes with a ``member`` chain
        (container → literal outer key K → dynamic inner key); the
        array-write machinery flows the stored value INTO the K node at
        the write site (value dfg → ``modcssurls`` member node), and the
        reader's K node flows OUT into the consuming assignment.  Missing
        is the cross-scope link between the two K nodes.

        This pass links, per literal outer key K, write sites (bucket node
        with an incoming dfg edge) to read sites (bucket node with an
        outgoing dfg edge) in a DIFFERENT enclosing scope, with
        dfg(superglobal) edges — the Fix 141a ``$GLOBALS['k']`` doctrine.
        Buckets hold BOTH attachment points so single- and double-subscript
        writes both bridge:
        - the K member-identifier node (double-subscript writes: the value
          dfg lands on the outer key node);
        - the ``$_SESSION`` container identifier node itself, when it has a
          member child K (single-subscript writes: the value dfg may land
          on the container node).

        Scope discipline (FP containment): cross-scope pairs only
        (same-scope accesses belong to the same-name machinery); def
        requires a concrete incoming dfg edge (a stored value), use
        requires an outgoing dfg edge (a consumed value) — no speculative
        fan-out; buckets are keyed by LITERAL outer member name so
        unrelated ``$_SESSION`` keys and fully dynamic ``$_SESSION[$k]``
        accesses never connect.
        """
        if (self._language or "").lower() != "php":
            return

        def _scope_of(vid: int):
            """Nearest function/file ancestor along own/ast edges."""
            cur, seen = vid, {vid}
            for _ in range(32):
                nxt = None
                for lbl in ("own", "ast"):
                    parents = self._edges_to(cur, lbl)
                    if parents:
                        nxt = parents[0]
                        break
                if nxt is None or nxt in seen:
                    return None
                seen.add(nxt)
                cur = nxt
                if self._vlabel[cur] in (NodeLabel.FUNCTION.value,
                                         NodeLabel.FILE.value):
                    return cur
            return None

        def _literal_key(name: str) -> str:
            """'modcssurls' / \"'modcssurls'\" → modcssurls; else ''."""
            if not name:
                return ""
            k = name.strip("'\"")
            if not k or k.startswith("$"):
                return ""
            return k

        ident_label = NodeLabel.IDENTIFIER.value
        buckets: dict[str, list[int]] = {}
        for v in self.graph.vs:
            if self._vlabel[v.index] == ident_label and v["name"] == "$_SESSION":
                member_keys = [
                    _literal_key(self._vname[child])
                    for child in self._edges_from(v.index, "member")
                ]
                for k in member_keys:
                    if k:
                        # the K member node …
                        for child in self._edges_from(v.index, "member"):
                            if _literal_key(self._vname[child]) == k:
                                buckets.setdefault(k, []).append(child)
                        # … and the container node itself (single-subscript
                        # writes may attach the value dfg here)
                        buckets.setdefault(k, []).append(v.index)
        # dedupe bucket lists (a container with two same-K member children)
        for k in list(buckets):
            buckets[k] = list(dict.fromkeys(buckets[k]))

        added = 0
        for key, vids in buckets.items():
            if len(vids) < 2:
                continue
            scope_of = {vid: _scope_of(vid) for vid in vids}
            has_dfg_in = {
                vid: self._has_edge_to(vid, "dfg") for vid in vids
            }
            has_dfg_out = {
                vid: self._has_edge_from(vid, "dfg") for vid in vids
            }
            # Snapshot defs BEFORE adding edges so this pass's own edges
            # cannot manufacture new defs.
            defs = [vid for vid in vids if has_dfg_in[vid]]
            uses = [vid for vid in vids if has_dfg_out[vid]]
            for d in defs:
                for u in uses:
                    if d == u or scope_of[d] is None or scope_of[u] is None:
                        continue
                    if scope_of[d] == scope_of[u]:
                        continue  # same scope — same-name machinery owns it
                    self._add_dfg_edge(d, u, DfgType.SUPERGLOBAL.value)
                    added += 1
        if added:
            logger.debug(
                "[DFG] Fix162a $_SESSION[K] cross-scope links: %d edges",
                added,
            )

    def _analyze_php_dom_loader_mutators(self) -> None:
        """Fix 162c (CVE-2026-62643): PHP DOM loader receiver-mutator edge.

        ``$doc = new \\DOMDocument(); $doc->loadHTML($html)`` — the loader
        parses its argument INTO the receiver object; every later read
        from the document (getElementsByTagName → attributes → nodeValue)
        yields content derived from that argument.  DFG had no
        arg→receiver edge, so a DOM-parse helper whose only input flows
        through the loader (roundcube html::parse_attrib_string) traced
        its return back to the ``new \\DOMDocument`` ctor alone —
        function_summary classified it ``safe``, the scanner's safe-cut
        deleted its arg edges, and every taint chain crossing a DOM
        parse died at the call site (GT: washtml mail attributes →
        $_SESSION['modcssurls'] → modcss.php Guzzle fetch, CVE-2026-62643).

        Mutator set is tight and DOM-loader-specific: loadHTML / loadXML /
        loadHTMLFile / loadXMLFile.  Edge: arg0 → the receiver identifier
        node (the member-edge parent of the callee identifier child), so
        the object's subsequent same-variable reads carry the arg's
        taint.  No return edges are invented and no callees are resolved —
        the arg→object mutation semantics hold for any loader-shaped
        method call; a bare global ``loadHTML(...)`` (no receiver) is
        skipped.
        """
        if (self._language or "").lower() != "php":
            return
        op_label = NodeLabel.OPERATOR.value
        ident_label = NodeLabel.IDENTIFIER.value
        mutators = {"loadHTML", "loadXML", "loadHTMLFile", "loadXMLFile"}
        added = 0
        for v in self.graph.vs:
            if self._vlabel[v.index] != op_label:
                continue
            if self._vtype[v.index] not in _CALL_TYPES_DFG:
                continue
            if (self._vname[v.index] or "") not in mutators:
                continue
            # receiver identifier = member-edge parent of the callee
            # identifier child
            recv_vid = None
            callee_children = [
                t for t in self._edges_from(v.index, "ast")
                if self._vlabel[t] == ident_label
                and (self._vname[t] or "") in mutators
            ]
            for cvid in callee_children:
                for parent in self._edges_to(cvid, "member"):
                    if self._vlabel[parent] == ident_label:
                        recv_vid = parent
                        break
                if recv_vid is not None:
                    break
            if recv_vid is None:
                continue
            args = self._get_ast_children_by_arg_index(v.index)
            arg0 = args.get(0)
            if arg0 is None or arg0 == recv_vid:
                continue
            self._add_dfg_edge(arg0, recv_vid, DfgType.FORWARD_SLICE.value)
            added += 1
            # Fix 162c2: the mutation is state on the OBJECT, visible on
            # every LATER read of the same variable — the use-site
            # receiver node itself has no forward fan-out (def-use only
            # links DEF→USES), so tainting just the load-site receiver
            # left the next read (``$document->getElementsByTagName``)
            # tied to the bare ``new \DOMDocument`` ctor.  Connect arg0
            # to every same-name identifier in the same enclosing scope
            # at a later line: tight gate (literal loader name + scope +
            # forward line order), and the def-use edge from the ctor
            # still provides the pre-mutation provenance for reads.
            recv_name = self._vname[recv_vid]
            if not recv_name:
                continue

            def _scope_of(start_vid: int):
                cur, seen = start_vid, {start_vid}
                for _ in range(32):
                    nxt = None
                    for lbl in ("own", "ast"):
                        parents = self._edges_to(cur, lbl)
                        if parents:
                            nxt = parents[0]
                            break
                    if nxt is None:
                        # a RECEIVER identifier (``$doc->loadHTML``) has no
                        # ast/own parent of its own: its structural parent
                        # is implicit through the member chain
                        # (identifier -> callee-name -> op).
                        outs = self._edges_from(cur, "member")
                        if outs:
                            nxt = outs[0]
                    if nxt is None or nxt in seen:
                        return None
                    seen.add(nxt)
                    cur = nxt
                    if self._vlabel[cur] in (NodeLabel.FUNCTION.value,
                                             NodeLabel.FILE.value):
                        return cur
                return None

            call_scope = _scope_of(v.index)
            if call_scope is None:
                continue
            mut_line = self._vlineno[v.index] or self._vlineno[recv_vid] or 0
            for cand_vid in self._name_label_idx.get(
                    (recv_name, ident_label), []):
                if cand_vid == recv_vid or cand_vid == arg0:
                    continue
                if self._vlineno[cand_vid] <= mut_line:
                    continue
                if _scope_of(cand_vid) != call_scope:
                    continue
                self._add_dfg_edge(arg0, cand_vid, DfgType.FORWARD_SLICE.value)
                added += 1
        if added:
            logger.debug(
                "[DFG] Fix162c DOM loader arg→receiver edges: %d",
                added,
            )

    def _analyze_config_path_bridge(self) -> None:
        """Fix 123 (CVE-2026-111217): pfSense config path store→load 桥。

        ``config_set_path('a/b/c', $v)`` 把 $v 写入全局配置树；
        ``config_get_path('a/b')`` 读回该子树。值经 array_set_path/
        array_get_path 的 explode 动态递归传递，静态 DFG 无法解析
        （实扫 task6615 断点取证：store 值实参已 dfg 入 $value 形参、
        load 调用点→赋值变量的返回链完好，唯一缺口是两者之间的
        语义桥）。在调用点层面建模：当两侧首参的字面量路径按组件
        互为前缀时，store 值实参 → load 调用节点加 forward_slice
        dfg 边。仅 php；函数名是 pfSense config.lib.inc 专有，其他
        项目不定义这两个名字，零影响。
        """
        if self._language != "php":
            return
        op_label = NodeLabel.OPERATOR.value
        stores: list[tuple[list[str], int]] = []
        loads: list[tuple[list[str], int]] = []
        for vid in self._name_label_idx.get((_CONFIG_PATH_STORE, op_label), []):
            if self._vtype[vid] not in _CALL_TYPES_DFG:
                continue
            args = self._get_ast_children_by_arg_index(vid)
            path_vid = args.get(0)
            value_vid = args.get(1)
            if path_vid is None or value_vid is None:
                continue
            prefix, _ = self._const_prefix_of(path_vid)
            stores.append((self._path_components(prefix), value_vid))
        for vid in self._name_label_idx.get((_CONFIG_PATH_LOAD, op_label), []):
            if self._vtype[vid] not in _CALL_TYPES_DFG:
                continue
            args = self._get_ast_children_by_arg_index(vid)
            path_vid = args.get(0)
            if path_vid is None:
                continue
            prefix, _ = self._const_prefix_of(path_vid)
            loads.append((self._path_components(prefix), vid))
        if not stores or not loads:
            return
        load_comps_of: dict[int, list[str]] = {}
        buckets: dict[str, list[int]] = {}
        wildcard: list[int] = []
        for comps, vid in loads:
            load_comps_of[vid] = comps
            if comps:
                buckets.setdefault(comps[0], []).append(vid)
            else:
                wildcard.append(vid)
        all_loads = list(load_comps_of)
        added = 0
        for store_comps, value_vid in stores:
            if not store_comps:
                cand = all_loads
            else:
                cand = buckets.get(store_comps[0], []) + wildcard
            for load_vid in cand:
                if self._path_compatible(store_comps, load_comps_of[load_vid]):
                    self._add_dfg_edge(value_vid, load_vid, DfgType.FORWARD_SLICE.value)
                    # Fix 127 (CVE-2026-111217): mark the store-side value
                    # node — the ONLY legitimate crossing point for param
                    # back-walk in _bridge_source_bfs (write-side provenance
                    # of a persistent store; see Fix 127 notes there).
                    self.graph.vs[value_vid]["cfg_store"] = 1
                    added += 1
        if added:
            logger.debug(
                "[DFG] Fix123 config-path bridge: %d edges (%d stores, %d loads)",
                added, len(stores), len(loads),
            )

    def _analyze_foreach_flows(self) -> None:
        """Fix 21c: foreach (expr as $k => $v) — connect the iterated array
        to its key/val variables.

        For every branch(type='foreach'):
          dfg(condition_node -> keyvar)   keys of a user-supplied array are
                                          attacker-controlled strings too
          dfg(condition_node -> valvar)   element values carry the array's
                                          taint (this is what killed
                                          `foreach ($arr as $v) echo $v;`
                                          traces — $v used to be an island)

        The sanitizer case needs no special handling here: if the array
        came from a safe re-assignment ($d = array_map(hsc(...), $d)),
        the valvar's dfg source IS that re-assigned identifier, whose
        taint_type='safe' stops the BFS in the analyzer (Fix 21b-2
        repaired_result semantics report code=2).
        """
        for v in self.graph.vs:
            if self._vlabel[v.index] != NodeLabel.BRANCH.value:
                continue
            # Fix 94 (CVE-2026-29080): python `for` loops carry the same
            # element-flow semantics as PHP foreach — the iterable (rhs)
            # feeds every loop-target variable (lhs).  Scoped to python:
            # Java classic C-style `for` also uses type 'for' but has no
            # lhs/rhs roles in that shape, and java enhanced-for already
            # emits 'foreach' (Fix 79 rhs fallback).
            _is_py_for = (self._language == "python"
                          and self._vtype[v.index] == "for")
            if self._vtype[v.index] != "foreach" and not _is_py_for:
                continue

            cond_vids = self._get_ast_children(v.index, role="condition")
            if not cond_vids:
                # Fix 79 (CVE-2026-32613): Java enhanced-for emits the
                # iterable under the generic RHS role (and the loop var
                # under LHS) — same element-flow semantics as PHP's
                # condition/keyvar/valvar triple.
                cond_vids = self._get_ast_children(v.index, role="rhs")
            if not cond_vids:
                continue
            cond_vid = cond_vids[0]

            var_vids: list[int] = []
            for role in ("keyvar", "valvar", "lhs"):
                var_vids.extend(self._get_ast_children(v.index, role=role))
                for var_vid in var_vids:
                    if var_vid == cond_vid:
                        continue
                    # 跳过数组自身（taint 沿 dfg 已有边可达时无需自环式补边）
                    self._add_dfg_edge(cond_vid, var_vid, DfgType.SAME.value)

    def _analyze_self_field_flows(self) -> None:
        """Fix 96b (CVE-2026-29080): same-NAME self-field write→read flow.

        ``_analyze_member_access_flows`` (#0c) deliberately skips
        receiver→property DFG edges for self/this — the whole-OBJECT flow
        it would create is field-insensitive and produced the aiohttp
        self._pattern / self._host FP.  But that skip also severed the
        legitimate pattern where a field is WRITTEN in one method and
        READ in another:

            def __init__(self, filters):
                self._filters = translate(filters)   # write
            def create_query(self):
                for group in self._filters:          # read — taint island

        This pass restores that flow WITHOUT the field-insensitivity:
        it only connects a property node that is an assign TARGET
        (ast role=lhs, i.e. a WRITE site) to same-NAME property nodes
        (READ sites) under the SAME enclosing class.  Different field
        names never connect, and identical names in different classes
        never connect — the aiohttp FP shape (two fields of one object)
        is unreachable by construction.

        php is explicitly included for CVE-2026-124444 (OpenEMR/Phreeze):
        the ORM writes a container property in one method
        (``$this->DataAdapters[$key] = new DataAdapter(...)`` in the
        ctor) and reads it in another (``$this->DataAdapters[$key]`` in
        SelectAdapter) — the receiver-type walk and the taint BFS both
        dead-ended at the read.  PHP member reads hang off their base via
        ``member`` edges exactly like python's, so the same write→read
        rule applies; $this is the only self form.
        """
        if self._language not in ("python", "php"):
            return
        graph = self.graph
        if graph is None:
            return
        self_names = {"self", "this", "$this"}

        def _class_scope(vid: int):
            # Property nodes have no own-parent (they attach via ast
            # role edges to their assign/expr owner); climb BOTH own
            # and ast in-edges until the nearest class node.
            cur = vid
            seen = {vid}
            while cur is not None:
                if self._vlabel[cur] == NodeLabel.CLASS.value:
                    return cur
                nxt = None
                for lbl in (EdgeLabel.OWN.value, EdgeLabel.AST.value):
                    parents = self._edges_to(cur, lbl)
                    if parents:
                        nxt = parents[0]
                        break
                if nxt is None or nxt in seen:
                    return None
                seen.add(nxt)
                cur = nxt
            return None

        writes: dict[str, list[tuple[int, int]]] = {}
        reads: dict[str, list[tuple[int, int]]] = {}
        for (elabel, src_vid), tgt_vids in self._edge_src_idx.items():
            if elabel != EdgeLabel.MEMBER.value:
                continue
            if self._vname[src_vid] not in self_names:
                continue
            for tgt_vid in tgt_vids:
                if self._vlabel[tgt_vid] != NodeLabel.IDENTIFIER.value:
                    continue
                fname = self._vname[tgt_vid]
                if not fname:
                    continue
                # Fix 157f (perf): the original es.select(_target=tgt_vid,
                # label="ast") is O(E) per property node — fine for the
                # python corpora this pass was built on, a bomb on
                # osticket-scale PHP graphs (60k+ property nodes).  Use
                # incident() (O(degree)) and filter label/role inline.
                is_write = False
                for eid in graph.incident(tgt_vid, mode="in"):
                    _e = graph.es[eid]
                    if _e["label"] == "ast" and \
                            _e.attributes().get("role") == AstRole.LHS.value:
                        is_write = True
                        break
                bucket = writes if is_write else reads
                bucket.setdefault(fname, []).append(
                    (_class_scope(tgt_vid), tgt_vid))

        for fname, wlist in writes.items():
            rlist = reads.get(fname)
            if not rlist:
                continue
            for w_cls, w_vid in wlist:
                if w_cls is None:
                    continue
                for r_cls, r_vid in rlist:
                    if r_vid == w_vid or r_cls != w_cls:
                        continue
                    self._add_dfg_edge(
                        w_vid, r_vid, DfgType.FORWARD_SLICE.value)

    def _analyze_php_promoted_param_writes(self) -> None:
        """Fix 157e (CVE-2026-124444): PHP 8 promoted ctor param implicit
        property write.

        ``function __construct(&$preezer, protected $_objectclass,
        private $_sql, ...)`` implicitly does ``$this->_sql = $_sql``.
        lphply records the promotion modifier (Fix 157c) on the
        FormalParameter, the normalizer stores it as the vertex attr
        ``promoted`` (Fix 157d) — but the body has no explicit assignment,
        so the parameter never connected to the property READ sites and
        the constructor-argument taint died before every ``$this->_sql``
        use (Phreeze DataSet: the SQL string handed to ``new DataSet()``
        never reached ``$this->_phreezer->DataAdapter->Select($this->_sql)``).

        Rule (guarded against plain same-name ctor params): a promoted
        parameter P of class C's ``__construct`` connects to every
        same-name property READ node of C ONLY when no explicit
        ``$this-><name> = ...`` write exists anywhere in C — the
        never-written property's only possible producer is the implicit
        promotion write.  Classes that do assign the property keep their
        normal write→read semantics untouched.
        """
        if self._language != "php":
            return
        graph = self.graph
        if graph is None:
            return

        def _class_scope(vid: int):
            cur = vid
            seen = {vid}
            while cur is not None:
                if self._vlabel[cur] == NodeLabel.CLASS.value:
                    return cur
                nxt = None
                for lbl in (EdgeLabel.OWN.value, EdgeLabel.AST.value):
                    parents = self._edges_to(cur, lbl)
                    if parents:
                        nxt = parents[0]
                        break
                if nxt is None or nxt in seen:
                    return None
                seen.add(nxt)
                cur = nxt
            return None

        # bucket every $this-membered property node by (class, name)
        writes: dict[tuple[int, str], int] = {}
        reads: dict[tuple[int, str], list[int]] = {}
        for v in graph.vs:
            if self._vlabel[v.index] != NodeLabel.IDENTIFIER.value:
                continue
            if self._vtype[v.index] != "property":
                continue
            fname = self._vname[v.index]
            if not fname:
                continue
            bases = self._edges_to(v.index, EdgeLabel.MEMBER.value)
            if not bases or self._vname[bases[0]] != "$this":
                continue
            cls = _class_scope(v.index)
            if cls is None:
                continue
            key = (cls, fname)
            is_write = False
            for eid in graph.incident(v.index, mode="in"):
                _e = graph.es[eid]
                if _e["label"] == "ast" and \
                        _e.attributes().get("role") == AstRole.LHS.value:
                    is_write = True
                    break
            if is_write:
                writes[key] = v.index
            else:
                reads.setdefault(key, []).append(v.index)

        # ctor params carrying a promotion modifier
        for v in graph.vs:
            if self._vlabel[v.index] != NodeLabel.FUNCTION.value:
                continue
            if self._vname[v.index] != "__construct":
                continue
            cls = None
            for pid in self._edges_to(v.index, EdgeLabel.OWN.value):
                if self._vlabel[pid] == NodeLabel.CLASS.value:
                    cls = pid
                    break
            if cls is None:
                continue
            for ch in self._edges_from(v.index, EdgeLabel.OWN.value):
                if self._vlabel[ch] != NodeLabel.PARAMETER.value:
                    continue
                if not _vattr(graph.vs[ch], "promoted", ""):
                    continue
                prop = (self._vname[ch] or "").lstrip("$")
                if not prop:
                    continue
                key = (cls, prop)
                if key in writes:
                    # explicit assignment wins — promotion is not the
                    # producer, do not manufacture a second source
                    continue
                for r_vid in reads.get(key, ()):
                    self._add_dfg_edge(
                        ch, r_vid, DfgType.FORWARD_SLICE.value)

    def _analyze_php_dynamic_prop_writeback(self) -> None:
        """Fix 157g (CVE-2026-124444): PHP dynamic-name property write
        → base-object weak taint.

        ``$criteria->$prop_normal = RequestUtil::Get($prop)`` (OpenEMR
        OnsiteDocumentController mass-assignment, the CVE-2026-124444
        source) writes a request-controlled value into an UNKNOWN
        property: the write node carries the pseudo-name
        ``Variable('$prop_normal')`` and its dfg in-edges carry the
        tainted value, but nothing leaves it — the whole-object state
        change was invisible to both analysis directions and the taint
        died at the write.

        Doctrine: same container weak-taint as java Map.put (Fix 137b)
        and python append/extend (Fix 96c) — the stored value flows back
        onto the BASE object so any later read of the object (property
        reads, get_object_vars, receiver bindings) can recover it.  Edge
        target = the base variable's reaching definitions (the def hub
        every later use reads from); when the base has no dfg in-edges
        (a parameter or $this) the base node itself is the hub.
        Strictly gated to the dynamic pseudo-name write shape —
        statically-named property writes keep field-sensitive semantics.
        """
        if self._language != "php":
            return
        graph = self.graph
        if graph is None:
            return
        for v in graph.vs:
            if self._vlabel[v.index] != NodeLabel.IDENTIFIER.value:
                continue
            if self._vtype[v.index] != "property":
                continue
            wname = self._vname[v.index] or ""
            if "Variable($" not in wname:
                continue
            w_vid = v.index
            # must be a genuine WRITE (assign lhs), not a dynamic read
            is_write = False
            for eid in graph.incident(w_vid, mode="in"):
                _e = graph.es[eid]
                if _e["label"] == "ast" and \
                        _e.attributes().get("role") == AstRole.LHS.value:
                    is_write = True
                    break
            if not is_write:
                continue
            for base_vid in self._edges_to(w_vid, EdgeLabel.MEMBER.value):
                if self._vlabel[base_vid] != NodeLabel.IDENTIFIER.value:
                    continue
                if self._vtype[base_vid] not in ("variable", "this", "property"):
                    continue
                # $this bases: per-site nodes with no def chain — the
                # callee's $this binding (Fix 157h) is the recovery path,
                # so taint the $this node itself
                defs = [
                    s for s in self._edges_to(base_vid, EdgeLabel.DFG.value)
                    if s != w_vid
                    and self._vlabel[s] in (
                        NodeLabel.IDENTIFIER.value, NodeLabel.PARAMETER.value)
                ]
                for d_vid in (defs or [base_vid]):
                    self._add_dfg_edge(
                        w_vid, d_vid, DfgType.FORWARD_SLICE.value)

    def _analyze_php_receiver_this_binding(self) -> None:
        """Fix 157h (CVE-2026-124444): PHP method-call receiver → callee
        ``$this`` binding.

        PHP methods declare no ``$this`` parameter, so unlike java/python
        there is no param node the receiver can bind to: every
        ``identifier/this`` node in a method body has zero dfg in-edges
        and the backward BFS from anything inside the callee that reads
        object state (``get_object_vars($this)``, Criteria::Prepare's
        WHERE builder) dead-ended at $this — the criteria object's taint
        could never cross the method boundary (CVE-2026-124444:
        ``$criteria->GetWhere()`` receiver taint → ``$this`` →
        get_object_vars → foreach ``$val`` → ``_where`` → SQL sink).

        Edge: for every resolved method call, each dfg receiver node of
        the call op connects to EVERY ``$this`` node inside the callee's
        own subtree.  Backward analysis walks it as "$this state came
        from the receiver object"; forward analysis as "the receiver's
        taint is visible on the callee's $this".  Receiver identification
        = dfg in-edges of the call op that are not ast[arg] children
        (args bind to formal params by _analyze_parameter_passing).
        Bound: only callees with a real body; receiver fan capped at 4
        nodes per call (multi-segment chains only need the last).
        """
        if self._language != "php":
            return
        graph = self.graph
        if graph is None:
            return

        # per-function $this node lists (own subtree, prebuilt)
        func_this: dict[int, list[int]] = {}
        for v in graph.vs:
            if self._vlabel[v.index] != NodeLabel.IDENTIFIER.value:
                continue
            if self._vtype[v.index] != "this":
                continue
            cur = v.index
            seen = {cur}
            fn = None
            while cur is not None:
                if self._vlabel[cur] == NodeLabel.FUNCTION.value:
                    fn = cur
                    break
                nxt = None
                for lbl in (EdgeLabel.OWN.value, EdgeLabel.AST.value):
                    parents = self._edges_to(cur, lbl)
                    if parents:
                        nxt = parents[0]
                        break
                if nxt is None or nxt in seen:
                    break
                seen.add(nxt)
                cur = nxt
            if fn is not None:
                func_this.setdefault(fn, []).append(v.index)

        if not func_this:
            return

        call_types = {
            OperatorType.METHOD_CALL.value,
        }
        for v in graph.vs:
            if self._vlabel[v.index] != NodeLabel.OPERATOR.value:
                continue
            if self._vtype[v.index] not in call_types:
                continue
            vid = v.index
            callees = [
                f for f in self._get_cg_targets(vid)
                if self._vlabel[f] == NodeLabel.FUNCTION.value
                and self._has_function_body(f)
            ]
            if not callees:
                continue
            arg_set = set()
            for eid in graph.incident(vid, mode="in"):
                _e = graph.es[eid]
                if _e["label"] == "ast" and \
                        _e.attributes().get("role") == "arg":
                    arg_set.add(_e.source)
            receivers = [
                s for s in self._edges_to(vid, EdgeLabel.DFG.value)
                if s not in arg_set
                and self._vlabel[s] == NodeLabel.IDENTIFIER.value
            ][:4]
            if not receivers:
                continue
            for f in callees:
                for t_vid in func_this.get(f, ()):
                    for r_vid in receivers:
                        if t_vid == r_vid:
                            continue
                        self._add_dfg_edge(
                            r_vid, t_vid, DfgType.FORWARD_SLICE.value)

    _APPEND_METHODS = frozenset({"append", "extend", "insert"})

    # Fix 142f (CVE-2026-104126): dict/set mutators join the write-back
    # family.  ``host.update({...tainted...})`` stores the argument INTO
    # the receiver dict — identical storage semantics to append/extend
    # (Fix 96c), but 'update' was missing so the whole JumpServer
    # JMSInventory chain died: asset.address/account.secret member reads
    # flow into host.update({'jms_asset': {...}}) (inventory.py:220) and
    # the taint stopped inside the call node, never reaching the `host`
    # dict, never reaching data['all']['hosts'][name] = host.  'add'
    # (set.add) and 'setdefault' store their argument the same way.
    _CONTAINER_MUTATORS = _APPEND_METHODS | frozenset(
        {"update", "add", "setdefault"})

    def _analyze_java_map_writeback(self) -> None:
        """Fix 137b (CVE-2026-83542): java Map-family put/putAll write-back.

        ``map.put(k, tainted)`` / ``map.putAll(taintedMap)`` store the
        argument INTO the receiver map — after the call the container
        carries the argument's taint.  The call returns void/old-value
        and the receiver's DEF node (``map = new HashMap<>()``) has no
        edge to the argument, so the map stayed untainted forever
        (OFBiz: getCombinedMap's putAll(parameterMap) and
        populateBasicContext's context.put("parameters", parameters)).

        Edge added: every ast[arg] child of the mutator call → the
        receiver identifier (resolved from the call's dfg receiver
        in-edge, same technique as _analyze_fluent_api_returns).
        Container-level weak update, matching the python append/extend
        semantics of Fix 96c and the PHP array-item write-back.

        Gates:
        - callee short name ∈ {put, putAll}
        - receiver DECLARED java type ∈ _JAVA_MAP_RECEIVER_TYPES
          (Fix 133d helper; keeps the generic put on user classes
          excluded — field-insensitivity FP precedent)
        """
        for v in self.graph.vs:
            if self._vlabel[v.index] != NodeLabel.OPERATOR.value:
                continue
            # qualified-name instance calls (`combinedMap.putAll(...)`,
            # `context.put(...)`) are typed 'static_call' by the java
            # normalizer; `this.x.y(...)` is 'method_call' — accept the
            # full call family (_CALL_TYPES_DFG precedent).
            if self._vtype[v.index] not in ("static_call", "method_call", "call"):
                continue
            vid = v.index
            name = self._vname[vid] or ""
            dot = name.rfind(".")
            if dot <= 0:
                continue
            if name[dot + 1:] not in _JAVA_MAP_WRITE_METHODS:
                continue
            receiver_name = name[:name.find(".")]
            if not receiver_name:
                continue
            # receiver identifier: dfg in-edge from a same-name
            # identifier/parameter (created by _analyze_method_receiver_flows
            # in the SAME batch — its edges are still pending in
            # self._dfg_edges, so consult both the graph and the pending
            # set, same technique as _analyze_container_writeback).
            receiver_vid = None
            for eid in self.graph.incident(vid, mode="in"):
                e = self.graph.es[eid]
                if self._elabel[e.index] != EdgeLabel.DFG.value:
                    continue
                src = self.graph.vs[e.source]
                if (self._vlabel[src.index] in (NodeLabel.IDENTIFIER.value,
                                                NodeLabel.PARAMETER.value)
                        and (self._vname[src.index] or "") == receiver_name):
                    receiver_vid = src.index
                    break
            if receiver_vid is None:
                for src, tgt, _t in self._dfg_edges:
                    if (tgt == vid and self._vlabel[src] in (NodeLabel.IDENTIFIER.value,
                                                             NodeLabel.PARAMETER.value)
                            and (self._vname[src] or "") == receiver_name):
                        receiver_vid = src
                        break
            if receiver_vid is None:
                continue
            # declared-type gate
            jt = self._receiver_declared_java_type(vid, receiver_name)
            if jt not in _JAVA_MAP_RECEIVER_TYPES:
                continue
            arg_vids = self._get_ast_children(vid, role=AstRole.ARG.value)
            for a in arg_vids:
                if a != receiver_vid:
                    self._add_dfg_edge(a, receiver_vid, DfgType.FORWARD_SLICE.value)

    # Fix 154a (CVE-2026-120201 Jpom): JavaBean/Lombok setter write-back.
    # ``userModel.setPassword(userMd5)`` — the receiver's class is a corpus
    # class whose setter has NO source body (Lombok @Data generates setters
    # at compile time), so the argument's taint died at the call node and
    # the object stayed clean forever (Jpom auth-bypass chain died exactly
    # here).  Storage semantics identical to Map.put (Fix 137b): a setter
    # stores its argument INTO the receiver object — container-level weak
    # update, arg → receiver identifier.
    # Gates:
    # - callee short name matches the JavaBean setter shape ^set[A-Z]\w*$
    # - exactly ONE argument
    # - receiver resolves to a same-name identifier/parameter via the
    #   call's dfg in-edge (same technique as _analyze_java_map_writeback)
    # - receiver's DECLARED java type resolves AND names a corpus class
    #   node (``_nname`` class bucket) — external/library receivers are
    #   excluded (their setters are opaque calls, not bean fields)
    # - that class does NOT define the setter itself: a corpus-defined
    #   setter body owns the field flow natively (param → this.x); the
    #   Lombok-generated setter is exactly the one with no node here.
    _JAVA_BEAN_SETTER_RE = re.compile(r"^set[A-Z]\w*$")

    def _analyze_java_bean_setter_writeback(self) -> None:
        """Fix 154a: bodyless JavaBean setter arg → receiver write-back."""
        for v in self.graph.vs:
            if self._vlabel[v.index] != NodeLabel.OPERATOR.value:
                continue
            if self._vtype[v.index] not in ("static_call", "method_call", "call"):
                continue
            vid = v.index
            name = self._vname[vid] or ""
            dot = name.rfind(".")
            if dot <= 0:
                continue
            method = name[dot + 1:]
            if not self._JAVA_BEAN_SETTER_RE.match(method):
                continue
            arg_vids = self._get_ast_children(vid, role=AstRole.ARG.value)
            if len(arg_vids) != 1:
                continue
            receiver_name = name[:name.find(".")]
            if not receiver_name:
                continue
            # receiver identifier: dfg in-edge from a same-name
            # identifier/parameter (pending edges included, same technique
            # as _analyze_java_map_writeback).
            receiver_vid = None
            for eid in self.graph.incident(vid, mode="in"):
                e = self.graph.es[eid]
                if self._elabel[e.index] != EdgeLabel.DFG.value:
                    continue
                src = self.graph.vs[e.source]
                if (self._vlabel[src.index] in (NodeLabel.IDENTIFIER.value,
                                                NodeLabel.PARAMETER.value)
                        and (self._vname[src.index] or "") == receiver_name):
                    receiver_vid = src.index
                    break
            if receiver_vid is None:
                for src, tgt, _t in self._dfg_edges:
                    if (tgt == vid and self._vlabel[src] in (NodeLabel.IDENTIFIER.value,
                                                             NodeLabel.PARAMETER.value)
                            and (self._vname[src] or "") == receiver_name):
                        receiver_vid = src
                        break
            if receiver_vid is None or receiver_vid == arg_vids[0]:
                continue
            # declared-type gate + corpus class node (lazy class-name index —
            # the _nname bucket lives on GraphAnalyzer, not on this builder)
            jt = self._receiver_declared_java_type(vid, receiver_name)
            if not jt:
                continue
            cls_idx = getattr(self, "_java_cls_idx", None)
            if cls_idx is None:
                cls_idx = self._java_cls_idx = {}
                for cv in self.graph.vs:
                    if self._vlabel[cv.index] == NodeLabel.CLASS.value:
                        _cn = self._vname[cv.index] or ""
                        if _cn:
                            cls_idx.setdefault(_cn, []).append(cv.index)
            cls_vids = cls_idx.get(jt, [])
            if not cls_vids:
                continue  # not a corpus-defined class — external receiver
            # the corpus class must NOT define this setter itself
            setter_defined = False
            for cv in cls_vids:
                for eid in self.graph.incident(cv, mode="out"):
                    e = self.graph.es[eid]
                    if self._elabel[e.index] != EdgeLabel.OWN.value:
                        continue
                    child = e.target
                    if (self._vlabel[child] == NodeLabel.FUNCTION.value
                            and (self._vname[child] or "") == method):
                        setter_defined = True
                        break
                if setter_defined:
                    break
            if setter_defined:
                continue
            self._add_dfg_edge(arg_vids[0], receiver_vid,
                               DfgType.FORWARD_SLICE.value)

    # Fix 143e (CVE-2026-129448): JDK in-memory output-stream mutators.
    # ByteArrayOutputStream.write(byte[]) stores its argument into the
    # receiver's buffer — same storage semantics as Map.put (Fix 137b),
    # on a stream instead of a map.  `toByteArray()` (builtin
    # passthrough["this"]) then exposes it.  Gate: callee short name AND
    # receiver declared type must BOTH match — 'write' alone is far too
    # generic to touch untyped receivers.
    _JAVA_STREAM_WRITE_RECEIVERS: frozenset[str] = frozenset({
        "ByteArrayOutputStream",
    })
    _JAVA_STREAM_WRITE_METHODS: frozenset[str] = frozenset({
        "write", "writeBytes",
    })

    def _analyze_java_stream_writeback(self) -> None:
        """Fix 143e: ByteArrayOutputStream-family write → receiver taint."""
        for v in self.graph.vs:
            if self._vlabel[v.index] != NodeLabel.OPERATOR.value:
                continue
            if self._vtype[v.index] not in ("static_call", "method_call", "call"):
                continue
            vid = v.index
            name = self._vname[vid] or ""
            dot = name.rfind(".")
            if dot <= 0:
                continue
            if name[dot + 1:] not in self._JAVA_STREAM_WRITE_METHODS:
                continue
            receiver_name = name[:name.find(".")]
            if not receiver_name:
                continue
            jt = self._receiver_declared_java_type(vid, receiver_name)
            if jt not in self._JAVA_STREAM_WRITE_RECEIVERS:
                continue
            # receiver identifier: dfg in-edge from a same-name identifier
            receiver_vid = None
            for eid in self.graph.incident(vid, mode="in"):
                e = self.graph.es[eid]
                if self._elabel[e.index] != EdgeLabel.DFG.value:
                    continue
                src = self.graph.vs[e.source]
                if (self._vlabel[src.index] in (NodeLabel.IDENTIFIER.value,
                                                NodeLabel.PARAMETER.value)
                        and (self._vname[src.index] or "") == receiver_name):
                    receiver_vid = src.index
                    break
            if receiver_vid is None:
                for src, tgt, _t in self._dfg_edges:
                    if (tgt == vid and self._vlabel[src] in (NodeLabel.IDENTIFIER.value,
                                                             NodeLabel.PARAMETER.value)
                            and (self._vname[src] or "") == receiver_name):
                        receiver_vid = src
                        break
            if receiver_vid is None:
                continue
            arg_vids = self._get_ast_children(vid, role=AstRole.ARG.value)
            for a in arg_vids:
                if a != receiver_vid:
                    self._add_dfg_edge(a, receiver_vid, DfgType.FORWARD_SLICE.value)

    def _analyze_inherited_receivers(self):
        """使用阶段解析的声明类与字段槽共同确定父类来源，不按调用文件的简名回填。"""
        if not any(self._java_pending_fields.values()):
            return
        from utils.igraph_compat import _vattr
        declarations = {}
        writes = defaultdict(list)
        for vid, slot in self._java_fields.items():
            if self._vraw_type[vid] == "FieldDeclaration":
                owner = _vattr(self.graph.vs[vid], "java_owner", "")
                declarations[owner, slot[1]] = vid
            elif any(self._vraw_type[i] == "Assignment" and vid in self._get_ast_children(i, role="lhs")
                     for i in self._edges_to(vid, "ast")):
                writes[slot].append(vid)
        for call, owner in self._java_pending_fields.items():
            if not owner or call not in self._java_fields:
                continue
            decl = declarations.get((owner, self._java_fields[call][1]))
            if decl is not None:
                for source in [decl, *writes[self._java_fields[decl]]]:
                    self._add_dfg_edge(source, call, DfgType.FORWARD_SLICE.value)

    def _analyze_java_field_flows(self) -> None:
        """同类字段按编译单元和声明槽连接。显式成员以整个成员表达式为读写点。"""
        declarations = {}
        writes = defaultdict(list)
        reads = defaultdict(list)
        for vid, slot in self._java_fields.items():
            if self._vraw_type[vid] == "FieldDeclaration":
                declarations[slot] = vid
                for value in self._get_ast_children(vid, role="value"):
                    self._add_dfg_edge(value, vid, DfgType.FORWARD_SLICE.value)
                continue
            scope = self._get_scope_parent(vid)
            if vid in self._java_field_writes:
                writes[slot].append((scope, vid))
                if not self._java_field_writes[vid][1]:
                    continue
            reads[slot].append((scope, vid))

        for slot, sites in reads.items():
            if slot not in declarations:
                continue
            for scope, read in sites:
                if read in self._reaching:
                    for source in sorted(self._reaching[read]):
                        self._add_dfg_edge(source, read, DfgType.FORWARD_SLICE.value)
                    continue
                # 右值中的读取早于本次写入。不同方法之间没有可证明的执行次序。
                local = [(order, vid) for owner, vid in writes[slot] if owner == scope
                         and (order := self._java_field_writes[vid][0])[1] < read]
                sources = [max(local)[1]] if local else [
                    declarations[slot], *(vid for owner, vid in writes[slot] if owner != scope)]
                for source in sources:
                    self._add_dfg_edge(source, read, DfgType.FORWARD_SLICE.value)

    def _analyze_java_const_table_reads(self) -> None:
        """Fix 143l (CVE-2026-129448): const lookup-table indexed reads.

        ``result = base64ToInt[c]`` — the container is a CLASS-LEVEL
        array field that never appears as an assign-LHS in its file
        (compile-time constant table), so the read value is a pure
        function of the tainted index.  The normalizer now attaches the
        subscript index to the container identifier via an ast operand
        edge (Fix 143l); propagate index taint into the container so the
        existing assignment container→value edge carries it on.  Params
        and locals are excluded (own-parent must be a class node), which
        keeps real array reads from tainting their container.
        """
        # single pass over vertices; Vertex objects support [] attr access
        # (ints do NOT — the previous vid-based version raised TypeError
        # and the pipeline's except killed ALL edge building)
        has_lhs: dict[tuple[str, str], bool] = {}
        decl_owned: dict[tuple[str, str], bool] = {}
        vids_by_key: dict[tuple[str, str], list[int]] = {}
        index_children: dict[tuple[str, str], list[int]] = {}
        for v in self.graph.vs:
            if self._vlabel[v.index] != NodeLabel.IDENTIFIER.value:
                continue
            fp = self._vfile_path[v.index]
            nm = self._vname[v.index]
            if not fp or not nm:
                continue
            key = (fp, nm)
            vids_by_key.setdefault(key, []).append(v.index)
            if any(e.attributes().get("role") == AstRole.LHS.value
                   for e in self.graph.es.select(_target=v.index,
                                                 label="ast")):
                has_lhs[key] = True
            parents = self._edges_to(v.index, EdgeLabel.OWN.value)
            if (parents and self._vlabel[parents[0]] == NodeLabel.CLASS.value
                    and (v["java_type"] or "")):
                decl_owned[key] = True
            for eid in self.graph.incident(v.index, mode="out"):
                e = self.graph.es[eid]
                if e["label"] == "ast" and e.attributes().get(
                        "role") == AstRole.OPERAND.value:
                    index_children.setdefault(key, []).append(e.target)
        for key, vids in vids_by_key.items():
            if has_lhs.get(key) or not decl_owned.get(key):
                continue
            idxs = index_children.get(key) or []
            if not idxs:
                continue
            for idx in idxs:
                for v in vids:
                    if idx != v:
                        self._add_dfg_edge(idx, v,
                                           DfgType.FORWARD_SLICE.value)


    # java immutable receiver/param types — write-back must never fire on
    # them (Fix 137d): primitives, boxed numbers, String/CharSequence and
    # the common immutable value objects.  Assignment to such a param can
    # never be observed through the caller's argument.
    _JAVA_IMMUTABLE_VALUE_TYPES: frozenset[str] = frozenset({
        "byte", "short", "int", "long", "float", "double", "char",
        "boolean", "void", "String", "CharSequence", "Integer", "Long",
        "Double", "Float", "Boolean", "Character", "Short", "Byte",
        "BigInteger", "BigDecimal", "Optional", "UUID", "Instant",
        "LocalDate", "LocalTime", "LocalDateTime", "Duration", "Period",
    })

    def _analyze_java_reference_writeback(self) -> None:
        """Fix 137d (CVE-2026-83542): java reference-semantics arg write-back.

        Java passes objects BY REFERENCE: when a callee writes into a
        reference-typed parameter (``context.put(...)`` via Fix 137b, or a
        plain reassignment def), the mutation is observable on the CALLER's
        argument variable after the call.  The DFG only models the forward
        binding ``arg -> param``, so a taint that enters the param inside
        the callee never reaches the caller's variable — OFBiz's whole
        screen-context build chain died at ``populateContextForRequest``
        (context mutated two frames below the servlet entry).

        Edge added: for every arg->param binding whose param has a
        declared mutable (reference) java type, every DFG in-source of the
        param that is NOT itself a bound caller argument (i.e. a mutation
        inside the callee) also flows to the arg's DEF nodes (the dfg
        identifier/parameter sources of the arg use — reaching definitions,
        same resolution as the python container write-back).

        Nested frames (mutation enters a *use* of the outer param via an
        inner call's write-back) converge through the fixpoint loop below:
        pass N's new edges are visible to pass N+1 through the shared
        pending set ``self._dfg_edges``.
        """
        # full dfg in-edge map: applied graph edges + pending set.
        # Fix 137e (perf): the pending set is bucket-indexed PER PASS —
        # _in_sources used to linearly scan self._dfg_edges on every call
        # (O(E) x params x args x defs = quadratic; py-spy caught it
        # burning a full core 50% over scan1 baseline on the OFBiz corpus).
        # applied graph edges are immutable during this function (new edges
        # only append to the pending set, applied later by
        # _apply_dfg_edges), so applied_in is indexed once up front.
        applied_in: dict[int, list[int]] = {}
        for e in self.graph.es:
            if self._elabel[e.index] == EdgeLabel.DFG.value:
                applied_in.setdefault(e.target, []).append(e.source)

        pending_in: dict[int, list[int]] = {}

        def _index_pending() -> None:
            pending_in.clear()
            for s, t, _t in self._dfg_edges:
                pending_in.setdefault(t, []).append(s)

        def _in_sources(vid: int) -> list[int]:
            return applied_in.get(vid, []) + pending_in.get(vid, [])

        # Snapshot the arg->param BINDINGS before the fixpoint loop: the
        # write-back edges this function adds also TARGET parameter nodes
        # (mutation -> outer param), and must never be re-classified as
        # caller arguments on the next pass (self-poisoning: every mutation
        # source would be excluded and the loop would converge to nothing).
        binding_edges = list(self._dfg_edges)

        for _pass in range(3):
            added_before = len(self._dfg_edges)
            _index_pending()  # Fix 137e: refresh per-pass bucket index
            # arg -> param bindings (pending set; _analyze_parameter_passing
            # just created them this phase)
            param_args: dict[int, set[int]] = {}
            for s, t, _t in binding_edges:
                if self._vlabel[t] == NodeLabel.PARAMETER.value:
                    param_args.setdefault(t, set()).add(s)
            for param_vid, arg_vids in param_args.items():
                v = self.graph.vs[param_vid]
                jt = str(v["java_type"] or "").split("<")[0].strip()
                if jt in self._JAVA_IMMUTABLE_VALUE_TYPES:
                    continue
                # mutation sources: dfg in-sources of the param that are
                # not caller args bound to it and not structural own edges
                muts = [s for s in _in_sources(param_vid) if s not in arg_vids]
                if not muts:
                    continue
                for arg_vid in arg_vids:
                    if self._vlabel[arg_vid] not in (NodeLabel.IDENTIFIER.value,
                                                     NodeLabel.PARAMETER.value):
                        continue
                    # DEF nodes of the arg use: dfg identifier/parameter
                    # sources (reaching definitions)
                    for d in _in_sources(arg_vid):
                        if self._vlabel[d] not in (NodeLabel.IDENTIFIER.value,
                                                   NodeLabel.PARAMETER.value):
                            continue
                        for m in muts:
                            if m != d:
                                self._add_dfg_edge(
                                    m, d, DfgType.FORWARD_SLICE.value)
            if len(self._dfg_edges) == added_before:
                break

    def _analyze_php_array_mutator_writeback(self) -> None:
        """Fix 144b (CVE-2026-124463): PHP builtin array mutator write-back.

        ``array_push($arr, $v...)`` / ``array_unshift($arr, $v...)`` store
        the value arguments INTO the arg-0 container (passed by
        reference).  The call returns an int and the container use node
        at the call site has no edge back to the values, so an appended
        tainted element never tainted the container — OpenEMR CAMOS
        rx_print.php assembled the whole printed list through array_push
        and the stored-XSS chain died at the push (print
        $camos_content[0] backtracked only to the empty ``$arr = []``
        init).

        Mirror of the python list-mutator write-back (Fix 96c): link
        every value-arg child (arg_index >= 1) and the call op itself
        into the container use's DEF identifier(s) (dfg sources of the
        container use at the call site).  Container-level
        over-approximation — an appended tainted element taints the
        container.  Scoped to php.
        """
        if self._language != "php":
            return
        mutators = ("array_push", "array_unshift")
        for v in self.graph.vs:
            if self._vlabel[v.index] != NodeLabel.OPERATOR.value:
                continue
            if self._vtype[v.index] != OperatorType.CALL.value:
                continue
            vid = v.index
            if self._vname[vid] not in mutators:
                continue
            args = self._get_ast_children_by_arg_index(vid)
            cont = args.get(0)
            if cont is None:
                continue
            # def node(s) of the container (dfg source of the use).
            # Earlier passes' dfg edges are still PENDING in
            # self._dfg_edges (only _apply_dfg_edges writes them into
            # the graph), so consult both.
            def_vids = [
                e.tuple[0] for e in self.graph.es.select(
                    _target=cont, label=EdgeLabel.DFG.value)
                if self._vlabel[e.tuple[0]] == NodeLabel.IDENTIFIER.value
            ]
            def_vids.extend(
                src for src, tgt, _t in self._dfg_edges
                if tgt == cont and self._vlabel[src] == NodeLabel.IDENTIFIER.value
            )
            if not def_vids:
                continue
            for idx, a in args.items():
                if idx == 0 or a is None:
                    continue
                for d in def_vids:
                    if a != d:
                        self._add_dfg_edge(
                            a, d, DfgType.FORWARD_SLICE.value)
            for d in def_vids:
                if vid != d:
                    self._add_dfg_edge(
                        vid, d, DfgType.FORWARD_SLICE.value)

    def _analyze_container_writeback(self) -> None:
        """Fix 96c (CVE-2026-29080): list mutator write-back.

        ``parsed.append(row)`` / ``xs.extend(items)`` / ``xs.insert(i, v)``
        store the argument INTO the receiver container — after the call
        the container's elements carry the argument's taint.  The call
        itself returns None and the receiver identifier's DEF node
        (`parsed = []`) has no edge to the argument, so the container
        stayed untainted forever (rucio FilterEngine builds its whole
        filter structure through .append).

        Fix 142f (CVE-2026-104126): dict/set mutators (update/add/
        setdefault) join the family — same storage semantics — and the
        CALL node itself is linked too, because dict-literal arguments
        collapse to const nodes while their member reads aggregate on
        the call operator (JumpServer JMSInventory host.update chain).

        Edge added: every ast[arg] child of the mutator call (and the
        call op) → the receiver's DEF identifier (the dfg source of the
        receiver use at the call site).  Container-level
        over-approximation — an appended tainted element taints the
        container, matching the element-flow semantics of Fix 94/95.
        Scoped to python.
        """
        if self._language != "python":
            return

        # Fix 194a (CVE-2026-5366 Prefect 3.6.23): per-target buckets for
        # the two write-back sweeps below (this mutator sweep + the Fix 117a
        # subscript sweep).  Every mutator call / subscript store used to
        # re-scan the WHOLE edge list (``graph.es.select``) and the WHOLE
        # pending dfg set — O(E) per write-back, i.e. quadratic in the
        # corpus: Prefect (788 py files, thousands of ``x.append(...)`` and
        # ``d["k"] = v``) sat 7+ minutes pinned on the two genexprs with
        # zero output (py-spy: dfg.py:3332 / :3425, 100% CPU).  Same result:
        #   * the graph's edges are not modified during this pass (dfg edges
        #     are pending and only applied by _apply_dfg_edges at the end),
        #     so ONE sweep in edge-id order — the order ``es.select``
        #     returned — reproduces both graph lookups exactly;
        #   * the pending set is snapshotted once in its own iteration order;
        #     edges first added DURING this pass are recorded per target in
        #     insertion order (the old live re-scan saw them too);
        #   * so the sequence of _add_dfg_edge calls is unchanged (graph
        #     hits, then pending hits, then this pass's hits) and the dedupe
        #     set fills in the same order as before.
        _IDENT = NodeLabel.IDENTIFIER.value
        _PARAM = NodeLabel.PARAMETER.value
        _MEMBER_LBL = EdgeLabel.MEMBER.value
        _DFG_LBL = EdgeLabel.DFG.value
        _vl = self._vlabel
        _member_first: dict[int, int] = {}
        _g_ids: dict[int, list[int]] = {}   # graph dfg in-edges: identifier sources
        _g_defs: dict[int, list[int]] = {}  # graph dfg in-edges: identifier|parameter sources
        _glabels = (self.graph.es["label"]
                    if (self.graph.ecount() and "label" in self.graph.es.attributes()) else [])
        if _glabels:
            for _i, (_s, _t) in enumerate(self.graph.get_edgelist()):
                _l = _glabels[_i]
                if _l == _MEMBER_LBL:
                    _member_first.setdefault(_t, _s)
                elif _l == _DFG_LBL:
                    _sl = _vl[_s]
                    if _sl == _IDENT:
                        _g_ids.setdefault(_t, []).append(_s)
                    if _sl == _IDENT or _sl == _PARAM:
                        _g_defs.setdefault(_t, []).append(_s)
        _p_ids: dict[int, list[int]] = {}
        _p_defs: dict[int, list[int]] = {}
        for _s, _t, _ty in self._dfg_edges:
            _sl = _vl[_s]
            if _sl == _IDENT:
                _p_ids.setdefault(_t, []).append(_s)
            if _sl == _IDENT or _sl == _PARAM:
                _p_defs.setdefault(_t, []).append(_s)
        _FS = DfgType.FORWARD_SLICE.value
        _added_defs: dict[int, list[int]] = {}  # target -> [src] added during this pass

        def _add_fs(_a: int, _d: int) -> None:
            if (_a, _d, _FS) not in self._dfg_edges:
                self._add_dfg_edge(_a, _d, _FS)
                _added_defs.setdefault(_d, []).append(_a)

        def _defs_of(use_vid: int, want_param: bool) -> list[int]:
            """Reaching definitions of a use: graph hits, pending hits, then
            the ones this pass added (identifier sources; + parameter sources
            when *want_param*)."""
            _srcs = _vl
            out = list((_g_defs if want_param else _g_ids).get(use_vid, ()))
            out.extend((_p_defs if want_param else _p_ids).get(use_vid, ()))
            out.extend(_s for _s in _added_defs.get(use_vid, ())
                       if _srcs[_s] == _IDENT or (want_param and _srcs[_s] == _PARAM))
            return out

        for v in self.graph.vs:
            if self._vlabel[v.index] != NodeLabel.OPERATOR.value:
                continue
            if self._vtype[v.index] != OperatorType.METHOD_CALL.value:
                continue
            vid = v.index
            if self._vname[vid] not in self._CONTAINER_MUTATORS:
                continue
            # receiver use identifier: member-source of the callee
            # property node (recv --member--> .append)
            callee_vids = self._get_ast_children(vid, role=AstRole.CALLEE.value)
            recv_use = None
            for cv in callee_vids:
                if cv in _member_first:
                    recv_use = _member_first[cv]
                    break
            if recv_use is None:
                continue
            # def node of the receiver (dfg source of the use).  Earlier
            # passes' dfg edges are still PENDING in self._dfg_edges (they
            # are only written into the graph by _apply_dfg_edges at the
            # end), so consult both the graph and the pending set.
            def_vids = _defs_of(recv_use, False)
            if not def_vids:
                continue
            arg_vids = self._get_ast_children(vid, role=AstRole.ARG.value)
            for a in arg_vids:
                for d in def_vids:
                    if a != d:
                        _add_fs(a, d)
            # Fix 142f: for dict-literal arguments the member reads inside
            # the literal (asset.address etc.) aggregate onto the CALL
            # operator node, not onto the collapsed const argument node —
            # also link the call op itself so literal-member taint reaches
            # the container (no-op for the plain-identifier append form).
            for d in def_vids:
                if vid != d:
                    _add_fs(vid, d)

        # Fix 117a (CVE-2026-110279): subscript write-back.
        # ``d[key] = tainted`` — the python normalizer emits the write as
        # an assign whose ast[LHS] child is a Subscript OPERATOR (raw_type
        # "Subscript", ast[callee] = the container use identifier), which
        # ``_analyze_assignments`` skips wholesale (LHS must be
        # identifier/const) — the written value never tainted the
        # container, so ``passthrough_headers["Authorization"] = value;
        # return passthrough_headers`` lost the whole chain.  Mirror the
        # append write-back: link the assign's ast[RHS] value into the
        # container use's DEF node(s) (dfg sources of the container use),
        # so every later read of the container sees the item's taint.
        for v in self.graph.vs:
            if self._vlabel[v.index] != NodeLabel.OPERATOR.value:
                continue
            if self._vtype[v.index] != OperatorType.ASSIGN.value:
                continue
            vid = v.index
            if self._vraw_type[vid] != "Assign":
                # python normalizer marks real Assigns with raw_type
                # "Assign"; other languages' assign shapes keep their
                # own semantics (PHP already covered by CVE-2026-62007).
                continue
            lhs_nodes = self._get_ast_children(vid, role=AstRole.LHS.value)
            if not lhs_nodes or self._vlabel[lhs_nodes[0]] != NodeLabel.OPERATOR.value:
                continue
            sub_vid = lhs_nodes[0]
            if self._vraw_type[sub_vid] != "Subscript":
                continue
            # container use identifier: ast[callee] child of the subscript op.
            # Fix 142d (CVE-2026-104126): NESTED subscript targets
            # ``data['all']['hosts'][name] = host`` — the outer Subscript's
            # ast[callee] child is the INNER Subscript operator, not the
            # container identifier, so the 117a walk stopped at depth 1 and
            # config dicts built as dict-of-dicts never received item taint
            # (JumpServer JMSInventory.generate stamped 'safe' — the whole
            # inventory write chain died).  Descend the callee chain while it
            # is still a Subscript operator.
            cont_use = None
            _walk_vid = sub_vid
            for _ in range(10):  # cycle guard
                _found = False
                for cv in self._get_ast_children(_walk_vid, role=AstRole.CALLEE.value):
                    if self._vlabel[cv] in (NodeLabel.IDENTIFIER.value,
                                            NodeLabel.CONST.value):
                        cont_use = cv
                        break
                    if (self._vlabel[cv] == NodeLabel.OPERATOR.value
                            and cv < len(self._vraw_type)
                            and self._vraw_type[cv] == "Subscript"):
                        _walk_vid = cv
                        _found = True
                        break
                if cont_use is not None or not _found:
                    break
            if cont_use is None:
                continue
            rhs_nodes = self._get_ast_children(vid, role=AstRole.RHS.value)
            if not rhs_nodes:
                continue
            value_vid = rhs_nodes[0]
            if self._vlabel[value_vid] not in (NodeLabel.IDENTIFIER.value,
                                               NodeLabel.CONST.value,
                                               NodeLabel.OPERATOR.value):
                continue
            # Fix 194a: bucketed lookup (graph hits, pending hits, then the
            # ones this pass added) instead of two full scans per store.
            def_vids = _defs_of(cont_use, True)
            for d in def_vids:
                if value_vid != d:
                    _add_fs(value_vid, d)

    def _analyze_lambda_dispatch_flows(self) -> None:
        """Fix 79d (CVE-2026-32613): collection/stream higher-order dispatch.

        ``recv.forEach((k, v) -> ...)``, ``xs.stream().map(x -> ...)``,
        ``list.removeIf(x -> ...)`` … — the functional argument's
        parameters receive ELEMENTS of the receiver collection.  Without a
        receiver→param dfg edge, the lambda body is an island: backward
        traces from any body use die at the lambda parameter (this is
        exactly where the CVE-2026-32613 echo→kork SpEL chain broke).

        Scoped to the standard element-dispatch method names — comparator
        factories (``sorted``/``comparing``) and completion callbacks
        (``thenApply``/``whenComplete``) do NOT feed receiver elements to
        their lambda and stay untouched.  Java only.
        """
        if self._language != "java":
            return
        call_types = {OperatorType.METHOD_CALL.value,
                      OperatorType.STATIC_CALL.value,
                      OperatorType.CALL.value}
        for v in self.graph.vs:
            if self._vlabel[v.index] != NodeLabel.OPERATOR.value:
                continue
            if self._vtype[v.index] not in call_types:
                continue
            vid = v.index
            name = self._vname[vid] or ""
            short = name.rsplit(".", 1)[-1]
            if short not in _ELEMENT_DISPATCH_METHODS:
                continue
            # functional argument = ast[role=arg] child that is a lambda
            # function node
            lambda_vids = [
                t for t in self._get_ast_children(vid, role="arg")
                if self._vlabel[t] == NodeLabel.FUNCTION.value
                and self._vtype[t] == FunctionType.LAMBDA.value
            ]
            if not lambda_vids:
                continue
            # receiver resolution:
            # (a) name-based preferred: the receiver segment of the call
            #     name resolved to the nearest same-name identifier/
            #     parameter in the enclosing scope chain — for chained
            #     `xs.stream().map(l)` this yields the BASE collection
            #     directly (stream elements ≡ collection elements), with
            #     no dependence on resolving the intermediate stream()
            #     call node's type
            receiver_vid = None
            dot_pos = name.find(".")
            if dot_pos > 0:
                recv_name = name[:dot_pos]
                scope_vid = None
                for pv in self._edges_to(vid, "own") + self._edges_to(vid, "ast"):
                    scope_vid = pv
                    break
                chain, seen, cur = [scope_vid], {scope_vid}, scope_vid
                while cur is not None:
                    nxt = None
                    for av in self._edges_to(cur, "own") + self._edges_to(cur, "ast"):
                        if av in seen:
                            continue
                        seen.add(av)
                        chain.append(av)
                        nxt = av
                        if self._vlabel[av] in (NodeLabel.FUNCTION.value,
                                                NodeLabel.FILE.value):
                            break
                    if nxt is None or self._vlabel[nxt] in (
                            NodeLabel.FUNCTION.value, NodeLabel.FILE.value):
                        break
                    cur = nxt
                for scope in chain:
                    if scope is None:
                        continue
                    for child in self._edges_from(scope, "own") + self._edges_from(scope, "ast"):
                        if (self._vname[child] == recv_name
                                and self._vlabel[child] in (
                                    NodeLabel.PARAMETER.value,
                                    NodeLabel.IDENTIFIER.value)):
                            receiver_vid = child
                            break
                        if (self._vlabel[child] == NodeLabel.OPERATOR.value
                                and self._vtype[child] == OperatorType.ASSIGN.value):
                            for lhv in self._get_ast_children(child, role="lhs"):
                                if self._vname[lhv] == recv_name:
                                    receiver_vid = lhv
                                    break
                        if receiver_vid is not None:
                            break
                    if receiver_vid is not None:
                        break
            # (b) fallback: accumulated dfg in-edge from another CALL node
            #     = chained receiver (``foo().map(l)`` where the base has no
            #     name in this scope)
            if receiver_vid is None:
                for src, tgt, _t in self._dfg_edges:
                    if tgt == vid and self._vlabel[src] == NodeLabel.OPERATOR.value:
                        receiver_vid = src
                        break
            if receiver_vid is None:
                continue
            for lambda_vid in lambda_vids:
                for pv in self._edges_from(lambda_vid, "own"):
                    if self._vlabel[pv] != NodeLabel.PARAMETER.value:
                        continue
                    if pv == receiver_vid:
                        continue
                    self._add_dfg_edge(receiver_vid, pv, DfgType.SAME.value)

    def _python_try_exits(self, ordered, definitions, owners):
        """在同一作用域的同名写入中，为简单 try 的末次写入计算出口集合。"""
        exits = {}
        prior = set()
        groups = {}
        for lhs in ordered:
            if lhs not in definitions:
                continue
            owner = owners.get(lhs, lhs)
            parents = self._edges_to(owner, "own")
            arm = parents[0] if parents else None
            block = arm
            if arm is not None and self._vraw_type[arm] in ("ExceptHandler", "TryElse", "Finally"):
                parents = self._edges_to(arm, "own")
                block = parents[0] if parents else None
            if block is None or self._vraw_type[block] not in ("Try", "TryStar"):
                groups[lhs] = None
            else:
                groups.setdefault(block, []).append((arm, owner, lhs))

        for block, writes in groups.items():
            if writes is None:
                prior = {block}
                continue
            # 同一变量在两个可能抛出点之间仅最后一次写入对处理器可见。
            completed = prior
            interrupted = set()
            stage = 0
            last = {}
            for arm, owner, lhs in writes:
                if arm != block:
                    last[arm] = lhs
                    continue
                current = int(_vattr(self.graph.vs[owner], "completed_stage", 0) or 0)
                if current > stage:
                    interrupted.update(completed)
                stage = current
                completed = {lhs}
            if stage < int(self.graph.vs[block]["throw_points"]):
                interrupted.update(completed)

            normal = completed if self.graph.vs[block]["normal_exit"] != "never" else set()
            handled = set()
            final = None
            for arm in self._edges_from(block, "own"):
                if _vattr(self.graph.vs[arm], "reachable", "") == "never":
                    continue
                kind = self._vraw_type[arm]
                if kind == "ExceptHandler":
                    handled.update({last[arm]} if arm in last else interrupted)
                elif kind == "TryElse" and arm in last:
                    normal = {last[arm]}
                elif kind == "Finally":
                    final = last.get(arm)
            prior = {final} if final is not None else normal | handled
            exits[writes[-1][2]] = (block, prior)
        return exits

    def _structured_sources(self, definitions, completion, augmented, scope_vars):
        """按语句结构传递声明槽的可达定义。None 表示该出口不可达。"""
        if self._language not in ("java", "python"):
            return {}
        import operator
        from core.graph.semantic_view import python_comparisons

        relations = {"<": operator.lt, ">": operator.gt, "<=": operator.le, ">=": operator.ge,
                     "==": operator.eq, "!=": operator.ne, "Lt": operator.lt, "Gt": operator.gt,
                     "LtE": operator.le, "GtE": operator.ge, "Eq": operator.eq, "NotEq": operator.ne}
        comparisons = {}
        controls = set()
        operators = {}
        operands = {}
        for i, raw in enumerate(self._vraw_type):
            op = _vattr(self.graph.vs[i], "operator", "")
            if op:
                operators[i] = op
            if op in ("&&", "||"):
                if raw == "BoolOp":
                    indexed = [(int(self.graph.es[e]["operand_index"]), self.graph.es[e].target)
                               for e in self.graph.incident(i, mode="out")
                               if self._elabel[e] == "ast" and self._erole[e] in ("left", "right")]
                    operands[i] = [child for _, child in sorted(indexed)]
                else:
                    operands[i] = [child for role in ("left", "right")
                                   for child in self._ast_role_from.get((i, role), ())]
            if raw == "Compare" and self._language == "python":
                comparisons[i] = python_comparisons(self.graph, i)
                if len(self._ast_role_from.get((i, "right"), ())) > 1:
                    controls.add(self._get_scope_parent(i))
            if i in operands or raw in ("If", "IfStatement", "While", "WhileStatement",
                                        "For", "ForStatement", "DoStatement",
                                        "BlockStatement", "TryStatement", "IfExp", "TernaryExpression"):
                controls.add(self._get_scope_parent(i))
        results = defaultdict(set)
        fields = defaultdict(list)
        entries = {}
        java_declarations = None
        for i, slot in self._java_fields.items():
            if self._vraw_type[i] == "FieldDeclaration":
                entries[slot] = i
            else:
                fields[self._get_scope_parent(i)].append(i)

        class Flow(dict):
            # 每个局部槽独立按结果分区，只保存相对当前定义集合的差异。
            # 分区内不再嵌套分区，避免枚举多个条件的笛卡尔积。
            def __init__(self, definitions=(), cases=None):
                super().__init__(definitions)
                self.cases = cases or {}

            def copy(self):
                return Flow(self, self.cases.copy())

            def forget(self, key):
                self.cases.pop(key, None)
                for owner, cases in self.cases.items():
                    if any(key in delta for delta in cases.values()):
                        self.cases[owner] = {
                            val: {k: v for k, v in delta.items() if k != key}
                            for val, delta in cases.items()}

        def merge(*states):
            live = [s for s in states if s is not None]
            if not live:
                return None
            if len(live) == 1:
                return live[0].copy()
            out = Flow()
            for state in live:
                for key, sources in state.items():
                    out[key] = out.get(key, frozenset()) | sources
            common = set.intersection(*(set(s.cases) for s in live))
            if common:
                changed = {k for k in out if any(s.get(k) != out[k] for s in live)}
                for owner in common:
                    # 回边上的整数可能持续增长。超过预算只放弃该槽的值证明，
                    # 所有到达定义仍由上面的并集保留，比较入口代号不受影响。
                    if isinstance(owner, tuple) and len(set().union(*(s.cases[owner] for s in live))) > 8:
                        continue
                    cases = out.cases[owner] = {}
                    for state in live:
                        for val, delta in state.cases[owner].items():
                            diff = {k: delta.get(k, state.get(k, frozenset()))
                                    for k in changed | delta.keys()}
                            if val in cases:
                                prior = cases[val]
                                diff = {k: diff[k] | prior[k] for k in diff.keys() & prior.keys()}
                            cases[val] = {k: v for k, v in diff.items() if v != out[k]}
            return out

        receivers = defaultdict(list)
        for call in self._pending_local_receivers:
            receivers[self._get_scope_parent(call)].append(call)
        for scope in controls:
            if scope is None or self._vlabel[scope] != NodeLabel.FUNCTION.value:
                continue
            # 复杂块只影响内部涉及的声明槽，不让无关语句改变其他读点。
            blocks = {scope}
            pending = [scope]
            children = {}
            opaque = set()
            while pending:
                block = pending.pop()
                body = sorted({i for i in self._edges_from(block, "own")
                               if not self._edges_to(i, "ast")})
                if block == scope:
                    # Java return 另有一条函数归属边，不重复执行。
                    body = [i for i in body if self._vlabel[i] != NodeLabel.RETURN.value
                            or all(p == scope for p in self._edges_to(i, "own"))]
                alt = self._ast_role_from.get((block, "iffalse"), [])
                children[block] = [i for i in body if i not in alt]
                if self._vraw_type[block] == "Try" and any(
                        self._vraw_type[i] in ("ExceptHandler", "TryElse") for i in body):
                    # 有处理器的异常出口仍交给 Python 专用分析。
                    opaque.add(block)
                for i in body + list(alt):
                    if self._vlabel[i] != NodeLabel.BRANCH.value:
                        continue
                    if self._vraw_type[i] not in ("If", "IfStatement", "Else", "Elif",
                                                 "For", "ForStatement", "While", "WhileStatement",
                                                 "BlockStatement", "DoStatement", "TryStatement", "Try", "Finally"):
                        opaque.add(i)
                    if i not in blocks:
                        blocks.add(i)
                        pending.append(i)
            slots = {}
            for name, ids in scope_vars.get((scope, NodeLabel.FUNCTION.value), {}).items():
                deferred = {self._java_slots.get(i) for i in ids if i in definitions
                            and i not in completion and i not in augmented
                            and self._vlabel[i] != NodeLabel.PARAMETER.value}
                for i in ids:
                    if self._java_slots.get(i) in deferred:
                        continue
                    if self._language == "python":
                        slots[i] = ("local", name)
                    elif i in self._java_slots:
                        slots[i] = ("local", self._java_slots[i])
            for call in receivers[scope]:
                slots[call] = ("local", self._java_receivers[call])
            initial = Flow()
            for i in fields[scope]:
                slot = self._java_fields[i]
                if slot in entries:
                    key = slots[i] = ("field", slot)
                    if key not in initial:
                        initial[key] = frozenset([entries[slot]] + [
                            w for w in self._java_field_writes if self._java_fields[w] == slot
                            and self._get_scope_parent(w) != scope])

            # 只让词法语句执行自己的表达式。ast 子表达式可能另外带有 own。
            active = {key for i, key in slots.items() if i in definitions}
            invalid = set()
            for i, key in slots.items():
                stmt = i
                seen = set()
                while stmt not in seen and stmt not in blocks:
                    seen.add(stmt)
                    parents = self._edges_to(stmt, "ast")
                    if not parents:
                        parents = self._edges_to(stmt, "own")
                        if not parents:
                            invalid.add(key)
                            break
                    stmt = parents[0]
                if stmt in opaque:
                    invalid.add(key)
            active -= invalid
            if not active:
                continue
            for i, key in slots.items():
                if key in active and (i not in definitions or i in augmented):
                    results.setdefault(i, set())

            def role(node, kind):
                return self._ast_role_from.get((node, kind), ())

            def write(target, state):
                key = slots.get(target)
                if state is not None and key in active and target in definitions:
                    state.forget(key)
                    # 比较右侧本次产生的写点不受左出口的旧定义限制。
                    source = (rhs_depth, target) if rhs_depth else target
                    state[key] = frozenset((source,))

            def bind_result(target, outcomes):
                key = slots.get(target)
                if key not in active or key[0] != "local" or target not in definitions:
                    return
                if not any(kind in ("bool", "null", "reference", "int", "long") for kind, _ in outcomes):
                    return
                for val, env in outcomes.items():
                    kind = val[0]
                    if kind == "unknown":
                        # 再读未知对象可能再次调用 __bool__，此前的真值不稳定。
                        val = ("unknown", None)
                    elif not python:
                        declared = slot_types.get(key)
                        if kind == "bool" and declared != "boolean":
                            continue
                        if kind in ("int", "long"):
                            if declared not in ("int", "long") or (kind == "long" and declared == "int"):
                                continue
                            val = (declared, val[1])
                        elif kind not in ("bool", "reference", "null"):
                            continue
                    # 同一写点的不同稳定结果也需区分。复制和取反通过合流时的
                    # 稀疏差异保留关联，覆盖其他槽不会消除这份依据。
                    env[key] = frozenset(((rhs_depth, target, val),))
                    env.cases[key] = {val: {}}

            def restrict(state, key, val):
                path = state.copy()
                for slot, sources in state.cases[key][val].items():
                    path[slot] &= sources
                path.cases[key] = {val: {}}
                # 剔除与当前路径不相容的副本结果和比较入口。
                for owner, cases in path.cases.items():
                    if owner != key and len(cases) > 1:
                        path.cases[owner] = {
                            v: diff for v, diff in cases.items()
                            if path[owner] & diff.get(owner, path[owner])}
                return path

            def read_result(key, state):
                out = {}
                for val in state.cases[key]:
                    path = restrict(state, key, val)
                    if val[0] == "unknown":
                        for possible, env in unknown(path).items():
                            put(out, possible, env)
                    else:
                        put(out, val, path)
                return out

            slot_types = {}
            if self._language == "java":
                for i, key in slots.items():
                    declared = _vattr(self.graph.vs[i], "java_type", "")
                    if declared:
                        slot_types[key] = declared
            for key in active:
                if key[0] == "field":
                    slot_types[key] = _vattr(self.graph.vs[entries[key[1]]], "java_type", "")
            # 按值合并定义。未知操作数只记录真值，不能据此推断它等于布尔常量。
            python = self._language == "python"
            rhs_depth = 0

            def put(out, value, env):
                if env is not None:
                    out[value] = merge(out.get(value), env)

            def unknown(state, boolean=False):
                kind = "bool" if boolean else "unknown"
                return {(kind, True): state, (kind, False): state.copy()}

            def expression(node, state):
                outcomes = values(node, state)
                return tuple(merge(*(s for (_, v), s in outcomes.items() if bool(v) == truth))
                             for truth in (True, False))

            def project_rhs(before, after):
                # 旧写点须同时通过左右出口。新写点退出一层后仍属于外层右值。
                def project(slot, sources, restrictions=None):
                    allowed = before.get(slot, frozenset())
                    if restrictions and slot in restrictions:
                        allowed = allowed & restrictions[slot]
                    kept = set()
                    for src in sources:
                        if isinstance(src, tuple) and src[0] == rhs_depth + 1:
                            kept.add((rhs_depth, *src[1:]) if rhs_depth or len(src) > 2 else src[1])
                        elif src in allowed:
                            kept.add(src)
                    return frozenset(kept)

                env = Flow((k, project(k, defs)) for k, defs in after.items())
                for owner, cases in after.cases.items():
                    # 合并入口可能重新带入左出口已排除的条件值。只有右侧
                    # 确实重写该条件时，才允许这些值由新定义再次产生。
                    prior = before.cases.get(owner, {})
                    selected = {}
                    for val, delta in cases.items():
                        limits = prior.get(val, {owner: frozenset()})
                        diff = {}
                        for k in delta.keys() | limits.keys():
                            defs = project(k, delta.get(k, after[k]), limits)
                            if defs != env[k]:
                                diff[k] = defs
                        if diff.get(owner, env[owner]):
                            selected[val] = diff
                    if selected:
                        env.cases[owner] = selected
                return env

            def comparison_result(op, lk, lv, rk, rv):
                kinds = (lk, rk)
                if "null" in kinds:
                    other, value = (rk, rv) if lk == "null" else (lk, lv)
                    if python and op in ("Is", "IsNot"):
                        # 真值为真可排除 None，假值对象却未必就是 None。
                        if other == "unknown" and not value:
                            return None
                        return (other == "null") == (op == "Is")
                    if op in ("Eq", "NotEq", "==", "!="):
                        proven = ("null", "int", "bool") if python else ("null", "reference")
                        if other in proven:
                            return (other == "null") == (op in ("Eq", "=="))
                    return None
                if op in ("Is", "IsNot") and "bool" in kinds:
                    if lk == rk == "bool":
                        return (lv is rv) == (op == "Is")
                    if "unknown" not in kinds or bool(lv) != bool(rv):
                        return op == "IsNot"
                # 非空只排除 null，不证明两个引用相同。未知对象可自定义判等。
                if op in relations and not {"unknown", "reference"}.intersection(kinds):
                    if python or lk == rk or {lk, rk} == {"int", "long"}:
                        return relations[op](lv, rv)
                return None

            def pairs(current, right):
                nonlocal rhs_depth
                # 右侧只执行一次，并携带完整的局部结果分区。单一左值无需还原。
                split = len(current) > 1
                # 将本层左出口作为临时分区。右侧分支在合流前分别写入，
                # 即便返回值相同，merge 仍会记录各入口各自可达的写点。
                if split:
                    guard = object()
                    current = {val: env.copy() for val, env in current.items()}
                    for token, before in enumerate(current.values()):
                        before[guard] = frozenset((token,))
                        before.cases[guard] = {token: {}}
                rhs_depth += split
                try:
                    rhs = values(right, merge(*current.values()))
                finally:
                    rhs_depth -= split
                for token, ((lk, lv), before) in enumerate(current.items()):
                    for (rk, rv), after in rhs.items():
                        if split:
                            if guard in after.cases:
                                if token not in after.cases[guard]:
                                    continue
                                after = restrict(after, guard, token)
                            env = project_rhs(before, after)
                            env.forget(guard)
                            env.pop(guard)
                        else:
                            env = after
                        yield (lk, lv), (rk, rv), env

            def compare(left, steps, state):
                current = values(left, state)
                out = {}
                for index, (op, right) in enumerate(steps):
                    if not current:
                        break
                    following = {}
                    for (lk, lv), (rk, rv), env in pairs(current, right):
                        result = comparison_result(op, lk, lv, rk, rv)
                        # Python 富比较可能返回对象，身份及成员判断一定返回布尔。
                        kind = ("unknown" if python and result is None and op not in
                                ("Is", "IsNot", "In", "NotIn") else "bool")
                        if result is not True:
                            put(out, (kind, False), env)
                        if result is not False:
                            if index + 1 == len(steps):
                                put(out, (kind, True), env)
                            else:
                                put(following, (rk, rv), env)
                    current = following
                return out

            def signed(value, kind):
                sign = 1 << (63 if kind == "long" else 31)
                return (value + sign) % (2 * sign) - sign

            widths = {}

            def java_width(node):
                # 只读静态类型，未选中的臂也参与提升，但不产生读写事件。
                nonlocal java_declarations
                if node in widths:
                    return widths[node]
                widths[node] = None
                kind = slot_types.get(slots.get(node))
                if self._vtype[node] == OperatorType.UNARY_OP.value:
                    operand = role(node, "operand")
                    if operators.get(node) in ("+", "-", "~") and len(operand) == 1:
                        kind = java_width(operand[0])
                elif self._vraw_type[node] == "MethodInvocation":
                    if java_declarations is None:
                        from .use import UseEdgeBuilder
                        java_declarations = UseEdgeBuilder()
                    kind = java_declarations.java_local_return_type(self.graph, node)
                elif self._vraw_type[node] == "TernaryExpression" or (
                        self._vraw_type[node] == "BinaryOperation" and operators.get(node) == "+"):
                    roles = ("left", "right") if operators.get(node) == "+" else ("iftrue", "iffalse")
                    yes, no = (role(node, side) for side in roles)
                    if len(yes) == len(no) == 1:
                        arms = (java_width(yes[0]), java_width(no[0]))
                        if None not in arms:
                            kind = "long" if "long" in arms else "int"
                elif self._vraw_type[node] == "Assignment" or operators.get(node) in ("++", "--"):
                    targets = role(node, "lhs")
                    if len(targets) == 1:
                        kind = java_width(targets[0])
                elif self._java_fields.get(node) in entries:
                    decl = entries[self._java_fields[node]]
                    kind = _vattr(self.graph.vs[decl], "java_type", "")
                elif not kind:
                    kind = _vattr(self.graph.vs[node], "java_type", "")
                widths[node] = kind if kind in ("int", "long") else None
                return widths[node]

            def values(node, state, negated=False):
                if state is None:
                    return {}
                raw = self._vraw_type[node]
                op = operators.get(node)
                out = {}
                if node in comparisons:
                    view = comparisons[node]
                    if view.exact:
                        return compare(view.operands[0].root_id,
                                       [(s.kind, s.right_id) for s in view.operators], state)
                    # 旧图缺少顺序时，只能确定首项必执行，不能让后项无条件杀死入口。
                    for child in role(node, "left"):
                        state = merge(*values(child, state).values())
                    return unknown(merge(state, *(merge(*values(child, state.copy()).values())
                                                  for child in role(node, "right"))))
                if raw == "BinaryOperation" and op in relations and role(node, "left") and role(node, "right"):
                    return compare(role(node, "left")[0], [(op, role(node, "right")[0])], state)
                if raw in ("IfExp", "TernaryExpression") and op != "!":
                    test = role(node, "condition")
                    yes, no = role(node, "iftrue"), role(node, "iffalse")
                    if test and yes and no:
                        a, b = expression(test[0], state)
                        width = None if python else java_width(node)
                        for arm, env in ((yes[0], a), (no[0], b)):
                            if env is None:
                                continue
                            for val, done in values(arm, env).items():
                                if not python and val[0] in ("int", "long"):
                                    if not width:
                                        for key, path in unknown(done).items():
                                            put(out, key, path)
                                        continue
                                    val = (width, val[1])
                                put(out, val, done)
                        return out
                # 一元包装和内层赋值可能有相同的原生类型，只有内层写槽。
                if self._vtype[node] == OperatorType.UNARY_OP.value and len(role(node, "operand")) == 1:
                    operand, = role(node, "operand")
                    if op in ("!", "not"):
                        a, b = expression(operand, state)
                        put(out, ("bool", False), a)
                        put(out, ("bool", True), b)
                        return out
                    if op in ("+", "-", "~"):
                        for (kind, value), env in values(operand, state, op == "-").items():
                            if python and kind == "bool" and op in ("+", "-"):
                                kind, value = "int", int(value)
                            if kind not in ("int", "long"):
                                for key, possible in unknown(env).items():
                                    put(out, key, possible)
                                continue
                            number = {"+": operator.pos, "-": operator.neg, "~": operator.invert}[op](value)
                            if not python:
                                # 小整型已提升为 int。取负溢出时按 Java 有符号位宽回绕。
                                number = signed(number, kind)
                            put(out, (kind, number), env)
                        return out
                if op in ("&&", "||") and operands[node]:
                    rest = state
                    for index, operand in enumerate(operands[node]):
                        if rest is None:
                            break
                        step = values(operand, rest)
                        rest = None
                        for val, env in step.items():
                            truth = bool(val[1])
                            if index + 1 < len(operands[node]) and truth == (op == "&&"):
                                rest = merge(rest, env)
                            else:
                                put(out, val if python else ("bool", truth), env)
                    return out
                if not python and self._vtype[node] == OperatorType.TYPE_CAST.value:
                    right = role(node, "right")
                    if len(right) == 1:
                        target = java_width(node)
                        for (kind, value), env in values(right[0], state).items():
                            if target and kind in ("int", "long"):
                                put(out, (target, signed(value, target)), env)
                            else:
                                for key, path in unknown(env).items():
                                    put(out, key, path)
                        return out
                if op in ("++", "--", "+=") and len(role(node, "lhs")) == 1:
                    target, = role(node, "lhs")
                    key = slots.get(target)
                    version = _vattr(self.graph.vs[node], "result_version", "")
                    if (target in augmented and key in state.cases and
                            ((python and op == "+=" and len(role(node, "rhs")) == 1) or
                             (not python and op != "+=" and version in ("old", "new")
                              and list(role(node, "operand")) == [target]
                              and slot_types.get(key) in ("int", "long")))):
                        observe(target, state)
                        previous = read_result(key, state)
                        if python:
                            updates = pairs(previous, role(node, "rhs")[0])
                        else:
                            updates = ((val, ("int", 1 if op == "++" else -1), env)
                                       for val, env in previous.items())
                        for (kind, number), (other, delta), env in updates:
                            write(target, env)
                            if kind not in ("int", "long") or other != "int":
                                for val, path in unknown(env).items():
                                    put(out, val, path)
                                continue
                            updated = number + delta
                            if not python:
                                updated = signed(updated, kind)
                            bind_result(target, {(kind, updated): env})
                            put(out, (kind, number if version == "old" else updated), env)
                        return out
                if raw in ("Assign", "AnnAssign", "NamedExpr", "Assignment", "AugAssign"):
                    targets = role(node, "lhs")
                    for target in targets:
                        if target in augmented:
                            observe(target, state)
                    out = unknown(state)
                    for rhs in role(node, "rhs"):
                        out = values(rhs, merge(*out.values()))
                    for target in targets:
                        for env in out.values():
                            write(target, env)
                    if any(t in augmented for t in targets):
                        return unknown(merge(*out.values()))
                    if len(targets) == 1 and len(role(node, "rhs")) == 1:
                        bind_result(targets[0], out)
                    if raw == "Assignment":
                        declared = slot_types.get(slots.get(targets[0])) if len(targets) == 1 else None
                        if declared not in ("byte", "short", "char", "int", "long", "boolean"):
                            if not declared or declared in ("float", "double", "void", "var"):
                                return unknown(merge(*out.values()))
                            # 引用赋值只沿用已有空值证据，不推断装箱结果。
                            refs = {}
                            for key, env in out.items():
                                if key[0] in ("null", "reference"):
                                    put(refs, key, env)
                                else:
                                    for possible, path in unknown(env).items():
                                        put(refs, possible, path)
                            return refs
                        if declared == "long":
                            widened = {}
                            for (kind, value), env in out.items():
                                put(widened, ("long" if kind == "int" else kind, value), env)
                            return widened
                    return out

                if raw == "VariableDeclarator" and len(role(node, "value")) == 1:
                    out = values(role(node, "value")[0], state)
                    for env in out.values():
                        write(node, env)
                    bind_result(node, out)
                    return out

                # 声明项的 value 和声明语句的 rhs 指向同一初始化表达式。
                if raw == "LocalVariableDeclaration":
                    children_ids = role(node, "lhs")
                else:
                    children_ids = sorted(set(self._edges_from(node, "ast")))
                for item in children_ids:
                    state = merge(*values(item, state).values())
                observe(node, state)
                write(node, state)
                if self._vtype[node] in ("call", "method_call", "static_call", "new"):
                    state.cases.clear()
                elif node not in definitions and slots.get(node) in state.cases:
                    return read_result(slots[node], state)
                if self._vlabel[node] == NodeLabel.CONST.value:
                    if self._vtype[node] == "null":
                        return {("null", None): state}
                    if not python and _vattr(self.graph.vs[node], "java_type", "") == "java.lang.String":
                        return {("reference", True): state}
                    if self._vtype[node] == "boolean":
                        return {("bool", self._vname[node].lower() == "true"): state}
                    number = integer_literal(node, negated)
                    if number is not None:
                        return {number: state}
                return unknown(state)

            def integer_literal(node, negated):
                text = self._vname[node]
                if python:
                    if self._vtype[node] != "number":
                        return None
                    kind = "int"
                else:
                    kind = _vattr(self.graph.vs[node], "java_type", "")
                    if kind not in ("int", "long"):
                        return None
                    if kind == "long" and text.endswith(("L", "l")):
                        text = text[:-1]
                if (not text.isascii() or not text.isdecimal() or len(text) > 19
                        or (len(text) > 1 and text.startswith("0"))):
                    return None
                value = int(text)
                if not python:
                    sign = 1 << (63 if kind == "long" else 31)
                    if value > sign or (value == sign and not negated):
                        return None
                return kind, value

            def observe(node, state):
                key = slots.get(node)
                if key in active and (node not in definitions or node in augmented):
                    results[node].update(src[1] if isinstance(src, tuple) else src
                                         for src in state.get(key, ()))

            def condition(stmt, state):
                test = role(stmt, "condition")
                return expression(test[0], state) if test else (state, state.copy())

            def sequence(body, state):
                abrupt = {}

                def collect(exits):
                    for reason, env in exits.items():
                        if env is not None:
                            abrupt[reason] = merge(abrupt.get(reason), env)

                for stmt in body:
                    if state is None:
                        break
                    raw = self._vraw_type[stmt]
                    if raw in ("While", "WhileStatement", "For", "ForStatement", "DoStatement"):
                        for item in (*role(stmt, "init"), *role(stmt, "rhs")):
                            state = merge(*expression(item, state))
                        head = state
                        iterate = raw == "For" or self._vtype[stmt] == "foreach"
                        count = _vattr(self.graph.vs[stmt], "iteration_size", "")
                        size = int(count) if str(count).isdecimal() else None
                        untested = str(_vattr(self.graph.vs[stmt], "no_condition", "")).lower() == "true"
                        done = None
                        first = not iterate and raw != "DoStatement" and not untested
                        while True:
                            if iterate:
                                enter = None if size == 0 else head.copy()
                                for target in role(stmt, "lhs"):
                                    write(target, enter)
                            elif raw == "DoStatement" or untested:
                                enter, leave = head.copy(), None
                            else:
                                enter, leave = condition(stmt, head.copy())
                            back, stop = sequence(children[stmt], enter)
                            back = merge(back, stop.pop(("continue", stmt), None),
                                         stop.pop(("continue", None), None))
                            done = merge(done, stop.pop(("break", stmt), None),
                                         stop.pop(("break", None), None))
                            collect(stop)
                            if iterate:
                                # 已知非空时只能在至少一次正常尾部之后耗尽。
                                leave = back if size else merge(state, back)
                            elif back is not None:
                                if raw == "DoStatement":
                                    back, leave = condition(stmt, back)
                                else:
                                    for update in role(stmt, "update"):
                                        back = merge(*expression(update, back))
                            # 已证必进时，首次入口不可能贡献零次出口。之后只在
                            # 回边上求不动点，更新过的计数器不再使用初始化结果。
                            if first and leave is None and back is not None:
                                first = False
                                head = back
                                continue
                            first = False
                            joined = merge(head, back)
                            if size == 1 or (joined == head and joined.cases == head.cases):
                                normal, stop = sequence(role(stmt, "iffalse"), leave)
                                collect(stop)
                                state = merge(normal, done)
                                break
                            head = joined
                        continue
                    if raw in ("If", "IfStatement", "Elif"):
                        truth, falsehood = condition(stmt, state)
                        yes, a = sequence(children[stmt], truth)
                        no, b = sequence(role(stmt, "iffalse"), falsehood)
                        state = merge(yes, no)
                        collect(a)
                        collect(b)
                    elif raw in ("Else", "BlockStatement"):
                        state, stop = sequence(children[stmt], state)
                        if raw == "BlockStatement":
                            # 标签块只消费指向自身的跳出，其余跳转继续向外传递。
                            state = merge(state, stop.pop(("break", stmt), None))
                        collect(stop)
                    elif raw in ("TryStatement", "Try") and stmt not in opaque:
                        body_ids = children[stmt]
                        normal = [s for s in body_ids if self._vraw_type[s] != "Finally"]
                        state, stop = sequence(normal, state)
                        for cleanup in body_ids:
                            if self._vraw_type[cleanup] == "Finally":
                                state, override = sequence(children[cleanup], state)
                                collect(override)
                                for reason, env in stop.items():
                                    leaving, replacement = sequence(children[cleanup], env)
                                    collect({reason: leaving})
                                    collect(replacement)
                                stop = {}
                        collect(stop)
                    elif stmt in opaque:
                        state.cases.clear()
                        # 可能正常跳过，也可能进入并中断。被影响的名字沿用各自的专用分析。
                        possible, stop = sequence(children[stmt], state.copy())
                        state = merge(state, possible)
                        collect(stop)
                    elif raw in ("Break", "Continue", "BreakStatement", "ContinueStatement"):
                        target = next(iter(self._edges_from(stmt, "use")), None)
                        collect({(self._vtype[stmt], target): state})
                        state = None
                    else:
                        state = merge(*expression(stmt, state))
                        if self._vlabel[stmt] == NodeLabel.RETURN.value or raw in ("ThrowStatement", "Raise"):
                            collect({"exit": state})
                            state = None
                return state, abrupt

            sequence(children[scope], initial)
        return results

    def _analyze_same_variables(self) -> None:
        """#4: 同名变量链接 — 在同一作用域内链接同名变量的「使用→定义」。

        规则：
        - 赋值 LHS 的 identifier 是 same 链的断点（它已经有 dfg(RHS→LHS)）
        - 非 LHS 的 identifier（纯使用）向前链接到同一作用域内最近的同名 LHS
        - 目的：让 echo($x) 中的 $x 能通过 same 边回溯到 $x = $source 的 RHS
        """
        # 先收集所有赋值 LHS identifier
        # Fix 17a: record which assign operator each LHS belongs to, so the
        # same-name link below can skip LHS nodes from the SAME assignment
        # statement.  Without this, `$x = f($x)` makes the RHS $x link to
        # its own statement's LHS (vid order < lineno order when the parser
        # emits lineno=0), creating a self-referential DFG loop that traps
        # backward traces before they reach the real previous definition.
        assign_lhs_vids: set[int] = set()
        lhs_owner: dict[int, int] = {}  # lhs_vid -> assign operator vid
        assign_types = {OperatorType.ASSIGN.value, OperatorType.AUG_ASSIGN.value}
        for v in self.graph.vs:
            if self._vlabel[v.index] != NodeLabel.OPERATOR.value:
                continue
            if self._vtype[v.index] not in assign_types:
                continue
            lhs_nodes = self._get_ast_children(v.index, role=AstRole.LHS.value)
            for lhv in lhs_nodes:
                lhs_label = self._vlabel[lhv]
                if lhs_label in (NodeLabel.IDENTIFIER.value, NodeLabel.CONST.value) or lhv in self._java_fields:
                    assign_lhs_vids.add(lhv)
                    lhs_owner[lhv] = v.index
            # JS VariableDeclarator: rhs 子节点是 identifier，它有 value 子边
            # 此时 rhs identifier 就是声明变量的 LHS
            if not lhs_nodes:
                rhs_nodes = self._get_ast_children(v.index, role=AstRole.RHS.value)
                for rhv in rhs_nodes:
                    if self._vlabel[rhv] == NodeLabel.IDENTIFIER.value:
                        value_nodes = self._get_ast_children(rhv, role="value")
                        if value_nodes:
                            assign_lhs_vids.add(rhv)
                            lhs_owner[rhv] = v.index

        # 名字的写入在右值求值后生效。相同终点先完成内层，再按目标次序写入。
        completion = {}
        if self._language in ("python", "java"):
            ends = {}
            for lhs, owner in lhs_owner.items():
                declaration = self._language == "java" and self._vraw_type[lhs] == "VariableDeclarator"
                if declaration:
                    owner = lhs
                elif self._vraw_type[owner] not in ("Assign", "AnnAssign", "NamedExpr", "Assignment", "AugAssign"):
                    if self._language != "java" or java_update_target(self.graph, owner) != lhs:
                        continue
                if owner not in ends:
                    pending = self._get_ast_children(owner, role="value" if declaration else AstRole.RHS.value)
                    seen = set()
                    while pending:
                        item = pending.pop()
                        if item not in seen:
                            seen.add(item)
                            pending.extend(self._get_ast_children(item))
                    # Java 构造表达式可能缺少位置，不能将写入提前到声明之前。
                    floor = self._vlineno[owner] if self._language == "java" else 0
                    ends[owner] = max(((max(floor, self._vlineno[x]), x) for x in seen),
                                      default=(self._vlineno[owner], owner))
                completion[lhs] = (*ends[owner], -owner)

        if self._language == "java":
            self._java_field_writes = {
                i: (order, self._vtype[lhs_owner[i]] == OperatorType.AUG_ASSIGN.value)
                for i, order in completion.items() if i in self._java_fields
            }
        python_exits = self._language == "python" and ("normal_exit" in self.graph.vs.attributes() or "try_sources" in self.graph.vs.attributes())

        # Fix 103 (CVE-2026-126483): AUG_ASSIGN (`.=`/`+=`…) 的 LHS 是
        # 「读+写」节点 — `$query .= "AND x = '$tainted' "` 的新值 = 旧值
        # op RHS。旧逻辑只有 dfg(RHS→LHS)，LHS 又因属于 assign_lhs_vids
        # 在下方同名链中被跳过，导致旧值（含污点）永远断流：openemr
        # ippf_statistics.php $query 连续 .= 拼接后 sqlStatement($query)
        # 零检出。这些 LHS 必须也参与「向前找最近同名定义」的链接。
        aug_lhs_vids: set[int] = set()
        for v in self.graph.vs:
            if (self._vlabel[v.index] == NodeLabel.OPERATOR.value
                    and self._vtype[v.index] == OperatorType.AUG_ASSIGN.value):
                for lhv in self._get_ast_children(v.index, role=AstRole.LHS.value):
                    if self._vlabel[lhv] in (NodeLabel.IDENTIFIER.value,
                                             NodeLabel.CONST.value) or lhv in self._java_fields:
                        aug_lhs_vids.add(lhv)

        # Parameter 节点是定义端点（类似 assign LHS）
        # 函数参数没有显式的赋值，但同名 identifier/parameter 使用应回溯到它
        for v in self.graph.vs:
            if self._vlabel[v.index] == NodeLabel.PARAMETER.value:
                assign_lhs_vids.add(v.index)
            elif self._language == "java" and self._vraw_type[v.index] in ("TryResource", "CatchClauseParameter"):
                assign_lhs_vids.add(v.index)

        # C/Go normalizer may label function parameters as "identifier" (not
        # "parameter").  An identifier that is an own-child of a function node
        # with an "ast[value]" edge (initialiser) is a definition site
        # (e.g. C: char *args[] = {...}).  Treat as LHS.
        for v in self.graph.vs:
            if self._vlabel[v.index] != NodeLabel.IDENTIFIER.value:
                continue
            has_own = False
            for own_src in self._edges_to(v.index, "own"):
                parent_label = self._vlabel[own_src]
                if parent_label == NodeLabel.FUNCTION.value:
                    has_own = True
                    break
            if has_own:
                # Only treat as LHS if it has an initialiser (ast[value] edge)
                has_init = bool(self._ast_role_from.get((v.index, "value"), []))
                if has_init:
                    assign_lhs_vids.add(v.index)

        # 收集作用域 → identifier 映射
        scope_vars: dict[tuple[int, str], dict[str, list[int]]] = defaultdict(
            lambda: defaultdict(list)
        )

        # Python 的 obj.method() 中 method 是属性选择器，不是同名局部变量。
        # 接收者、实参、普通函数调用和非调用属性仍按原逻辑追溯。
        method_selectors = set()
        if self._language == "python":
            for (parent, role), children in self._ast_role_from.items():
                if role == "callee" and self._vtype[parent] == "method_call":
                    method_selectors.update(i for i in children if self._vtype[i] == "property")

        for v in self.graph.vs:
            if self._vlabel[v.index] not in (
                NodeLabel.IDENTIFIER.value,
                NodeLabel.PARAMETER.value,
            ):
                continue
            vname = self._vname[v.index]
            if self._language == "java" and (v.index in self._java_fields or self._vtype[v.index] == "property"):
                continue
            if not vname or v.index in method_selectors:
                continue
            scope_vid = self._get_scope_parent(v.index)
            if scope_vid is None:
                continue
            scope_label = self._vlabel[scope_vid]
            scope_vars[(scope_vid, scope_label)][vname].append(v.index)

        # 对每个作用域中同名 identifier，建立使用→最近LHS 的 same 链
        # Fix 21c: foreach 头部的 keyvar/valvar 声明节点是「定义」——
        # 同一 lineno 上循环体内的读必须排在其后（否则 (lineno, vid)
        # 平局可能让读节点 vid 更小而排前面，链不上循环变量）。
        foreach_header_vids: set[int] = set()
        for v in self.graph.vs:
            if self._vlabel[v.index] != NodeLabel.BRANCH.value:
                continue
            # Fix 94 (CVE-2026-29080): python `for` loop targets (ast lhs)
            # are definition sites too — same as PHP foreach keyvar/valvar
            # and Java enhanced-for lhs (Fix 79).  Without registration a
            # body use of the loop var skips it in the backward LHS search
            # and stays an orphan (rucio FilterEngine `for key, value in
            # filters.items():` chain died at value@body).
            _hdr94 = (self._vtype[v.index] == "foreach"
                      or (self._language == "python"
                          and self._vtype[v.index] == "for"))
            if not _hdr94:
                continue
            for role in ("keyvar", "valvar", "lhs"):
                foreach_header_vids.update(
                    self._get_ast_children(v.index, role=role))
        # Fix 79 (CVE-2026-32613): the foreach loop-variable declaration IS a
        # definition site — its value arrives via the iterable element-flow
        # edge (cond→var, added later in _analyze_foreach_flows).  Without
        # registering it here, a body use of the loop var (e.g. Java
        # `for (Map artifactMap : expectedArtifacts) ... transformMap(
        # artifactMap, ctx)`) skipped it in the backward LHS search and the
        # fallback (prior dfg-in identifier) also missed it — the foreach
        # pass runs AFTER this one, so the cond→var edge is not accumulated
        # yet.  The chain died at the loop var with zero out-edges.
        assign_lhs_vids |= foreach_header_vids
        self._reaching = self._structured_sources(assign_lhs_vids, completion, aug_lhs_vids, scope_vars)
        for call, fallback in self._pending_local_receivers.items():
            for source in sorted(self._reaching.get(call, (fallback,))):
                self._add_dfg_edge(source, call, DfgType.FORWARD_SLICE.value)
        for scope_key, name_groups in scope_vars.items():
            scope_vid, scope_label = scope_key
            # Skip file-level scope ONLY for identifiers inside functions.
            # Global-scope code (not inside any function) should still get
            # same-name links — e.g. PHP global code:
            #   $id = $_GET['id'];
            #   mysql_query("..." . $id);
            # We filter to keep only identifiers NOT inside any function,
            # to avoid cross-method taint pollution (all 'prefix' params
            # in a 1200-line file getting linked).
            if scope_label == NodeLabel.FILE.value:
                assert self.graph is not None
                global_vids = []
                for vid in sum(name_groups.values(), []):
                    # Check if this identifier is inside a function by
                    # walking up the own-edge chain.
                    in_func = False
                    current = vid
                    for _ in range(10):  # max depth
                        parents = self._edges_to(current, "own")
                        if not parents:
                            break
                        for p in parents:
                            if self._vlabel[p] == NodeLabel.FUNCTION.value:
                                in_func = True
                                break
                        if in_func:
                            break
                        current = parents[0]
                    if not in_func:
                        global_vids.append(vid)
                # Rebuild name_groups with only global identifiers
                new_groups: dict[str, list[int]] = defaultdict(list)
                for vid in global_vids:
                    vn = self._vname[vid]
                    if vn:
                        new_groups[vn].append(vid)
                name_groups = new_groups
                if not name_groups:
                    continue
            for name, vids in name_groups.items():
                if len(vids) < 2:
                    # Fix 78f2 (CVE-2026-41478): a use ALONE in its scope
                    # (e.g. `Object.entries(syncInfos)` inside a
                    # withTransaction callback that captures the outer
                    # route's binding) previously hit this `continue` and
                    # could never reach the closure-capture fallback — the
                    # cross-closure use stayed an orphan.  Run the closure
                    # fallback for singleton non-LHS uses too.
                    vid = vids[0]
                    if vid in aug_lhs_vids:
                        # Fix 103: AUG_ASSIGN LHS 单例 — 旧值定义可能在外层
                        # 作用域（闭包捕获），不能因「已有 dfg 入边」提前跳过。
                        pass
                    elif (vid in assign_lhs_vids
                            or self._vlabel[vid] == NodeLabel.PARAMETER.value
                            or self._has_edge_to(vid, "dfg")):
                        continue
                    for _scope78 in self._closure_scope_iter(vid):
                        if not self._closure_capture_allowed(
                                _scope78, name):
                            break
                        _defs78 = self._closure_defs_in_scope(
                            _scope78, name, assign_lhs_vids)
                        if self._language == "typescript":
                            _defs78 = [d for d in _defs78 if self._same_variable_slot(d, vid)]
                        if _defs78:
                            if os.environ.get("KM_NO_98B"):
                                _best78 = max(
                                    _defs78,
                                    key=lambda d: (self._vlineno[d], d))
                                self._add_dfg_edge(
                                    _best78, vid, DfgType.SAME.value)
                            else:
                                self._closure_link_weak(vid, _defs78)
                            break
                    continue
                # Fix 17a: composite sort key. phply emits lineno=0 for most
                # nodes, so plain lineno sort degenerates to vid order, in
                # which a statement's LHS precedes its own RHS args — the
                # "closest previous LHS" search then links a use to the LHS
                # of its OWN assignment.  Sorting by (lineno, vid) alone
                # doesn't fix that (vid order IS the degenerate order), so
                # we additionally skip same-statement LHS owners below.
                vids_sorted = sorted(
                    vids,
                    key=lambda vid: (
                        completion[vid][0] if vid in completion else self._vlineno[vid],
                        0 if vid in foreach_header_vids else 1,
                        completion[vid][1:] if vid in completion else (vid,),
                        vid,
                    ),
                )

                exits = self._python_try_exits(vids_sorted, assign_lhs_vids, lhs_owner) if python_exits else {}
                local_writes = {}
                if python_exits:
                    for source in vids_sorted:
                        token = _vattr(self.graph.vs[source], "try_definition", "")
                        if token and source in assign_lhs_vids:
                            local_writes[token] = source
                # 从每个非 LHS 的 identifier，向前找最近的同名 LHS
                for i, vid in enumerate(vids_sorted):
                    if vid in assign_lhs_vids and vid not in aug_lhs_vids:
                        continue  # LHS 不向前链接（已有 dfg(RHS→LHS)）
                    if python_exits:
                        direct = _vattr(self.graph.vs[vid], "try_sources", "").split(",")
                        if direct == ["unreachable"]:
                            continue
                        if all(t in local_writes for t in direct):
                            for token in direct:
                                self._add_dfg_edge(local_writes[token], vid, DfgType.SAME.value)
                            continue
                    if vid in self._reaching:
                        for source in sorted(self._reaching[vid]):
                            self._add_dfg_edge(source, vid, DfgType.SAME.value)
                        continue
                    # Fix 103: AUG_ASSIGN 的 LHS 例外 — 它同时是旧值的读，
                    # 需要链接到前方最近同名定义（SAME 边，名字流）。
                    # 同语句自身 LHS 已被 vid_assign_op/lhs_owner 排除。
                    # Fix 21b-1: this use's own element offset — if the use
                    # reads $d['title'], an element-write LHS of a DIFFERENT
                    # element ($d['pop']=1) must not act as its definition.
                    # Whole-var writes ($d = ...) always qualify.
                    use_offset = self._array_offset_key(vid)
                    # 跳过 array offset index 节点 ($arr[$key] 中的 $key)
                    # — index 是 lookup key，不是 subscript 值。
                    if any(
                        True for eid in self.graph.incident(vid, mode="in")
                        if self.graph.es[eid]["label"] == "member"
                        and (self.graph.es[eid]["access_type"] or "") == "array_offset"
                    ):
                        continue
                    # Fix 17a: the assignment statement this use belongs to
                    # (walk UP the own-edge chain — the use may be nested
                    # inside call args / binary ops of the RHS, e.g.
                    # `$x = substr($x, 0, 9)` has the arg $x several levels
                    # below the assign operator).  LHS nodes of the SAME
                    # assign operator are excluded as candidates — a use
                    # inside `$x = f($x)` must link to a PRIOR definition
                    # of $x, never to the LHS written by this very statement.
                    vid_assign_op = None
                    current = vid
                    for _ in range(8):
                        # Identifier args hang off their expression via ast
                        # edges (e.g. call --[ast/arg]--> identifier), NOT
                        # own edges — so the climb must follow ast parents.
                        ups = self._edges_to(current, "ast")
                        if not ups:
                            break
                        current = ups[0]
                        if self._vlabel[current] == NodeLabel.OPERATOR.value \
                                and self._vtype[current] in assign_types:
                            vid_assign_op = current
                            break
                        if self._vlabel[current] in (NodeLabel.FUNCTION.value,
                                                     NodeLabel.FILE.value):
                            break
                    # 找前方最近的 LHS
                    found = False
                    _found_cand: int = -1
                    _found_cand_j: int = -1
                    elem_write_seen = False
                    for j in range(i - 1, -1, -1):
                        cand = vids_sorted[j]
                        if cand not in assign_lhs_vids or not self._same_variable_slot(cand, vid):
                            continue
                        if (vid_assign_op is not None and lhs_owner.get(cand) == vid_assign_op
                                and not (self._language == "java" and self._vraw_type[cand] == "VariableDeclarator")):
                            continue  # same statement's LHS — skip
                        # Fix 21b-1: element-write LHS ($d['pop']=1) only
                        # defines its OWN element. For a different-offset
                        # use (or whole-var use), keep searching for a
                        # whole-var write — e.g. `$d = array_map(hsc,$d)`
                        # between the param and this use must win over
                        # the element-write.
                        cand_offset = self._array_offset_key(cand)
                        if cand_offset is not None:
                            if use_offset is not None and cand_offset == use_offset:
                                self._add_dfg_edge(cand, vid, DfgType.SAME.value)
                                found = True
                                break
                            elem_write_seen = True
                            # CVE-2026-62007: whole-var read AFTER an
                            # element write must see the element's taint —
                            # `$arr['original'] = $search; return $arr;`
                            # previously kept tracing to the array's
                            # literal initializer and the function got
                            # summarized 'safe'.  A same-edge from the
                            # element-write LHS to the whole-var use lets
                            # backward traces see the item write-back
                            # (paired with the RHS→container mirror edge
                            # in _analyze_assignments), while the loop
                            # continues searching so an intervening
                            # whole-var sanitize re-assign still wins.
                            if use_offset is None:
                                self._add_dfg_edge(cand, vid, DfgType.SAME.value)
                            continue
                        if cand in exits:
                            block, sources = exits[cand]
                            if block not in self._branch_ancestors_80(vid):
                                for source in sorted(sources):
                                    self._add_dfg_edge(source, vid, DfgType.SAME.value)
                                found = True
                                break
                        self._add_dfg_edge(cand, vid, DfgType.SAME.value)
                        _found_cand = cand
                        _found_cand_j = j
                        found = True
                        break
                    if found and _found_cand == -1:
                        continue  # 已按每条可达出口合并，不再按源码顺序重复合并。
                    if found:
                        # Fix 80 (CVE-2026-32613): conditional re-assignment
                        # is a WEAK update.  When the LHS this use links to is
                        # assigned inside a branch that does NOT enclose the
                        # use (`x = tainted; if (x == null) { x = emptyList(); }
                        # foreach (x as ...)`, Spinnaker echo shape), the
                        # re-assignment does not dominate the use — the prior
                        # definition may still be live.  Add a merge edge
                        # prior-def → LHS so backward traces see both routes.
                        # Strong update is kept when the use is inside the
                        # same branch AFTER the assignment (reassign dominates
                        # the use), which avoids resurrecting sanitized values
                        # inside `if (c) { x = hsc(x); echo x; }`.
                        _owner80 = lhs_owner.get(_found_cand)
                        if (_owner80 is not None
                                and self._array_offset_key(_found_cand) is None):
                            _obranches = self._branch_ancestors_80(_owner80)
                            if _obranches and not _obranches.issubset(
                                    self._branch_ancestors_80(vid)):
                                # Fix 98 (CVE-2026-29080): if/else JOIN —
                                # collect ALL prior conditional whole-var
                                # writes that do not dominate the use, not
                                # just the nearest one.  `x = tainted;
                                # if (c) { x = f(x); } else { x = {}; }`
                                # then a use after the join linked only to
                                # the else-branch def (lexically nearest),
                                # silently killing the if-branch value
                                # (rucio flaskapi dids.py filters shape).
                                # Backward scan: a whole-var LHS inside a
                                # non-enclosing branch is a weak update →
                                # merge edge; a write at an enclosing scope
                                # (or a parameter) dominates → stop.
                                _use_br80 = self._branch_ancestors_80(vid)
                                _merged80 = 0
                                for j80 in range(_found_cand_j - 1, -1, -1):
                                    _c80 = vids_sorted[j80]
                                    if self._vlabel[_c80] == NodeLabel.PARAMETER.value:
                                        # Fix 80 semantics: a parameter def
                                        # may still be live under the
                                        # conditional re-assign — merge it.
                                        if _c80 != _found_cand:
                                            self._add_dfg_edge(
                                                _c80, _found_cand, DfgType.SAME.value)
                                        break
                                    if _c80 not in assign_lhs_vids:
                                        continue
                                    if self._array_offset_key(_c80) is not None:
                                        continue
                                    _cbr80 = self._branch_ancestors_80(
                                        lhs_owner.get(_c80, _c80))
                                    if not _cbr80 or _cbr80.issubset(_use_br80):
                                        # dominating write — prior defs are
                                        # dead, but the dominating value
                                        # itself still flows (Fix 80).
                                        if _c80 != _found_cand:
                                            self._add_dfg_edge(
                                                _c80, _found_cand, DfgType.SAME.value)
                                        break
                                    if _c80 != _found_cand:
                                        self._add_dfg_edge(
                                            _c80, _found_cand, DfgType.SAME.value)
                                        _merged80 += 1
                                        if _merged80 >= 4:
                                            break
                        continue
                    # 回退：如果没有同名 LHS，找前方最近的有 DFG 入边的
                    # identifier（如通过 param_flow 写入的 output param）。
                    # 这样 snprintf(cmd,...) 的 cmd(有DFG入边) → system(cmd) 的 cmd
                    # 注意：DFG 边可能还未写入 graph（批量写入在最后），
                    # 所以需要同时检查 self._dfg_edges 累积列表。
                    for j in range(i - 1, -1, -1):
                        if vids_sorted[j] in assign_lhs_vids:
                            break  # 已有 LHS 但被跳过（lineno 不匹配）
                        target_vid = vids_sorted[j]
                        has_dfg_in = self._has_edge_to(target_vid, "dfg") \
                            or target_vid in self._dfg_tgt_set
                        if has_dfg_in:
                            self._add_dfg_edge(
                                target_vid, vid, DfgType.SAME.value
                            )
                            break
                    # 回退3：如果前方有同名 parameter，创建 parameter → identifier 的 DFG 边
                    # 使 parameters_back 能从 body identifier 追溯到函数参数
                    # Fix 21b-1: NOT when a whole-var re-assign of the same
                    # name exists earlier in the scope ($d = array_map(hsc,$d)
                    # dominates — the param value no longer reaches this use).
                    _linked_78f = found
                    for j in range(i - 1, -1, -1):
                        cand = vids_sorted[j]
                        if cand in assign_lhs_vids and self._array_offset_key(cand) is None:
                            # a whole-var write exists between param and use —
                            # the param link must not bypass it
                            break
                        if self._vlabel[cand] == NodeLabel.PARAMETER.value:
                            self._add_dfg_edge(
                                cand, vid, DfgType.SAME.value
                            )
                            _linked_78f = True
                            break
                    # 回退2（前移记录）：如果没有任何 same-scope 链接成功，
                    # 走闭包捕获（Fix 78f）。
                    if not _linked_78f:
                        # Fix 78f (CVE-2026-41478): closure capture.  A use
                        # inside a nested function/closure reads variables
                        # from ENCLOSING lexical scopes
                        # (`db.withTransaction(async () => { ... for (const
                        # [tblName, syncInfo] of Object.entries(syncInfos))
                        # ... })` with syncInfos destructured from req.body
                        # in the OUTER route callback).  The same-scope
                        # passes above never cross the closure boundary, so
                        # such uses were orphans and the taint chain died.
                        # Walk the own/ast ancestor chain outward (this IS
                        # the lexical nesting relation) and link to the
                        # nearest same-name definition in each enclosing
                        # scope.
                        for _scope78 in self._closure_scope_iter(vid):
                            if self._language == "java" and _scope78 == scope_vid:
                                continue
                            if not self._closure_capture_allowed(
                                    _scope78, name):
                                break
                            _defs78 = self._closure_defs_in_scope(
                                _scope78, name, assign_lhs_vids)
                            if self._language == "typescript":
                                _defs78 = [d for d in _defs78 if self._same_variable_slot(d, vid)]
                            if _defs78:
                                if os.environ.get("KM_NO_98B"):
                                    _best78 = max(
                                        _defs78,
                                        key=lambda d: (self._vlineno[d], d))
                                    self._add_dfg_edge(
                                        _best78, vid, DfgType.SAME.value)
                                else:
                                    self._closure_link_weak(vid, _defs78)
                                break

    def _analyze_php_global_capture(self) -> None:
        """Fix 116b (CVE-2026-126481): PHP ``global $x;`` write-through capture.

        A function that declares ``global $x;`` shares the variable with the
        file scope (PHP semantics: one process-global variable).  Fix 116a
        makes the normalizer emit each declared name as an identifier marker
        with ``type == "global"``; this pass links WRITE sites of the name
        inside the declaring function to FILE-SCOPE use sites (non-LHS) of
        the same name in the same file, so taint written through a global
        reaches top-level consumers.

        GT chain (CVE-2026-126481): ParseERA invokes the upload callback,
        which writes ``global $eraname`` from parsed X12 content
        (GS04/ISA13/N1*PR — attacker-controlled via the uploaded 835
        file); the top-level ``"$eraDir/$eraname.edi"`` then becomes the
        rename()/copy() destination (path traversal, arbitrary file
        write).  Without this pass the callback's write is an isolated
        island and the chain dies at the function boundary.

        Scope discipline (FP containment):
        - WRITE side only (function defs → file-scope uses).  Read side
          and cross-function flows are left to cg + file-scope chains.
        - Targets are strictly FILE-scope identifiers (first own/ast
          scope ancestor is the FILE node), never identifiers inside
          other functions (those need their own ``global`` declaration
          and a read-side pass).
        - Targets must be plain uses (no incoming ast/lhs edge): file-scope
          re-assignments already get prior-def chaining from
          _analyze_same_variables and must not be bypassed.
        """
        if (self._language or "").lower() != "php":
            return
        # LHS identifiers (assignment targets) — reverse index of ast/lhs
        lhs_vids: set[int] = set()
        for (src_vid, role), tgt_list in self._ast_role_from.items():
            if role == AstRole.LHS.value:
                lhs_vids.update(tgt_list)

        # global markers, grouped by (name, file)
        markers: list[tuple[int, str, str]] = []  # (vid, name, file_path)
        for v in self.graph.vs:
            if self._vlabel[v.index] == NodeLabel.IDENTIFIER.value \
                    and (v["type"] or "") == IdentifierType.GLOBAL.value \
                    and v["name"]:
                markers.append((v.index, v["name"], v["file_path"] or ""))
        if not markers:
            return

        # same-name candidates grouped by (name, file)
        cand: dict[tuple[str, str], list[int]] = {}
        for v in self.graph.vs:
            if self._vlabel[v.index] != NodeLabel.IDENTIFIER.value:
                continue
            nm = self._vname[v.index]
            if not nm or not nm.startswith("$"):
                continue
            fp = self._vfile_path[v.index] or ""
            if not fp:
                continue
            cand.setdefault((nm, fp), []).append(v.index)

        def _first_scope(vid: int):
            """Nearest function/file ancestor along own/ast edges."""
            cur, seen = vid, {vid}
            for _ in range(32):
                nxt = None
                for lbl in ("own", "ast"):
                    parents = self._edges_to(cur, lbl)
                    if parents:
                        nxt = parents[0]
                        break
                if nxt is None or nxt in seen:
                    return None
                seen.add(nxt)
                cur = nxt
                if self._vlabel[cur] in (NodeLabel.FUNCTION.value,
                                         NodeLabel.FILE.value):
                    return cur
            return None

        file_vids = {v.index for v in self.graph.vs
                     if self._vlabel[v.index] == NodeLabel.FILE.value}
        added = 0
        for marker_vid, name, fp in markers:
            namesakes = cand.get((name, fp))
            if not namesakes:
                continue
            func_scope = _first_scope(marker_vid)
            if func_scope is None or func_scope in file_vids:
                # marker must live inside a function to capture anything;
                # a bare file-scope `global` statement is a no-op in PHP
                continue
            # write sites: same-name ASSIGN-LHS identifiers inside the
            # declaring function.  Structural criterion — this engine
            # never builds dfg(RHS→LHS) edges for PHP assignments (the
            # same-name machinery links by name instead), so the old
            # "has dfg in-edge" filter matched nothing and the pass was
            # dead code (proven on task 6389: marker existed, zero edges).
            write_sites = [
                wv for wv in namesakes
                if wv != marker_vid
                and wv in lhs_vids
                and _first_scope(wv) == func_scope
            ]
            if not write_sites:
                continue
            # file-scope plain uses
            use_sites = [
                uv for uv in namesakes
                if uv != marker_vid and uv not in lhs_vids
                and self._vlabel[uv] == NodeLabel.IDENTIFIER.value
                and _first_scope(uv) in file_vids
            ]
            for wv in write_sites:
                for uv in use_sites:
                    self._add_dfg_edge(wv, uv, DfgType.SAME.value)
                    added += 1
        if added:
            logger.debug(
                "[DataFlowBuilder] Fix 116b php global capture: %d edges", added)

    def _closure_link_weak(self, vid: int, defs78: list[int]) -> None:
        """Fix 98b (CVE-2026-29080): closure capture with if/else JOIN
        semantics.  The old capture linked only the lexically-last def
        (max lineno); when that def sits in one branch of an if/else
        (rucio flaskapi dids.py: `if: filters = ast.literal_eval(filters)
        else: ... filters = [filters]` read inside a nested `def
        generate(vo)`), the sibling branch's def was silently dropped and
        the taint chain died.  Link the last def PLUS every preceding
        conditional def, stopping after the last unconditional (dominating)
        def — which is itself linked since its value may still be live at
        closure call time.  Capped at 4 edges.
        """
        defs_sorted = sorted(defs78, key=lambda d: (self._vlineno[d], d))
        linked = 0
        for d in reversed(defs_sorted):
            self._add_dfg_edge(d, vid, DfgType.SAME.value)
            linked += 1
            _brs = self._branch_ancestors_80(d)
            if not _brs or linked >= 4:
                break  # unconditional def dominates — stop after linking it

    def _array_offset_key(self, vid: int) -> str | None:
        """Fix 21b-1: element offset for identifier `$d['title']` → 'title';
        plain `$d` → None. Reads the member/array_offset child name."""
        for eid in self.graph.incident(vid, mode="out"):
            e = self.graph.es[eid]
            if e["label"] == "member" and (e["access_type"] or "") == "array_offset":
                tgt = e.target
                return self._vname[tgt] or "?"
        return None

    def _analyze_parameter_scope_flows(self) -> None:
        """#0d: parameter → body identifier — 对每个 function 的 parameter，
        查找同 file 内同名的 identifier（无 DFG 入边、非 assign LHS 的），
        创建 parameter → identifier 的 DFG 边。

        这解决了 Python/JS 等语言中函数参数在函数体内被直接引用时
        （如 member access 的 receiver: request.args 中的 request）
        缺少 DFG 边的问题。

        由于 Python normalizer 创建的 member access receiver identifier
        不一定挂在 function 的 own 子树中，此方法按 file 粒度匹配。
        """
        # 预收集全图 assign LHS（提到循环外，避免每个 function 重复扫描）
        # Fix 21b-1: roles here are SOURCE-side (assign --lhs--> ident), so
        # the key is (assign_vid, 'lhs') with the LHS ident in the value
        # list — invert it to collect LHS identifier vids.
        assign_lhs_vids: set[int] = set()
        for (src_vid, role), tgt_list in self._ast_role_from.items():
            if role in ("lhs", "assign_lhs"):
                assign_lhs_vids.update(tgt_list)

        # Fix 21b-1: per-scope "re-assigned names" — a parameter whose name is
        # whole-var re-assigned ($d = array_map(hsc,$d)) anywhere inside the
        # function must NOT link to bare body uses: the param value no longer
        # reaches them.  Key: (func_vid, pname).
        reassign_scopes: set[tuple[int, str]] = set()
        for vid in assign_lhs_vids:
            if self._array_offset_key(vid) is not None:
                continue  # element-write, not a whole-var redefinition
            scope = self._get_scope_parent(vid)
            pname = self._vname[vid]
            if scope is not None and pname:
                reassign_scopes.add((scope, pname))

        for func_vid in self._node_label_idx.get(NodeLabel.FUNCTION.value, []):
            func_path = self._vpath[func_vid]

            # 收集此 function 的所有 parameter
            params: dict[str, list[int]] = defaultdict(list)
            for own_tgt in self._edges_from(func_vid, "own"):
                cv = self.graph.vs[own_tgt]
                if self._vlabel[cv.index] == NodeLabel.PARAMETER.value:
                    pname = self._vname[cv.index]
                    if pname:
                        params[pname].append(cv.index)
            if not params:
                continue

            # 在同 file 内查找同名 identifier（无 DFG 入边且非 LHS）
            for pname, param_vids in params.items():
                # Fix 21b-1: skip the whole name if it is re-assigned in this
                # scope — bare uses get their value from the re-assign chain.
                if (func_vid, pname) in reassign_scopes:
                    continue
                for ident_vid in self._name_label_idx.get((pname, NodeLabel.IDENTIFIER.value), []):
                    # 跳过 parameter 自身
                    if self._language == "java" and (self._vtype[ident_vid] == "property"
                            or not self._same_variable_slot(param_vids[0], ident_vid)):
                        continue
                    if ident_vid in param_vids:
                        continue
                    # 跳过有 DFG 入边的（已有数据流来源）
                    has_dfg_in = self._has_edge_to(ident_vid, "dfg")
                    if has_dfg_in:
                        continue
                    # 跳过 assign LHS
                    if ident_vid in assign_lhs_vids:
                        continue
                    # 跳过 array offset index 节点 ($arr[$key] 中的 $key)
                    # — index 是 lookup key，不是 subscript 值本身。
                    # 同名 parameter 传播到 index 节点会导致 FP：
                    # call_user_func($callbacks[$user_input]) 中
                    # $user_input 是 key，不是被调用的函数。
                    if any(
                        True for eid in self.graph.incident(ident_vid, mode="in")
                        if self.graph.es[eid]["label"] == "member"
                        and (self.graph.es[eid]["access_type"] or "") == "array_offset"
                    ):
                        continue
                    # 跳过不同 file 的
                    if self._vpath[ident_vid] != func_path:
                        continue
                    # 跳过不同 function 的（同名参数在不同方法里不应连接）
                    ident_scope = self._get_scope_parent(ident_vid)
                    if ident_scope != func_vid:
                        continue
                    # 创建 parameter → identifier 的 DFG 边
                    for pvid in param_vids:
                        self._add_dfg_edge(
                            pvid, ident_vid, DfgType.SAME.value
                        )

    # -- 分析步骤 6：跨文件变量链接 -------------------------------------------

    def _analyze_cross_file_variables(self, language: str) -> None:
        """#6: 跨文件变量链接 — 对无 DFG 入边的 identifier，沿 import 链
        搜索被 include 文件中的同名变量，建立 cross_file DFG 边。

        支持语言语义：
        - PHP include: 被包含文件的代码在 parent 作用域执行，$变量直接流通
        - C/C++ #include: 预处理文本替换，全局变量声明跨文件可见
        - Ruby require: 模块加载，全局变量($前缀)和常量跨文件可见
        - Lua require/dofile: 模块加载，模块返回值通过赋值连接

        只处理文件级变量（不在函数体内的），函数局部变量不跨文件流通。
        """
        import os

        # 变量名过滤函数（按语言）
        def _is_global_var(name: str) -> bool:
            if language == "php":
                return name.startswith("$")
            elif language in ("c", "cpp"):
                # C/C++ 全局变量：不以特定前缀区分，但排除函数内局部变量
                # 排除明显不是变量的：数字、空、单字符运算符
                return bool(name) and name not in ("=", "+", "-", "*", "/", ")", "(", ";", ",", "{", "}", "[", "]")
            elif language == "ruby":
                return name.startswith("$") or name[0:1].isupper()  # $var or Constant
            elif language == "lua":
                # Lua 模块通过 return table 暴露接口，变量不自动跨文件可见
                # 只有显式全局变量（非 local）才有跨文件意义
                # 但 tree-sitter 中 local 难以从 identifier 层面区分
                # 暂时不做 Lua 跨文件变量链接（通过 _resolve_function 已覆盖参数传递）
                return False
            return False

        # ── Step 1: file_path → file_vid 映射 ──
        file_path_to_vid: dict[str, int] = {}
        for v in self.graph.vs:
            if self._vlabel[v.index] == NodeLabel.FILE.value:
                # file 节点的路径在 location 属性中
                fp = (
                    self._vlocation[v.index]
                    or self._vpath[v.index]
                    or self._vfile_path[v.index]
                )
                if fp:
                    file_path_to_vid[os.path.normpath(fp)] = v.index

        if not file_path_to_vid:
            return

        # ── Step 2: 按文件分组 identifier ──
        # file_vars[file_vid][var_name]["defined"] = [vid, ...]
        # file_vars[file_vid][var_name]["undefined"] = [vid, ...]
        file_vars: dict[int, dict[str, dict[str, list[int]]]] = \
            defaultdict(lambda: defaultdict(lambda: {"defined": [], "undefined": []}))

        for v in self.graph.vs:
            if self._vlabel[v.index] not in (
                NodeLabel.IDENTIFIER.value,
                NodeLabel.PARAMETER.value,
            ):
                continue
            vname = self._vname[v.index]
            if not _is_global_var(vname):
                continue  # 按语言规则过滤变量名

            # 直接用 identifier 的 file_path 属性确定所属文件
            # （不依赖 _get_scope_parent，因为 identifier 可能没有 own/ast 入边）
            v_fp = self._vfile_path[v.index] or self._vpath[v.index]
            if not v_fp:
                continue
            norm_v_fp = os.path.normpath(v_fp)
            file_vid = file_path_to_vid.get(norm_v_fp)
            if file_vid is None:
                continue

            # 检查是否有 DFG 入边（含已累积未 flush 的）
            has_dfg_in = self._has_edge_to(v.index, "dfg") \
                or v.index in self._dfg_tgt_set

            cat = "defined" if has_dfg_in else "undefined"

            # C/C++/PHP: 函数内变量不参与跨文件链接。
            # - defined: 函数局部变量（$query inside a function）不应流向其他文件。
            #   PHP include 语义中，被包含文件的函数作用域是封闭的，
            #   同名局部变量不应与包含方的全局变量建立 DFG 边。
            # - undefined: 函数内未定义变量保留（可能是引用全局/超全局变量）。
            if language in ("c", "cpp", "php"):
                in_function = False
                for eid in self.graph.incident(v.index, mode="in"):
                    e = self.graph.es[eid]
                    elabel = self._elabel[e.index]
                    if elabel in (EdgeLabel.OWN.value, EdgeLabel.AST.value):
                        ancestor = e.source
                        visited_scope = {v.index}
                        while ancestor is not None and ancestor not in visited_scope:
                            visited_scope.add(ancestor)
                            alabel = self._vlabel[ancestor]
                            if alabel == NodeLabel.FUNCTION.value:
                                in_function = True
                                break
                            if alabel == NodeLabel.FILE.value:
                                break
                            found_up = False
                            for eid2 in self.graph.incident(ancestor, mode="in"):
                                e2 = self.graph.es[eid2]
                                if self._elabel[e2.index] in (
                                    EdgeLabel.OWN.value, EdgeLabel.AST.value
                                ):
                                    ancestor = e2.source
                                    found_up = True
                                    break
                            if not found_up:
                                break
                        break
                if in_function and cat == "defined":
                    cat = "local"  # 函数内已定义变量，不作为跨文件链接源

            if cat in ("defined", "undefined"):
                file_vars[file_vid][vname][cat].append(v.index)

        # 保存供 _resolve_import_targets 使用（策略 2）
        self._cross_file_vars = file_vars

        # ── Step 3: 遍历 import 节点，构建 parent → targets 映射 ──
        import_types = {"include", "require", "require_once", "include_once"}
        parent_to_targets: dict[int, set[int]] = defaultdict(set)

        for v in self.graph.vs:
            if self._vlabel[v.index] != "import":
                continue
            if self._vtype[v.index] not in import_types:
                continue

            import_vid = v.index
            import_fp = self._vfile_path[v.index] or self._vpath[v.index]
            if not import_fp:
                continue
            norm_import_fp = os.path.normpath(import_fp)
            parent_vid = file_path_to_vid.get(norm_import_fp)
            if parent_vid is None:
                continue

            target_vids = self._resolve_import_targets(
                import_vid, import_fp, file_path_to_vid
            )
            for tv in target_vids:
                parent_to_targets[parent_vid].add(tv)

        # ── Step 4: 链接同名变量 ──
        processed: set[tuple[int, int]] = set()
        cross_count = 0
        for parent_vid, target_vids in parent_to_targets.items():
            parent_vars = file_vars.get(parent_vid, {})
            for target_vid in target_vids:
                if (parent_vid, target_vid) in processed:
                    continue
                processed.add((parent_vid, target_vid))

                target_vars = file_vars.get(target_vid, {})
                # target 文件中 defined → parent 文件中 undefined 同名变量
                for var_name, target_cats in target_vars.items():
                    target_defined = target_cats.get("defined", [])
                    parent_undefined = parent_vars.get(
                        var_name, {}
                    ).get("undefined", [])

                    for t_vid in target_defined:
                        for p_vid in parent_undefined:
                            self._add_dfg_edge(
                                t_vid, p_vid, DfgType.CROSS_FILE.value
                            )
                            cross_count += 1

        if cross_count:
            logger.info(
                "[DataFlowBuilder] Cross-file links: %d edges for %d file pairs",
                cross_count, len(processed),
            )

        # ── Step 4b: 共享 include 文件的 parent 之间变量链接 ──
        # C/C++ 语义：变量定义在 .c 文件，声明(extern)在 .h 文件。
        # 两个 .c 文件通过共同 #include 同一 .h 文件关联。
        # 需要：parent A 的 defined → parent B 的 undefined（共享同一 target）
        if language in ("c", "cpp"):
            target_to_parents: dict[int, set[int]] = defaultdict(set)
            for parent_vid, target_vids in parent_to_targets.items():
                for tv in target_vids:
                    target_to_parents[tv].add(parent_vid)

            shared_pairs: set[tuple[int, int]] = set()
            for target_vid, parents in target_to_parents.items():
                if len(parents) < 2:
                    continue
                parent_list = list(parents)
                for i in range(len(parent_list)):
                    for j in range(i + 1, len(parent_list)):
                        a, b = parent_list[i], parent_list[j]
                        pair = (min(a, b), max(a, b))
                        if pair not in shared_pairs:
                            shared_pairs.add(pair)
                            a_vars = file_vars.get(a, {})
                            b_vars = file_vars.get(b, {})
                            for var_name, a_cats in a_vars.items():
                                a_defined = a_cats.get("defined", [])
                                b_undefined = b_vars.get(
                                    var_name, {}
                                ).get("undefined", [])
                                for a_vid in a_defined:
                                    for b_vid in b_undefined:
                                        self._add_dfg_edge(
                                            a_vid, b_vid, DfgType.CROSS_FILE.value
                                        )
                                        cross_count += 1
                            # Reverse direction too
                            for var_name, b_cats in b_vars.items():
                                b_defined = b_cats.get("defined", [])
                                a_undefined = a_vars.get(
                                    var_name, {}
                                ).get("undefined", [])
                                for b_vid in b_defined:
                                    for a_vid in a_undefined:
                                        self._add_dfg_edge(
                                            b_vid, a_vid, DfgType.CROSS_FILE.value
                                        )
                                        cross_count += 1

            if cross_count:
                logger.info(
                    "[DataFlowBuilder] Shared-include cross-file links: %d additional edges for %d shared targets",
                    cross_count, len(shared_pairs),
                )

    def _resolve_import_targets(
        self, import_vid: int, parent_fp: str,
        file_path_map: dict[str, int],
        _visited: set[int] | None = None,
    ) -> list[int]:
        """解析 import 节点的目标文件，返回 target file_vid 列表。

        Case A — 静态路径: arg 是 operator (binary_op/concat)，trace 字符串
                 叶子拼出路径，normpath 后精确匹配。
        Case B — 动态路径: arg 是 identifier（如 include($file)），
                 收集同一 parent 文件中所有 import 的已知目标作为候选。
        """
        import os

        arg_vids = self._get_ast_children(import_vid, role="arg")
        parent_dir = os.path.dirname(parent_fp)

        # 防止循环递归（同文件 import 链可能互相引用）
        if _visited is None:
            _visited = set()
        if import_vid in _visited:
            return []
        _visited.add(import_vid)

        # Case S: source 属性直接提供路径（C/C++ #include "utils.h"）
        # C/C++ import 节点没有 ast[arg] 子节点，路径存在 source 属性中
        if not arg_vids:
            source = self._vsource[import_vid]
            if source:
                resolved = os.path.normpath(os.path.join(parent_dir, source))
                vid = file_path_map.get(resolved)
                if vid is not None:
                    return [vid]
                return self._fuzzy_match_file(source, file_path_map)
            return []

        arg_vid = arg_vids[0]
        arg_v = self.graph.vs[arg_vid]
        arg_label = self._vlabel[arg_v.index]
        arg_type = self._vtype[arg_v.index]


        # Case A: 拼接路径（binary_op / concat）
        if arg_label == NodeLabel.OPERATOR.value and arg_type in (
            "binary_op", "concat",
        ):
            parts = self._trace_concat_strings(arg_vid)
            if parts:
                joined = "".join(parts)
                resolved = os.path.normpath(os.path.join(parent_dir, joined))
                vid = file_path_map.get(resolved)
                if vid is not None:
                    return [vid]
                return self._fuzzy_match_file(joined, file_path_map)

        # Case B: 动态 include（arg 是 identifier/其他）
        # 策略 1: 收集同一 parent 文件中所有 import 的已知目标
        import_types = {"include", "require", "require_once", "include_once"}
        norm_parent = os.path.normpath(parent_fp)
        candidates: set[int] = set()
        for v in self.graph.vs:
            if self._vlabel[v.index] != "import":
                continue
            if self._vtype[v.index] not in import_types:
                continue
            v_fp = self._vfile_path[v.index] or self._vpath[v.index]
            if os.path.normpath(v_fp) != norm_parent:
                continue
            # 递归 resolve（边界：静态 import 返回结果，不再递归）
            child_arg_vids = self._get_ast_children(v.index, role="arg")
            if child_arg_vids:
                ca = self.graph.vs[child_arg_vids[0]]
                if (self._vlabel[ca.index] == NodeLabel.OPERATOR.value
                        and self._vtype[ca.index] in ("binary_op", "concat")):
                    resolved = self._resolve_import_targets(
                        v.index, v_fp, file_path_map, _visited
                    )
                    for r in resolved:
                        candidates.add(r)

        # 策略 2: 动态 include 变量的同名候选
        # include($file) → $file 在 target 文件中有 DFG 入边
        # 注意：策略 1 的 fuzzy match 可能返回大量误匹配，策略 2 始终追加
        if arg_label == NodeLabel.IDENTIFIER.value:
            var_name = self._vname[arg_v.index]
            if var_name.startswith("$"):
                cross_vars = getattr(self, "_cross_file_vars", {})
                parent_vid = file_path_map.get(norm_parent)
                for other_fvid, varmap in cross_vars.items():
                    if parent_vid is not None and other_fvid == parent_vid:
                        continue  # 跳过 parent 自己
                    for vn, cats in varmap.items():
                        if vn == var_name and cats.get("defined"):
                            candidates.add(other_fvid)
                            break  # 每个文件最多一个

        return list(candidates)

    def _trace_concat_strings(self, vid: int) -> list[str]:
        """递归 trace ast 子节点，提取字符串叶子，返回有序列表。

        用于解析 include 路径拼接，如:
        DVWA_WEB_PAGE_TO_ROOT . 'dvwa/includes/dvwaPage.inc.php'
        → ['dvwa/includes/dvwaPage.inc.php']  (跳过常量部分)

        const type=string 的 name 带引号，需要 strip。
        const type=constant 无法静态求值，跳过。
        """
        result: list[str] = []
        for child_vid in self._edges_from(vid, "ast"):
            child = self.graph.vs[child_vid]
            child_label = self._vlabel[child.index]
            child_type = self._vtype[child.index]
            child_name = self._vname[child.index]

            if child_label == "const" and child_type == "string":
                # name 带引号，如 "'path.php'" → "path.php"
                stripped = child_name.strip("'\"")
                result.append(stripped)
            elif (child_label == NodeLabel.OPERATOR.value
                  and child_type in ("binary_op", "concat")):
                result.extend(self._trace_concat_strings(child_vid))
            # const type=constant / identifier type=variable 等无法静态求值，跳过

        return result

    def _fuzzy_match_file(
        self, partial_path: str, file_path_map: dict[str, int],
    ) -> list[int]:
        """模糊匹配文件路径 — 用 basename 或后缀匹配。

        支持 Ruby/Lua 的 require 'module' 无扩展名模式：
        partial_path='config' 能匹配 'config.rb'（去掉目标文件扩展名后比较）。
        """
        import os
        basename = os.path.basename(partial_path)
        results: list[int] = []
        for fp, vid in file_path_map.items():
            if fp.endswith(basename) or fp.endswith(partial_path):
                results.append(vid)
            else:
                # 无扩展名匹配（Ruby require 'utils' → utils.rb）
                fp_base = os.path.basename(fp)
                dot_idx = fp_base.rfind(".")
                if dot_idx > 0 and fp_base[:dot_idx] == basename:
                    results.append(vid)
        return results[:5]

    # -- 分析步骤 5：内置知识 + 函数摘要传递 ----------------------------------

    def _analyze_builtin_and_summary(self, language: str) -> None:
        """#5: 内置知识 + 函数摘要传递。

        对支持的语言：
        - 检查 builtin_knowledge 中的 passthrough / param_flow 信息
        - 检查 function summary 中的 return_flow.dep_params 信息
        - 创建对应的 dfg 边

        内置知识按语言加载；函数摘要目前仅 PHP 使用。
        """
        # 延迟导入，避免非 Django 环境下的导入错误
        call_types = {
            OperatorType.CALL.value,
            OperatorType.STATIC_CALL.value,
            OperatorType.METHOD_CALL.value,
        }

        # 加载该语言的内置知识
        builtin_knowledge = self._load_builtin_knowledge(language)

        for v in self.graph.vs:
            if self._vlabel[v.index] != NodeLabel.OPERATOR.value:
                continue
            if self._vtype[v.index] not in call_types:
                continue

            vid = v.index

            # 获取被调用函数名
            callee_name = self._get_callee_name(vid)
            if not callee_name:
                continue

            # 获取调用参数（按 arg_index）
            arg_children = self._get_ast_children_by_arg_index(vid)

            # 先检查内置知识
            if builtin_knowledge and callee_name in builtin_knowledge:
                self._apply_builtin_knowledge(vid, callee_name, arg_children, builtin_knowledge)
            elif language == "php":
                # 再检查函数摘要（仅 PHP）
                self._apply_function_summary(vid, callee_name, arg_children)

    # -- 辅助方法：边写入 -----------------------------------------------------

    def _same_variable_slot(self, src, tgt):
        if self._language == "typescript":
            return _vattr(self.graph.vs[src], "ts_slot", None) == _vattr(self.graph.vs[tgt], "ts_slot", None)
        if self._language != "java":
            return True
        return self._java_slots.get(src) == self._java_slots.get(tgt) and (
            self._java_fields.get(src) == self._java_fields.get(tgt))

    def _add_dfg_edge(self, src: int, tgt: int, dfg_type: str) -> None:
        """累积一条 dfg 边（set 自动去重）。"""
        if src == tgt:
            return
        if (self._language == "csharp" and dfg_type == DfgType.SAME.value
                and _vattr(self.graph.vs[tgt], "cs_binding", "")):
            return
        if (self._language == "cpp" and dfg_type == DfgType.SAME.value
                and _vattr(self.graph.vs[tgt], "cpp_binding", "")):
            return
        if (self._language == "ruby" and dfg_type == DfgType.SAME.value
                and _vattr(self.graph.vs[tgt], "ruby_binding", "")):
            return
        if (self._language == "rust" and dfg_type == DfgType.SAME.value
                and _vattr(self.graph.vs[tgt], "rust_binding", "")):
            return
        # Go 已在词法块内完成声明和读取，禁止同名回退引入未来或已退出块的定义。
        if (self._language == "go" and dfg_type == DfgType.SAME.value
                and _vattr(self.graph.vs[tgt], "go_binding", "")):
            return
        # Kotlin 声明左端只接收初始化结果；同名外层变量只可作为右侧读点的来源。
        if (self._language == "kotlin" and dfg_type == DfgType.SAME.value
                and self._vlabel[tgt] == NodeLabel.IDENTIFIER.value
                and self._vraw_type[tgt] == "property_declaration"):
            return
        if (self._language in ("typescript", "kotlin") and dfg_type == DfgType.SAME.value
                and _vattr(self.graph.vs[tgt], "updated_read", "") in (True, "True")):
            return
        # 内建读取不能接收已退出作用域的同名定义，仍保留它作为实参的求值边。
        if (self._language == "javascript" and dfg_type == DfgType.SAME.value
                and self._vname[tgt] == "undefined"
                and _vattr(self.graph.vs[tgt], "undefined_origin", "") == "builtin"):
            return
        if (self._language in ("java", "typescript") and dfg_type == DfgType.SAME.value
                and self._vname[src] == self._vname[tgt] and not self._same_variable_slot(src, tgt)):
            return
        edge = (src, tgt, dfg_type)
        if edge not in self._dfg_edges:
            self._dfg_edges.add(edge)
            self._dfg_tgt_set.add(tgt)

    def _apply_dfg_edges(self) -> None:
        """将累积的 dfg 边批量写入 igraph Graph。"""
        if not self._dfg_edges:
            return

        edge_list = [(src, tgt) for src, tgt, _ in self._dfg_edges]
        edge_labels = [EdgeLabel.DFG.value] * len(edge_list)
        edge_types = [dfg_type for _, _, dfg_type in self._dfg_edges]

        self.graph.add_edges(
            edge_list,
            attributes={"label": edge_labels, "type": edge_types},
        )

    # -- 辅助方法：图遍历查询 -------------------------------------------------

    def _get_ast_children(self, vid: int, role: str | None = None) -> list[int]:
        """获取从 vid 出发的 ast 边目标顶点，可按 role 过滤。

        Args:
            vid: 源顶点索引。
            role: 可选，ast 边的 role 属性值。

        Returns:
            目标顶点索引列表。
        """
        result = []
        for eid in self.graph.incident(vid, mode="out"):
            e = self.graph.es[eid]
            if self._elabel[e.index] != EdgeLabel.AST.value:
                continue
            if role is not None and self._erole[e.index] != role:
                continue
            result.append(e.target)
        return result

    def _get_ast_children_by_arg_index(self, vid: int) -> dict[int, int]:
        """获取调用节点的所有 arg 子节点，返回 {arg_index: child_vid} 映射。"""
        result: dict[int, int] = {}
        ordered: list[int] = []
        for eid in self.graph.incident(vid, mode="out"):
            e = self.graph.es[eid]
            if self._elabel[e.index] != EdgeLabel.AST.value:
                continue
            if self._erole[e.index] != AstRole.ARG.value:
                continue
            ordered.append(e.target)
            arg_index = self._earg_index[e.index]
            if arg_index is not None:
                result[int(arg_index)] = e.target
        # Fix 35c: when the normalizer never wrote arg_index (Rust
        # chained/associated calls like Store::fetch_remote_manifest(a, b)),
        # fall back to edge insertion order -- normalizer emits arg edges in
        # source order, so the Nth arg edge IS parameter N.  CVE-2026-95634:
        # without this, param-passing built no arg->param dfg edge and the
        # SSRF route (ext_ref -> url -> http::Request::get) was invisible.
        if not result and ordered:
            result = {idx: t for idx, t in enumerate(ordered)}
        return result

    def _get_own_children(self, vid: int, index: int | None = None) -> list[int]:
        """获取从 vid 出发的 own 边目标顶点，可按 index 过滤。

        Args:
            vid: 源顶点索引。
            index: 可选，own 边的 index 属性值。

        Returns:
            目标顶点索引列表。
        """
        result = []
        for eid in self.graph.incident(vid, mode="out"):
            e = self.graph.es[eid]
            if self._elabel[e.index] not in (EdgeLabel.OWN.value, EdgeLabel.AST.value):
                continue
            if index is not None and self._eindex_attr[e.index] != index:
                continue
            result.append(e.target)
        return result

    def _get_own_children_by_index(self, vid: int) -> dict[int, int]:
        """获取函数定义的参数节点，返回 {own_index: child_vid} 映射。

        注意：只返回 label=parameter 的子节点，避免 body stmts 的 own index
        与 parameter index 冲突。
        """
        result: dict[int, int] = {}
        for eid in self.graph.incident(vid, mode="out"):
            e = self.graph.es[eid]
            if self._elabel[e.index] not in (EdgeLabel.OWN.value, EdgeLabel.AST.value):
                continue
            idx = self._eindex_attr[e.index]
            if idx is not None and idx != "":
                # 只取 parameter 子节点
                target_label = self._vlabel[e.target]
                if target_label == NodeLabel.PARAMETER.value:
                    result[int(idx)] = e.target
        return result

    def _get_own_children_by_label(self, vid: int, child_label: str) -> list[int]:
        """获取从 vid 出发的 own 边中指定标签的子顶点。"""
        result = []
        for eid in self.graph.incident(vid, mode="out"):
            e = self.graph.es[eid]
            if self._elabel[e.index] not in (EdgeLabel.OWN.value, EdgeLabel.AST.value):
                continue
            target_label = self._vlabel[e.target]
            if target_label == child_label:
                result.append(e.target)
        return result

    def _has_function_body(self, vid: int) -> bool:
        """检查函数节点是否拥有 own/ast 子节点（真正定义，而非占位节点）。

        与 _get_own_children_by_index 不同，后者只返回带 index 属性的参数子节点；
        本方法检查任意 own/ast 子节点——参数、body 语句、return 节点等。
        这样可正确识别无参函数，以及 own 边缺少 index 属性的函数。
        """
        got = self._has_body_memo.get(vid)
        if got is not None:
            return got
        result = False
        for eid in self.graph.incident(vid, mode="out"):
            e = self.graph.es[eid]
            if self._elabel[e.index] in (EdgeLabel.OWN.value, EdgeLabel.AST.value):
                result = True
                break
        self._has_body_memo[vid] = result
        return result

    def _get_cg_target(self, vid: int) -> Optional[int]:
        """获取从调用 operator 出发的 use/callee 边的目标函数顶点。

        Returns:
            函数顶点索引，若无相关边则返回 None。
        """
        for eid in self.graph.incident(vid, mode="out"):
            e = self.graph.es[eid]
            if self._elabel[e.index] == EdgeLabel.USE.value:
                return e.target
        if self._language == "python" and _vattr(self.graph.vs[vid], "incomplete_callable", False):
            return None
        if self._language == "java" and self._vraw_type[vid] == "MethodInvocation":
            # 未确定方法时不能把调用名当成声明重新按名字解析。
            return None
        # JS 等语言用 ast[role=callee] 而非 use 边
        callee_vids = self._ast_role_from.get((vid, "callee"), [])
        if callee_vids:
            return callee_vids[0]
        return None

    def _get_cg_targets(self, vid: int) -> list[int]:
        """Fix 97 (CVE-2026-29080): 调用 operator 的全部 use 目标。

        python duck-typing 多目标虚分发（use.py Fix 97）会让一个调用
        点持有多条 use 边；绑定实参/回传返回值时必须遍历每个目标。
        单目标时与 _get_cg_target 行为一致。
        """
        targets: list[int] = []
        for eid in self.graph.incident(vid, mode="out"):
            e = self.graph.es[eid]
            if self._elabel[e.index] == EdgeLabel.USE.value:
                targets.append(e.target)
        if targets:
            # Fix 157k (CVE-2026-124444): indirect-call placeholder →
            # alias fanout.  AliasBuilder resolves bodyless use targets
            # to real functions via alias edges, and the analyzer side
            # already follows those edges for CG traversal (graph_analyzer
            # _edge_out(*,"alias") sites) — the builder-side arg binding
            # and return propagation must too, or taint dies at every
            # indirect call: DataSet:133
            # ``$this->_phreezer->DataAdapter->Select($this->_sql)`` —
            # the use stub 'Select' aliases DataAdapter::Select but the
            # $this->_sql arg was never bound to its $sql param.
            expanded: list[int] = []
            seen: set[int] = set()
            for t in targets:
                if t not in seen:
                    seen.add(t)
                    expanded.append(t)
                if self._vlabel[t] != NodeLabel.FUNCTION.value:
                    continue
                if self._has_function_body(t):
                    continue
                # Fix 157k (perf): dict-lookup fanout (alias-out index
                # built once per phase) — the incident() scan was
                # quadratic on hub stubs ('array' 4913 out-edges × 4913
                # callers on the sparse tree).
                for tgt2 in self._alias_out_idx.get(t, ()):
                    if tgt2 not in seen:
                        seen.add(tgt2)
                        expanded.append(tgt2)
            return expanded
        if self._language == "python" and _vattr(self.graph.vs[vid], "incomplete_callable", False):
            return []
        if self._language == "java" and self._vraw_type[vid] == "MethodInvocation":
            # 未确定方法时不能把调用名当成声明重新按名字解析。
            return []
        # JS 等语言用 ast[role=callee] 而非 use 边
        return list(self._ast_role_from.get((vid, "callee"), []))

    def _get_cg_callers(self, func_vid: int) -> list[int]:
        """获取所有通过 use/callee 边调用 func_vid 的 operator 顶点。

        Returns:
            调用者顶点索引列表。
        """
        result = []
        for eid in self.graph.incident(func_vid, mode="in"):
            e = self.graph.es[eid]
            if self._elabel[e.index] == EdgeLabel.USE.value:
                result.append(e.source)
        # JS 等语言用 ast[role=callee]
        for (src_vid, role), tgt_vids in self._ast_role_from.items():
            if role == "callee" and func_vid in tgt_vids:
                result.append(src_vid)
        return result

    def _get_edges_by_label(self, label: str) -> list[int]:
        """获取指定标签的所有边 ID。"""
        result = []
        for e in self.graph.es:
            if self._elabel[e.index] == label:
                result.append(e.index)
        return result

    def _branch_ancestors_80(self, vid: int) -> set[int]:
        """Fix 80 (CVE-2026-32613): branch nodes enclosing ``vid`` (up to the
        nearest function/file scope, walking own/ast parents).  Used by the
        weak-update merge to decide whether a conditional re-assignment
        dominates a later use of the same variable.
        """
        out: set[int] = set()
        cur = vid
        for _ in range(24):
            pars = self._edges_to(cur, "own") or self._edges_to(cur, "ast")
            if not pars:
                break
            cur = pars[0]
            if self._vlabel[cur] == NodeLabel.BRANCH.value:
                out.add(cur)
            if self._vlabel[cur] in (NodeLabel.FUNCTION.value,
                                     NodeLabel.FILE.value):
                break
        return out

    def _get_scope_parent(self, vid: int) -> int | None:
        """沿 own/ast 边向上找到最近的 function/file 作用域节点。

        identifier 节点通常通过 ast 边挂在 operator 下，operator 再通过 own
        边挂在 function/file 下，因此需要同时遍历 own 和 ast 两种边。

        PHP method receiver ($obj in $obj->method()) 没有 ast 边连到
        method_call operator — 它只通过 member 边连到 callee property。
        对这类节点，沿 member/dfg 边间接找到关联的 operator，再向上找 scope。

        Args:
            vid: 任意节点的索引。

        Returns:
            作用域节点的索引（function 或 file），或 None。
        """
        cur = vid
        seen: set[int] = set()
        while cur is not None and cur not in seen:
            seen.add(cur)
            label = self._vlabel[cur]
            if label in (NodeLabel.FUNCTION.value, NodeLabel.FILE.value):
                return cur
            # 优先沿 own 边向上（operator → function/file）
            own_sources = self._edges_to(cur, "own")
            if own_sources:
                cur = own_sources[0]
            else:
                # 回退：沿 ast 边向上（identifier → operator）
                ast_sources = self._edges_to(cur, "ast")
                cur = ast_sources[0] if ast_sources else None
        # Fallback for nodes without ast/own parents (e.g. PHP method receiver):
        # try reaching an operator via member or dfg edges, then resume scope search.
        if cur is None:
            for edge_label in ("member", "dfg"):
                for nbr in self._edges_from(vid, edge_label):
                    if nbr == vid or nbr in seen:
                        continue
                    scope = self._scope_from_node(nbr, seen | {vid})
                    if scope is not None:
                        return scope
        # Final fallback: use file node from path
        node_path = self._vpath[vid]
        if node_path:
            return self._path_to_file_vid.get(node_path)
        return None

    def _closure_capture_allowed(self, scope_vid: int, name: str) -> bool:
        """Fix 78f (CVE-2026-41478): language gate for closure capture.

        Lexical capture holds for JS/TS, Python, Java (lambdas / anonymous
        classes capture effectively-final locals) and Go closures.  PHP is
        excluded: nested functions see nothing, and closures only capture
        variables listed in an explicit ``use (...)`` clause which the graph
        does not track — linking would fabricate DFG edges (FP risk).
        FILE-scope capture additionally requires JS/TS module semantics
        (PHP functions need ``global $x``; Python/Java file scope is not a
        function nesting level anyway).
        """
        lang = (self._language or "").lower()
        if lang in ("php",):
            return False
        if self._vlabel[scope_vid] == NodeLabel.FILE.value \
                and lang not in ("javascript", "typescript", "nodejs"):
            return False
        return True

    def _closure_scope_iter(self, vid: int):
        """Fix 78f (CVE-2026-41478): yield enclosing lexical scopes, innermost
        first.

        Walks the own/ast ancestor chain — in the normalized graph the own
        tree IS the lexical nesting relation, so each function/file node
        met on the way out is one closure level.  ``_get_scope_parent``
        cannot be reused here: it stops at the FIRST scope, while closure
        capture (a use inside ``db.withTransaction(async () => ...)`` reading
        an outer-route variable) needs every enclosing level.
        Bounded to 32 levels of nesting.
        """
        cur = vid
        seen = {cur}
        for _ in range(32):
            nxt = None
            for lbl in ("own", "ast"):
                parents = self._edges_to(cur, lbl)
                if parents:
                    nxt = parents[0]
                    break
            if nxt is None or nxt in seen:
                return
            seen.add(nxt)
            cur = nxt
            if self._vlabel[cur] in (NodeLabel.FUNCTION.value,
                                     NodeLabel.FILE.value):
                yield cur

    def _closure_defs_in_scope(self, scope_vid: int, name: str,
                               assign_lhs_vids: set[int]) -> list[int]:
        """Fix 78f (CVE-2026-41478): definition vids of ``name`` declared
        DIRECTLY in ``scope_vid`` (not in deeper nested functions — a
        sibling closure's locals are invisible to the capturing use).

        A candidate qualifies when (a) it names ``name``, (b) it is a
        definition site (assign LHS / declarator binding / parameter —
        i.e. member of ``assign_lhs_vids``), and (c) walking its own/ast
        ancestors, the first function/file node reached IS ``scope_vid``.
        """
        # lazy name → identifier-vid index (built once per builder run)
        idx = getattr(self, "_name_vids_idx", None)
        if idx is None:
            assert self.graph is not None
            idx = defaultdict(list)
            for v in self.graph.vs:
                if self._vlabel[v.index] in (
                        NodeLabel.IDENTIFIER.value,
                        NodeLabel.PARAMETER.value):
                    nm = self._vname[v.index]
                    if nm:
                        idx[nm].append(v.index)
            self._name_vids_idx = idx = dict(idx)
        out: list[int] = []
        for cand in idx.get(name, ()):
            if cand == scope_vid or cand not in assign_lhs_vids:
                continue
            cur = cand
            for _ in range(32):
                nxt = None
                for lbl in ("own", "ast"):
                    parents = self._edges_to(cur, lbl)
                    if parents:
                        nxt = parents[0]
                        break
                if nxt is None:
                    break
                cur = nxt
                lbl_val = self._vlabel[cur]
                if lbl_val in (NodeLabel.FUNCTION.value,
                               NodeLabel.FILE.value):
                    if cur == scope_vid:
                        out.append(cand)
                    break
        return out

    def _scope_from_node(self, vid: int, seen: set[int]) -> int | None:
        """Resume scope search from a node reached via member/dfg edges."""
        cur = vid
        while cur is not None and cur not in seen:
            seen.add(cur)
            label = self._vlabel[cur]
            if label in (NodeLabel.FUNCTION.value, NodeLabel.FILE.value):
                return cur
            own_sources = self._edges_to(cur, "own")
            if own_sources:
                cur = own_sources[0]
            else:
                ast_sources = self._edges_to(cur, "ast")
                cur = ast_sources[0] if ast_sources else None
        return None

    def _get_callee_name(self, vid: int) -> str:
        """获取调用 operator 的被调用函数名。

        优先从 ast[callee] 子节点获取 name，
        若无可尝试从 operator 的 name 属性获取。
        """
        callee_children = self._get_ast_children(vid, role=AstRole.CALLEE.value)
        if callee_children:
            return self._vname[callee_children[0]]
        # 回退：operator 节点的 name 属性
        return self._vname[vid]

    def _resolve_function(self, func_vid: int) -> int:
        """尝试将函数节点/identifier callee 解析到真正的定义。

        优先使用 fullname 精确匹配；fullname 无匹配时，仅在同作用域内
        用短名匹配，不做全局短名回退。

        Args:
            func_vid: 函数节点或 identifier callee 节点索引。

        Returns:
            解析后的函数定义节点索引。若无法解析，返回原始 func_vid。
        """
        # Fix 63c: memoized top level.
        got = self._resolve_fn_memo.get(func_vid)
        if got is not None:
            return got
        result = self._resolve_function_uncached(func_vid)
        self._resolve_fn_memo[func_vid] = result
        return result

    def _resolve_function_uncached(self, func_vid: int) -> int:
        # 检查是否已有 own 子节点（有则已经是真正的定义）
        if self._has_function_body(func_vid):
            return func_vid

        node = self.graph.vs[func_vid]
        func_fullname = self._vfullname[node.index]
        func_name = self._vname[node.index]

        # 查找 func_vid 所在的父作用域（memoized: Fix 63c — use `in`,
        # a cached None means "no parent", not "not queried"）
        if func_vid in self._parent_memo:
            parent_vid = self._parent_memo[func_vid]
        else:
            parent_vid = None
            for eid in self.graph.incident(func_vid, mode="in"):
                e = self.graph.es[eid]
                elabel = self._elabel[e.index]
                if elabel in (EdgeLabel.OWN.value, EdgeLabel.AST.value):
                    parent_vid = e.source
                    break
            self._parent_memo[func_vid] = parent_vid

        # 优先 fullname 精确匹配
        if func_fullname:
            candidates = self._func_fullname_index.get(func_fullname, [])
            for vid in candidates:
                if vid != func_vid and self._has_function_body(vid):
                    return vid

        # fullname 无匹配时，仅在同作用域内用短名匹配（不做全局回退）
        if func_name:
            candidates = self._func_name_index.get(func_name, [])
            if parent_vid is not None:
                for vid in candidates:
                    if vid != func_vid and self._has_function_body(vid):
                        for eid2 in self.graph.incident(vid, mode="in"):
                            e2 = self.graph.es[eid2]
                            if self._elabel[e2.index] in (
                                EdgeLabel.OWN.value, EdgeLabel.AST.value
                            ) and e2.source == parent_vid:
                                return vid

        return func_vid

    def _find_class_ctor(self, stub_vid: int) -> Optional[int]:
        """Fix 96d (CVE-2026-29080): body-less use target whose NAME matches
        a class node in the graph → that class's ``__init__`` function vid.

        ``FilterEngine(filters)`` is a plain call whose use target is a
        placeholder function node named like the class; class nodes carry
        label=class and are invisible to the function index, so without
        this redirect the call args were never bound to ``__init__``
        params and taint died at the constructor call site.  Python-only;
        first definition of a class name wins (module-level uniqueness is
        the common case, duplicates keep the scan conservative).
        """
        if self._class_ctor_index is None:
            idx: dict[str, int] = {}
            # Fix 157j (CVE-2026-124444): php new-op redirect needs
            # __construct (python keeps __init__).  Java never reaches
            # this helper (143r owns java ctor enrich).
            ctor_name = "__init__" if self._language == "python" else "__construct"
            for v in self.graph.vs:
                if self._vlabel[v.index] != NodeLabel.CLASS.value:
                    continue
                cname = self._vname[v.index]
                if not cname or cname in idx:
                    continue
                for ch in self._edges_from(v.index, EdgeLabel.OWN.value):
                    if (self._vlabel[ch] == NodeLabel.FUNCTION.value
                            and self._vname[ch] == ctor_name):
                        idx[cname] = ch
                        break
            self._class_ctor_index = idx
        # Fix 157j: the php NEW op's use target is a placeholder whose
        # name is the quoted literal ("'DataSet'" with embedded quotes);
        # class nodes carry the bare name — strip quotes to match.
        stub_name = (self._vname[stub_vid] or "").strip("'\"")
        return self._class_ctor_index.get(stub_name)

    def _find_assign_lhs_for_callee(self, caller_vid: int) -> Optional[int]:
        """找到调用 operator 作为某个赋值语句 RHS 时的 LHS 顶点。

        场景：$result = foo($x)
        - assign operator → ast[rhs] → call operator (caller_vid)
        - assign operator → ast[lhs] → $result identifier

        我们需要找到包含 caller_vid 作为 rhs 子节点的 assign 节点的 lhs。

        Returns:
            LHS 顶点索引，若无则返回 None。
        """
        # 查找 incoming ast 边：caller_vid 是某个 operator 的 rhs
        for eid in self.graph.incident(caller_vid, mode="in"):
            e = self.graph.es[eid]
            if self._elabel[e.index] != EdgeLabel.AST.value:
                continue
            if self._erole[e.index] != AstRole.RHS.value:
                continue

            # e.source 是父节点（assign operator）
            parent_vid = e.source
            parent_label = self._vlabel[parent_vid]
            parent_type = self._vtype[parent_vid]

            if parent_label == NodeLabel.OPERATOR.value and parent_type == OperatorType.ASSIGN.value:
                # 获取该 assign 的 lhs
                lhs_nodes = self._get_ast_children(parent_vid, role=AstRole.LHS.value)
                if lhs_nodes:
                    return lhs_nodes[0]

        return None

    # -- 辅助方法：内置知识与函数摘要 -----------------------------------------

    def _load_builtin_knowledge(self, language: str) -> Optional[dict]:
        """加载指定语言的内置知识库。

        Args:
            language: 语言标识（如 "php"、"java"、"python"）。

        Returns:
            内置知识字典，若无对应语言或导入失败返回 None。
        """
        try:
            mod_path = f"core.core_engine.{language}.builtin_knowledge"
            import importlib
            mod = importlib.import_module(mod_path)
            return getattr(mod, 'KNOWLEDGE', None)
        except (ImportError, AttributeError):
            pass
        try:
            if language == "c":
                from core.graph.normalizers.c.builtin_knowledge import C_BUILTIN_KNOWLEDGE
                return C_BUILTIN_KNOWLEDGE
        except ImportError:
            pass
        return None

    def _is_safe_callee(self, callee: str, language: str) -> bool:
        """Check whether a callee is marked safe in builtin_knowledge.

        Queries the per-language builtin_knowledge dict.  The exact callee
        name is authoritative: when a QUALIFIED entry exists (e.g.
        "Object.entries", safe: False), the bare tail segment ("entries",
        Array.prototype iterator, safe: True) must NOT override it —
        short-name fallback only applies when no qualified entry exists
        (Fix 78, CVE-2026-41478: `for (const [k, v] of Object.entries(
        req.body.x))` lost its DFG edge because the tail lookup marked the
        call safe and severed source→binding).
        A function is "safe" when its knowledge entry has safe: True,
        meaning its return value is not user-controlled (sanitizer, type
        cast to non-string, framework config reader, etc.).
        """
        bk = self._load_builtin_knowledge(language)
        if not bk:
            return False
        entry = bk.get(callee)
        if entry is not None:
            return bool(entry.get("safe"))
        callee_tail = callee.rsplit("::", 1)[-1].rsplit(".", 1)[-1]
        if callee_tail != callee:
            entry = bk.get(callee_tail)
            if entry and entry.get("safe"):
                return True
        return False

    def _apply_builtin_knowledge(
        self,
        vid: int,
        callee_name: str,
        arg_children: dict[int, int],
        knowledge: dict,
    ) -> None:
        """根据内置知识的 passthrough / param_flow 创建 dfg 边。

        Args:
            vid: 调用 operator 顶点索引。
            callee_name: 被调函数名。
            arg_children: {arg_index: arg_vid} 参数映射。
            knowledge: KNOWLEDGE 字典。
        """
        entry = knowledge.get(callee_name, {})
        if not isinstance(entry, dict):
            return

        # safe 函数：返回值是安全的，不应有 DFG passthrough 边
        safe = entry.get("safe", False)

        # Fix 189a (CVE-2026-126429): param_flow (by-reference OUTPUT argument
        # written from an input argument) is independent of the return value.
        # ``preg_match`` is ``safe`` (int return) with ``param_flow {2: 1}``
        # — the ``$matches`` array holds substrings of ``$subject`` — and the
        # old early ``return`` on ``safe`` never applied it, so every
        # ``preg_match(..., $m)`` → ``$m[1]`` extraction chain was dead at the
        # matches use (OpenEMR PatientPortalPDFDocumentCreator: the raw
        # ``<style>`` block snatched via preg_match before HTMLPurifier and
        # re-attached after it never carried the request taint).  Only the
        # return-value passthrough is suppressed for safe functions.
        #
        # Scoped to php: in the php KNOWLEDGE table ``preg_match`` is the ONE
        # safe+param_flow entry.  The other languages' safe+param_flow entries
        # (java PreparedStatement.setString / HttpServletRequest.setAttribute /
        # ArrayList.add, python setattr, c mysql_real_escape_string &
        # PQescapeString conn) stay dormant on purpose — for the C escape
        # family the "output" arg holds the ENCODED string (applying the flow
        # would re-taint sanitized output), and the java bound-parameter
        # setters would taint the whole statement object from a safely bound
        # value.  Those need per-entry semantics, not this gate.
        if safe and self._language == "php":
            # param_flow: 参数间数据流映射 {输出参数索引: 输入参数索引或列表}
            # (safe entries only — non-safe entries go through the original
            # block below after the ``safe`` return)
            param_flow = entry.get("param_flow", {})
            if isinstance(param_flow, dict):
                for output_idx_str, input_idx in param_flow.items():
                    try:
                        output_idx = int(output_idx_str)
                        # input_idx 可以是 int（单参数）或 list/tuple（多参数合并）
                        if isinstance(input_idx, (list, tuple)):
                            input_vids = [arg_children.get(int(i)) for i in input_idx]
                        else:
                            input_vids = [arg_children.get(int(input_idx))]
                        output_vid = arg_children.get(output_idx)
                        if output_vid is None:
                            continue
                        for input_vid in input_vids:
                            if input_vid is not None and input_vid != output_vid:
                                self._add_dfg_edge(
                                    input_vid, output_vid, DfgType.FORWARD_SLICE.value
                                )
                    except (ValueError, TypeError):
                        continue

        if safe:
            return

        # passthrough: 返回值依赖哪些参数 → arg → operator（代表返回值）
        passthrough = entry.get("passthrough", [])
        if isinstance(passthrough, list):
            for param_idx in passthrough:
                arg_vid = arg_children.get(param_idx)
                if arg_vid is not None:
                    self._add_dfg_edge(
                        arg_vid, vid, DfgType.FORWARD_SLICE.value
                    )

        # param_flow: 参数间数据流映射 {输出参数索引: 输入参数索引或列表}
        param_flow = entry.get("param_flow", {})
        if isinstance(param_flow, dict):
            for output_idx_str, input_idx in param_flow.items():
                try:
                    output_idx = int(output_idx_str)
                    # input_idx 可以是 int（单参数）或 list/tuple（多参数合并）
                    if isinstance(input_idx, (list, tuple)):
                        input_vids = [arg_children.get(int(i)) for i in input_idx]
                    else:
                        input_vids = [arg_children.get(int(input_idx))]
                    output_vid = arg_children.get(output_idx)
                    if output_vid is None:
                        continue
                    for input_vid in input_vids:
                        if input_vid is not None and input_vid != output_vid:
                            self._add_dfg_edge(
                                input_vid, output_vid, DfgType.FORWARD_SLICE.value
                            )
                except (ValueError, TypeError):
                    continue

    def _apply_function_summary(
        self,
        vid: int,
        callee_name: str,
        arg_children: dict[int, int],
    ) -> None:
        """根据函数摘要的 return_flow.dep_params 创建 dfg 边。

        先检查 graph vertex 属性（由 build_function_summaries 写入），
        再 fallback 到 summary_generator。

        Args:
            vid: 调用 operator 顶点索引。
            callee_name: 被调函数名。
            arg_children: {arg_index: arg_vid} 参数映射。
        """
        from utils.igraph_compat import _vattr

        # ── 优先使用 graph vertex 属性 ──
        # build_function_summaries 写入 func_summary_type 和
        # func_summary_pt (passthrough params list)。如果 summary_type=safe，
        # 不创建任何 DFG 边（返回值不依赖参数）。
        _use_edge = self.graph.es.select(_target=vid, label="use")
        for e in _use_edge:
            func_vid = e.source
            if func_vid < self.graph.vcount():
                fv = self.graph.vs[func_vid]
                if _vattr(fv, "label", "") == "function":
                    fst = _vattr(fv, "func_summary_type", "")
                    if fst == "safe":
                        return  # safe → no DFG edge
                    if fst == "passthrough":
                        pt_list = _vattr(fv, "func_summary_pt", [])
                        if isinstance(pt_list, list):
                            for param_idx in pt_list:
                                arg_vid = arg_children.get(param_idx)
                                if arg_vid is not None:
                                    self._add_dfg_edge(
                                        arg_vid, vid, DfgType.FORWARD_SLICE.value
                                    )
                        return  # handled via graph attribute

        # ── Fallback: summary_generator (legacy) ──
        try:
            from core.core_engine.php.summary_generator import lookup_summary
        except ImportError:
            return

        summary = lookup_summary(callee_name)
        if summary is None:
            return

        # 遍历所有 return_flow 条目，提取 dep_params
        for flow_item in summary.return_flow:
            dep_params = getattr(flow_item, "dep_params", [])
            if not dep_params:
                continue

            # 对 dep_params 中的每个参数位置，创建 arg → operator 的 dfg 边
            for param_idx in dep_params:
                arg_vid = arg_children.get(param_idx)
                if arg_vid is not None:
                    self._add_dfg_edge(
                        arg_vid, vid, DfgType.FORWARD_SLICE.value
                    )
