"""UseEdgeBuilder — derives call operator → function use edges from AST.

Runs after DFG builder (needs dfg edges for receiver type resolution).
Before CG builder (cg builder depends on use edges).

This builder replaces the per-normalizer use edge generation that
previously ran during AST mapping (phase 1).  Moving to phase 2
enables:

- Receiver type resolution using java_type / dtype attributes set
  during normalization (field/variable declarations).
- DFG backward tracing for receiver types (assigned from method
  calls or other variables).
- Correct ``fullname`` on external function nodes (e.g.
  ``Unmarshaller.unmarshal`` instead of ``this.um.unmarshal``).
- Future extensibility (return type inference, cross-file resolution).
"""

from __future__ import annotations

import json

import logging
import os
import re
import sys
from collections import defaultdict
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import igraph as ig

from core.graph.edge_builders.base import BaseEdgeBuilder
from core.graph.node_edge_schema import (
    EdgeLabel,
    FunctionType,
    ImportType,
    NodeLabel,
    OperatorType,
    CgCallType,
)
from utils.igraph_compat import _vattr
from core.graph.semantic_view import java_update_target

logger = logging.getLogger(__name__)

_CALL_TYPES = {
    OperatorType.CALL.value,
    OperatorType.STATIC_CALL.value,
    OperatorType.METHOD_CALL.value,
    OperatorType.NEW.value,
}


class UseEdgeBuilder(BaseEdgeBuilder):
    """Derive call→function use edges with receiver type resolution.

    For each call/static_call/method_call operator node:
      1. Extract callee method name from ast[callee] edges.
      2. Determine receiver type (java_type/dtype) for method calls:
         a. Check identifier nodes along callee/member chain.
         b. Trace DFG backward (up to 5 hops) for assignment sources.
      3. Build qualified fullname = ``Type.method`` when type found.
      4. Find or create target function node and add use edge.
    """

    def _index_declarations(self, graph, language, *, annotate):
        # Fix 190e: language for the receiver-type helpers (java-gated
        # factory-call receiver resolution in _resolve_chain_receiver_type).
        self._lang = language or ""

        # ── 预构建边索引：O(E) 一次遍历，替代后续所有 es.select() ──
        self._ast_src_from: dict[int, list[tuple[int, str]]] = defaultdict(list)
        self._ast_to: dict[int, list[tuple[int, str]]] = defaultdict(list)
        self._member_to: dict[int, list[int]] = defaultdict(list)
        self._own_to: dict[int, list[int]] = defaultdict(list)
        self._dfg_to: dict[int, list[int]] = defaultdict(list)
        self._incoming_to: dict[int, list[int]] = defaultdict(list)
        # use 边索引（已存在的 use 边，用于去重）
        self._use_pairs: set[tuple[int, int]] = set()
        # Fix 97: python 同名有体函数索引（懒构建，duck-typing 虚分发）
        self._py_dispatch_idx: dict[str, list[int]] | None = None
        # Fix 192d (CVE-2026-40114): python 每文件「外部 import 绑定名」索引（懒构建）
        self._py_ext_import_names: dict[str, set[str]] | None = None
        # Fix 155c (CVE-2026-61649): php 同名类方法索引（懒构建，
        # dynamic-new 接收者虚拟分发 fan）
        self._php_dynnew_idx: dict[str, list[int]] | None = None
        # Fix 155c: 接收者回溯撞见 new op 的标记（每次 receiver 解析前重置）
        self._recv_saw_new = False
        # Fix 137g: java 接口虚分发 — implements 关系（cr g 边 class→external class）
        # 与 接口方法判定缓存（target_vid → 接口名或 ''）
        self._iface_implementors: dict[str, set[str]] = defaultdict(set)
        self._iface_of_target: dict[int, str] = {}
        # Fix 143a (CVE-2026-129448): java class-hierarchy indexes —
        # extends-only child→parent map (super-call walks), and the set of
        # corpus class-declaration names (virtual-dispatch fan gating).
        self._cls_extends: dict[str, str] = {}
        self._cls_decl_names: set[str] = set()
        self._subtype_closure_cache: dict[str, tuple[str, ...]] = {}
        # Fix 203e (CVE-2026-133679): populated by the edge loop below —
        # MUST exist before that loop runs (init-order: these used to live
        # next to the function-index section, which is after the loop, and
        # the AttributeError silently skipped the whole builder).
        self._func_fullname_multi: dict[str, list[int]] = {}
        self._fn_params: dict[int, list[int]] = defaultdict(list)

        # ── 预缓存节点属性 — 避免 15s+ 的 _vattr/graph.vs 开销 ──
        n = graph.vcount()
        self._vlabel: list[str] = [""] * n
        self._vname: list[str] = [""] * n
        self._vtype: list[str] = [""] * n
        self._vpath: list[str] = [""] * n
        self._vlineno: list[int] = [0] * n
        self._vfile_path: list[str] = [""] * n
        self._vis_external: list[bool] = [False] * n
        self._vfullname: list[str] = [""] * n
        self._java_classes = {}
        self._java_methods = defaultdict(list)
        self._java_access = {}
        self._java_owners = {}
        self._java_final = set()
        self._java_abstract = set()
        self._java_override_declarations = {}
        self._java_dispatch_signatures = {}
        self._java_incomplete_bases = set()
        self._java_bases = defaultdict(set)
        self._java_base_cache = {}
        self._java_imports = defaultdict(lambda: defaultdict(set))
        self._java_packages = {}
        self._java_unit_types = defaultdict(set)
        self._java_package_types = defaultdict(set)
        self._java_bounds = {}
        self._java_parent_args = {}
        self._java_edge_args = defaultdict(set)
        self._java_environments = {}
        self._java_receiver_args = {}
        self._java_fields = defaultdict(list)
        self._java_varargs = set()
        self._vjava_type: list[str] = [""] * n
        self._vdtype: list[str] = [""] * n
        self._vtype_hint: list[str] = [""] * n
        self._vreturn_type: list[str] = [""] * n
        self._vvalue: list[str] = [""] * n
        python_origins = {}
        self._vraw_type: list[str] = [""] * n
        for v in graph.vs:
            i = v.index
            self._vlabel[i] = _vattr(v, "label", "")
            self._vname[i] = _vattr(v, "name", "")
            self._vtype[i] = _vattr(v, "type", "")
            self._vpath[i] = _vattr(v, "path", "")
            self._vlineno[i] = _vattr(v, "lineno", 0) or 0
            self._vfile_path[i] = _vattr(v, "file_path", "") or ""
            self._vis_external[i] = _vattr(v, "is_external", False)
            self._vfullname[i] = _vattr(v, "fullname", "") or ""
            self._vjava_type[i] = _vattr(v, "java_type", "") or ""
            self._vdtype[i] = _vattr(v, "dtype", "") or ""
            self._vtype_hint[i] = _vattr(v, "type_hint", "") or ""
            self._vreturn_type[i] = _vattr(v, "return_type", "") or ""
            self._vvalue[i] = _vattr(v, "value", "") or ""
            self._vraw_type[i] = _vattr(v, "raw_type", "") or ""
            if language == "python" and self._vraw_type[i] in ("FunctionDef", "AsyncFunctionDef"):
                python_origins[self._vfile_path[i], _vattr(v, "syntax_origin", "")] = i

            if self._vlabel[i] == "class" and not self._vis_external[i] and _vattr(v, "language", "") == "java":
                path = self._vfile_path[i]
                package = _vattr(v, "java_package", None)
                self._java_packages[path] = package
                self._java_unit_types[path].add(self._vname[i])
                if package is not None:
                    self._java_package_types[package].add(self._vname[i])
                    self._java_classes[_vattr(v, "java_declared_type", "")] = i
                self._java_parent_args[_vattr(v, "java_declared_type", self._vname[i])] = json.loads(_vattr(v, "java_parent_args", "") or "[]")
            if self._vraw_type[i] == "FieldDeclaration" and language == "java":
                self._java_fields[_vattr(v, "java_owner", ""), self._vname[i]].append(i)
            if self._vraw_type[i] == "MethodInvocation" and language == "java":
                args = json.loads(_vattr(v, "java_receiver_args", "") or "[]")
                if args:
                    self._java_receiver_args[i] = (_vattr(v, "java_receiver_type", ""), args)
            if self._vraw_type[i] == "Import" and _vattr(v, "language", "") == "java":
                kind = _vattr(v, "java_import_kind", "")
                self._java_imports[self._vfile_path[i]][kind].add(_vattr(v, "source", ""))
            if self._vlabel[i] in ("class", "function"):
                if _vattr(v, "java_varargs", "") == "True":
                    self._java_varargs.add(i)
                bounds = _vattr(v, "java_bounds", None)
                if bounds and bounds != "{}":
                    self._java_bounds[i] = json.loads(bounds)

        for e in graph.es:
            elabel = _vattr(e, "label", "")
            if elabel == "ast":
                role = _vattr(e, "role", "")
                self._ast_src_from[e.source].append((e.target, role))
                self._ast_to[e.target].append((e.source, role))
            elif elabel == "member":
                self._member_to[e.target].append(e.source)
            elif elabel == "crg":
                # 此时所有编译单元已登记。引用端点按子声明文件解析，不能按占位节点所在目录猜测。
                if (self._vlabel[e.source] == "class" and self._vlabel[e.target] == "class"
                        and self._vis_external[e.target] and self._vfullname[e.source]):
                    child, parent = self._vfullname[e.source], self._vname[e.target]
                    if language == "java":
                        child = self._java_type_key(child, e.source)
                        parent = self._java_type_key(parent, e.source)
                        if not child:
                            continue
                        if parent not in self._java_classes and parent != "java.lang.Object":
                            self._java_incomplete_bases.add(child)
                        if not parent:
                            continue
                        self._java_bases[child].add(parent)
                        args = tuple(json.loads(_vattr(e, "java_type_args", "") or "[]"))
                        self._java_edge_args[child, parent].add(args)
                        if annotate:
                            e["java_parent_type"] = parent
                    self._iface_implementors[parent].add(child)
                    if (_vattr(e, "type", "") == "extends"
                            and self._vraw_type[e.source] != "InterfaceDeclaration"):
                        self._cls_extends[child] = parent
            elif elabel == "own":
                self._own_to[e.target].append(e.source)
                # Fix 203e: declared parameter count per function node
                if (self._vlabel[e.source] == NodeLabel.FUNCTION.value
                        and self._vlabel[e.target] == NodeLabel.PARAMETER.value):
                    self._fn_params[e.source].append(e.target)
            elif elabel == "dfg":
                self._dfg_to[e.target].append(e.source)
            elif elabel == "use":
                self._use_pairs.add((e.source, e.target))
            self._incoming_to[e.target].append(e.source)

        self._ast_src_from = dict(self._ast_src_from)
        self._ast_to = dict(self._ast_to)
        self._member_to = dict(self._member_to)
        self._own_to = dict(self._own_to)
        self._dfg_to = dict(self._dfg_to)
        self._incoming_to = dict(self._incoming_to)

        # ── 函数节点索引：替代 vs.select(label="function") 的 O(V) 遍历 ──
        self._func_fullname_idx: dict[str, int] = {}
        # Fix 203e (CVE-2026-133679): fullname → ALL function vids.  Java
        # overloads share one fullname key ('SurveyWrapper.render' carries
        # both render(String) and render(URL,Writer)); the single-value
        # index silently keeps only one, so arity-aware lookup needs the
        # full candidate list.  Dicts initialized before the edge loop.
        self._func_name_file_idx: dict[str, dict[str, int]] = defaultdict(dict)
        self._func_name_ext_idx: dict[str, list[int]] = defaultdict(list)
        # PHP 全局函数名不区分大小写；仅索引有文件声明的全局函数（fullname 不含类前缀），
        # 避免与类方法混淆。
        self._php_func_lower_idx: dict[str, int] = {}

        for v in graph.vs:
            i = v.index
            if self._vlabel[i] != NodeLabel.FUNCTION.value:
                continue
            fn = self._vfullname[i]
            if fn:
                self._func_fullname_idx[fn] = i
                self._func_fullname_multi.setdefault(fn, []).append(i)
                if language == "java" and not self._vis_external[i] and "." in fn:
                    owner, _, method = fn.rpartition(".")
                    key = self._java_type_key(owner, i)
                    if key:
                        self._java_methods[key, method].append(i)
                        self._java_owners[i] = key
                        if _vattr(v, "java_final", "") == "True":
                            self._java_final.add(i)
                        if _vattr(v, "java_abstract", "") == "True":
                            self._java_abstract.add(i)
                        self._java_access[i] = (_vattr(v, "java_access", ""), _vattr(v, "static", "") == "True")
            name = self._vname[i]
            if not name:
                continue
            fp = self._vfile_path[i]
            is_ext = self._vis_external[i]
            if fp and not is_ext:
                self._func_name_file_idx[name][fp] = i
                if language == "php" and fn and "." not in fn:
                    key = fn.lower()
                    self._php_func_lower_idx[key] = None if key in self._php_func_lower_idx else i
            if is_ext:
                self._func_name_ext_idx[name].append(i)
        self._func_name_ext_idx = dict(self._func_name_ext_idx)
        # Fix 169a (CVE-2024-44065): php corpus class-name index, lowercased
        # (lazy, `$this->prop->method()` injected-model binding).
        self._php_cls_lower_idx: dict[str, list[int]] | None = None

        # Fix 143c (CVE-2026-129448): corpus class-declaration names
        # (classes actually declared in the corpus — virtual-dispatch fan
        # only fires for receivers whose declared type is one of these).
        for v in graph.vs:
            i = v.index
            if self._vlabel[i] == "class" and self._vraw_type[i]:
                nm = self._vname[i]
                if nm:
                    self._cls_decl_names.add(nm)

        # ── enclosing function 缓存 ──
        self._enclosing_fn_cache: dict[int, int | None] = {}
        self._enclosing_fn_lineno_cache: dict[int, tuple[int, int] | None] = {}

        # ── 预计算所有节点的 enclosing function，避免 _resolve_receiver_type 中重复 fallback 遍历 ──
        for vid in range(n):
            self._enclosing_function(graph, vid)
        for vid in range(n):
            self._enclosing_function_lineno(graph, vid)

        return python_origins

    def build(self, graph: "ig.Graph", language: str = "", **kwargs) -> int:
        if graph.vcount() == 0:
            return 0
        python_origins = self._index_declarations(graph, language, annotate=True)

        # 同一外链可供多个页面使用。记录脚本在每次装载时的可见范围，不复制文件节点。
        self._script_scopes = defaultdict(list)
        if language == 'javascript' and 'script_units' in graph.attributes():
            for units in graph['script_units'].values():
                for index, unit in enumerate(units):
                    self._script_scopes[unit['path']].append((units, index))

        # ── 收集 callee_targets set ──
        callee_targets: set[int] = set()
        wrapped_callees = {}
        for src_vid, targets in self._ast_src_from.items():
            for tgt, role in targets:
                if role == "callee":
                    callee_targets.add(tgt)
                    if language == "javascript" and self._vraw_type[tgt] == "ChainExpression":
                        # 包装只终止短路条件，绑定仍取实际表达式。
                        for inner, kind in self._ast_src_from.get(tgt, ()):
                            if kind == "expression":
                                wrapped_callees[src_vid] = inner
                                callee_targets.add(inner)

        # Identify callee_targets that have their own args
        callee_with_args: set[int] = set()
        for ct_vid in callee_targets:
            ast_edges = self._ast_src_from.get(ct_vid, [])
            if any(role == "arg" for _, role in ast_edges):
                callee_with_args.add(ct_vid)

        # Build name → [vid] index for identifier/parameter lookup
        name_index: dict[str, list[int]] = {}
        for v in graph.vs:
            i = v.index
            if self._vlabel[i] in (NodeLabel.IDENTIFIER.value, NodeLabel.PARAMETER.value):
                name = self._vname[i]
                if name:
                    name_index.setdefault(name, []).append(i)

        # ── 遍历 operator 节点，生成 use 边 ──
        count = 0
        use_edges: list[tuple[int, int]] = []
        use_attrs: list[dict] = []

        operators = self._java_call_order(graph) if language == "java" else graph.vs
        for v in operators:
            vid = v.index
            if self._vlabel[vid] != NodeLabel.OPERATOR.value:
                continue
            if self._vtype[vid] not in _CALL_TYPES:
                continue
            if language == "kotlin" and _vattr(v, "kt_target", ""):
                continue
            if language == "csharp" and _vattr(v, "cs_target", ""):
                continue
            if language == "cpp" and _vattr(v, "cpp_target", ""):
                continue
            if language == "javascript":
                # 实际调用即使无参也有独立声明。作为被调方的成员读取由调用节点绑定。
                if vid in callee_targets and self._vraw_type[vid] != "CallExpression":
                    continue
                # 外层调用的是返回值，链包装不提供返回函数的声明证据。
                if any(role == "callee" and self._vraw_type[wrapped_callees.get(vid, target)] == "CallExpression"
                       for target, role in self._ast_src_from.get(vid, ())):
                    continue
            elif (vid in callee_targets and vid not in callee_with_args
                  and not (language == "java" and self._vraw_type[vid] == "MethodInvocation")):
                continue

            lineno = self._vlineno[vid]
            op_name = self._vname[vid]
            op_type = self._vtype[vid]
            if op_type == OperatorType.METHOD_CALL.value and _vattr(v, "language", "") == "python":
                from core.graph.knowledge_bridge import _literal_string_transform
                # 不能让同名函数的返回值绕过调用点，直接回流到字面量变换的赋值左侧。
                if _literal_string_transform(graph, vid, op_name):
                    continue

            # Determine call_type
            if op_type == OperatorType.STATIC_CALL.value:
                cg_call_type = CgCallType.STATIC.value
            elif op_type == OperatorType.METHOD_CALL.value:
                cg_call_type = CgCallType.METHOD.value
            else:
                cg_call_type = CgCallType.DIRECT.value

            # Extract callee method name and call_type override from qualifier
            actual = wrapped_callees.get(vid, vid)
            callee_name = self._extract_callee_name(graph, actual, self._vname[actual])
            if not callee_name:
                continue

            if language == "python" and _vattr(v, "incomplete_callable", False):
                continue
            if language == "python" and _vattr(v, "receiver_targets", ""):
                origins = json.loads(v["receiver_targets"])
                resolved = [python_origins.get((self._vfile_path[vid], origin)) for origin in origins]
                if resolved and None not in resolved:
                    for fn in resolved:
                        if (vid, fn) not in self._use_pairs:
                            self._use_pairs.add((vid, fn))
                            use_edges.append((vid, fn))
                            use_attrs.append({"label": "use", "call_type": cg_call_type, "lineno": lineno})
                            count += 1
                    continue

            # Resolve receiver type for method/static calls
            resolved_type = None
            if op_type in (OperatorType.METHOD_CALL.value,
                           OperatorType.STATIC_CALL.value):
                # Fix 155c: reset the dynamic-new provenance flag before
                # each receiver-type walk (single-threaded sequential use).
                self._recv_saw_new = False
                resolved_type = self._resolve_receiver_type(
                    graph, vid, callee_name, name_index)

            if language == "java":
                resolved_type = _vattr(v, "java_receiver_type", "") or resolved_type
                slot = _vattr(v, "java_receiver_slot", "")
                if slot:
                    resolved_type = self._java_var_types.get((self._vfile_path[vid], slot))
                    if not resolved_type:
                        continue
                    v["java_receiver_type"] = resolved_type
                caller = self._java_type_key(self._enclosing_class_name_ast(graph, vid), vid)
                field = _vattr(v, "java_receiver_field", "")
                if caller and field:
                    parent_field = _vattr(v, "java_super_field", False)
                    declaration = self._java_field(graph, caller, field, parent_field)
                    if declaration is False or (declaration is None and (parent_field or op_name.startswith("this."))):
                        continue
                    if declaration is not None:
                        resolved_type, actuals, field_id = declaration
                        if not _vattr(v, "java_receiver_field_slot", ""):
                            # 父级字段在完整继承表可用后才确定，保留其声明单元内的槽。
                            declared = graph.vs[field_id]
                            v["java_receiver_owner"] = _vattr(declared, "java_owner", "")
                            v["java_receiver_field_slot"] = _vattr(declared, "java_field_slot", "")
                        v["java_receiver_type"] = resolved_type
                        v["java_receiver_args"] = json.dumps(actuals)
                        if actuals:
                            self._java_receiver_args[vid] = (resolved_type, actuals)

            # ── Fix 143a (CVE-2026-129448): super-call resolution ──
            # `super.execute(...)`, `super.characters(...)`,
            # `Qualifier.super.member(...)`: the callee identifier emitted
            # by the normalizer is literally "super", so every super call
            # previously bound to an empty external stub and the whole
            # superclass callgraph leg was invisible (xmlrpc chain:
            # XmlRpcServletServer.execute → super.execute →
            # XmlRpcStreamServer.execute carried the request stream).
            # Resolve to the enclosing class's EXTENDS chain (implements
            # edges are never walked by super.X()).
            _super_method = ""
            if callee_name == "super" and op_name and "." in op_name:
                _super_method = op_name.rsplit(".", 1)[1]
            if _super_method and language == "java":
                _enc = self._enclosing_class_name_ast(graph, vid)
                if _enc:
                    parent = self._cls_extends.get(self._java_type_key(_enc, vid))
                    if parent:
                        arity = sum(role == "arg" for _, role in self._ast_src_from.get(vid, ()))
                        choices = self._java_candidates(parent, _super_method, arity, caller, via_super=True)
                        if choices is not None:
                            selected = self._java_select(graph, vid, choices)
                            if selected is not None and (vid, selected) not in self._use_pairs:
                                self._use_pairs.add((vid, selected))
                                use_edges.append((vid, selected))
                                use_attrs.append({"label": "use", "call_type": cg_call_type, "lineno": lineno})
                                count += 1
                            continue

            # ── Fix 143b (CVE-2026-129448): implicit-this inherited call ──
            # A bare method call `setResult(...)` / `.writeBuffer(...)`
            # inside class C executes C's own method or one inherited from
            # the superclass chain.  The generic path bound these to
            # same-file or external stubs (ByteArrayParser.endElement's
            # setResult never reached TypeParserImpl.setResult; Base64
            # Decoder.write's writeBuffer hit Encoder.writeBuffer — a
            # sibling nested class — via the same-file name fallback).
            # Try the own-class + extends chain BEFORE generic resolution.
            # ── Fix 154d (CVE-2026-120201 Jpom): explicit `this.X(...)`
            # receivers join this path too.  The 143b gate excluded the
            # "this." prefix, so explicit-this calls went to the generic
            # path whose Fix 137f guard only tries the OWN class — an
            # inherited method (Jpom: BaseDbService.queryByBean calls
            # this.dataBeanToEntity, defined in parent
            # BaseDbCommonService) bound to an external stub instead of
            # the corpus definition, cutting the callgraph leg and the
            # whole JPOM-USER-TOKEN auth-bypass chain at that call.  Both
            # shapes dispatch to own-class + extends-chain methods
            # identically in Java.  On lookup MISS the block falls
            # through to the generic path, preserving the 137f
            # same-file fallback for nested-class receivers.
            # ── Fix 180a (CVE-2026-65874 Apache Fineract): only a DIRECT
            # `this.method()` receiver takes this path.  The 154d gate was a
            # bare `startswith("this.")`, so `this.<field>.<method>()` calls
            # joined it too and the own-class lookup hijacked every call
            # whose method name also exists on the ENCLOSING class:
            # CentersApiResource.retrieveAll calls
            # `this.centerReadPlatformService.retrieveAll(searchParameters,
            # parameters)` (field declared `CenterReadPlatformService`, which
            # is exactly what _resolve_receiver_type returns) — the lookup
            # hit the enclosing method ITSELF, the tainted `searchParameters`
            # arg bound positionally to that method's `uriInfo` parameter, and
            # CenterReadPlatformServiceImpl.retrieveAll (order by
            # getOrderBy() → jdbcTemplate.query, the CVE sink) was never
            # reached.  A field/method-name collision is required, which is
            # why the shape went unnoticed.  `this.<field>.<method>()` now
            # goes to the generic path: the field's declared type drives the
            # exact-fullname bind plus the 137g interface / 143c subtype
            # fans.  Direct `this.method()` is unchanged (Jpom 154d case).
            _explicit_this = (
                language == "java"
                and callee_name != "super"
                and op_name
                and op_type == OperatorType.METHOD_CALL.value
                and op_name == f"this.{callee_name}"
            )
            _implicit_this = (
                language == "java"
                and callee_name != "super"
                and op_name
                and not op_name.startswith("this.")
                and ("." not in op_name or op_name.startswith("."))
            )
            if _implicit_this or _explicit_this:
                _enc = self._enclosing_class_name_ast(graph, vid)
                if _enc:
                    # Fix 203e: java dispatch is overload-aware — pass the
                    # call-site argument count (ast role=arg children of the
                    # call operator) so a different-arity own-class method
                    # cannot shadow the inherited overload.
                    _arity = None
                    if language == "java":
                        _arity = sum(
                            1 for _tgt, _role in self._ast_src_from.get(vid, ())
                            if _role == "arg")
                    overloads = self._java_candidates(caller, callee_name, _arity, caller)
                    if overloads == []:
                        continue
                    _iv = self._java_select(graph, vid, overloads)
                    if overloads and _iv is None:
                        continue
                    if _iv is not None:
                        if (vid, _iv) not in self._use_pairs:
                            self._use_pairs.add((vid, _iv))
                            use_edges.append((vid, _iv))
                            use_attrs.append({
                                "label": "use",
                                "call_type": cg_call_type,
                                "lineno": lineno,
                            })
                            count += 1
                        # Fix 143k (CVE-2026-129448): the own-chain hit is
                        # an abstract/interface method (no body) — the
                        # runtime dispatch target is an override in the
                        # enclosing class's subtype closure (xmlrpc:
                        # Decoder.write's writeBuffer → Base64$76 override).
                        if not self._fn_has_body(graph, _iv):
                            _tcls = self._class_of_function(graph, _iv)
                            if _tcls:
                                for _child in self._java_subtype_closure(_tcls):
                                    _fv = self._java_override(_iv, _child, vid)
                                    if (_fv is not None
                                            and self._vfile_path[_fv]
                                            and _fv != _iv
                                            and (vid, _fv) not in self._use_pairs):
                                        self._use_pairs.add((vid, _fv))
                                        use_edges.append((vid, _fv))
                                        use_attrs.append({
                                            "label": "use",
                                            "call_type": cg_call_type,
                                            "lineno": lineno,
                                        })
                                        count += 1
                        continue

            # Fix 97 (CVE-2026-29080): python duck-typed multi-target
            # dispatch.  An opaque-receiver method call
            # (`selected_plugin_to_use.list_dids(...)`,
            # `metadata_plugin.manages_key(...)`) can dispatch to ANY
            # same-named method at runtime — rucio builds its plugin
            # registry via importlib+getattr, so no static receiver type
            # exists.  The old path resolved the callee through the name
            # index and bound ONE arbitrary same-name function: a
            # deterministic mis-bind that both missed the real targets
            # and stole the call edge (dispatcher call at
            # did_meta_plugins/__init__.py:249 bound to gateway
            # did.py:36 list_dids instead of the four plugin list_dids).
            # Bind to ALL non-external same-named python functions
            # instead (standard virtual-dispatch over-approximation for
            # duck typing).  Guards: python only; >1 candidates (a lone
            # candidate is already found by the normal single-bind
            # path); <=8 candidates (utility-name storms like `get`/
            # `run` across a big corpus keep the old behavior).
            #
            # ── Fix 192d (CVE-2026-40114 PraisonAI): module-qualified
            # receivers are library calls, never corpus duck-type targets.
            # `subprocess.run(cmd)` / `os.environ.get(...)` have
            # resolved_type None (the receiver is an imported stdlib
            # module, not an instance), so the fan bound them to every
            # corpus METHOD named `run`/`get` (PraisonAI: train.py /
            # train_vision.py / setup.py `run`, InMemoryJobStore.get) —
            # parameter-back then walked those bodies, their `job_id` /
            # `key` params bound to the FastAPI route params, and a
            # CONSTANT shell-argument list in deploy.py came out "tainted
            # parameter 'idempotency_key'" (4 false CVI 7000 rows).  The
            # receiver chain root (``subprocess``, ``os``) is a name this
            # file binds from a module the corpus does not provide → the
            # call can only be an external library call: bind the
            # qualified external stub ('subprocess.run') and skip both the
            # fan and the generic bare-name path (python method nodes are
            # not class-qualified in the fullname index, so 'run' would
            # still hit a corpus method there).
            _ext192d_vid: int | None = None
            if (language == "python"
                    and op_type == OperatorType.METHOD_CALL.value
                    and resolved_type is None):
                _chain192d = self._py_receiver_chain(vid)
                _root192d = _chain192d.split(".", 1)[0] if _chain192d else ""
                _caller_fp192d = self._vfile_path[vid]
                if (_root192d and _root192d in self._py_external_import_roots(
                        graph).get(_caller_fp192d, ())):
                    _ext_full192d = f"{_chain192d}.{callee_name}"
                    _ext192d_vid = self._func_fullname_idx.get(_ext_full192d)
                    if _ext192d_vid is None or not self._vis_external[_ext192d_vid]:
                        _ext192d_vid = self._create_external_function(
                            graph, callee_name, _ext_full192d)
                    if (vid, _ext192d_vid) not in self._use_pairs:
                        self._use_pairs.add((vid, _ext192d_vid))
                        use_edges.append((vid, _ext192d_vid))
                        use_attrs.append({
                            "label": "use",
                            "call_type": cg_call_type,
                            "lineno": lineno,
                        })
                        count += 1
                    continue
            if (language == "python"
                    and op_type == OperatorType.METHOD_CALL.value
                    and resolved_type is None):
                _cands = self._py_dispatch_candidates(graph, callee_name)
                if _cands:
                    for _tgt in _cands:
                        if (vid, _tgt) not in self._use_pairs:
                            self._use_pairs.add((vid, _tgt))
                            use_edges.append((vid, _tgt))
                            use_attrs.append({
                                "label": "use",
                                "call_type": cg_call_type,
                                "lineno": lineno,
                            })
                            count += 1
                    continue

            # Fix 155c (CVE-2026-61649): PHP dynamic-new receiver dispatch.
            # `$dashlet = new $dashlets[$id]['className']($id, $opts);`
            # followed by `$dashlet->display()` — the receiver traces back
            # to a `new` op whose class EXPRESSION is data (starts with '$',
            # never resolves a type), so resolved_type is None and the call
            # used to bind a synthetic external stub, cutting the callgraph:
            # the receiver's taint (ctor args: the stored dashlet options,
            # a second-order getPreference source) never flowed into the
            # class body ($this member reads) and every sink inside the
            # dashlet class was invisible (RSSDashlet getRSSOutput →
            # file_get_contents SSRF, CVE-2026-61649 stripos-bypass guard).
            # _recv_saw_new is set by _resolve_receiver_type exactly when
            # the backward receiver walk hit such a dynamic `new` op (a
            # static `new ClassName` returns its name and never reaches
            # here with resolved_type None).  Mirror the Fix 97 python
            # duck-typing fan: bind the call to ALL corpus class METHODS
            # with this exact name (virtual-dispatch over-approximation).
            # Guards: php only; 2..8 candidates (single candidate already
            # handled by the normal single-bind path; a name storm keeps
            # the old behavior to bound edge growth).
            if (language == "php"
                    and op_type == OperatorType.METHOD_CALL.value
                    and resolved_type is None
                    and self._recv_saw_new):
                _cands155 = self._php_dynnew_candidates(graph, callee_name)
                if _cands155:
                    for _tgt in _cands155:
                        if (vid, _tgt) not in self._use_pairs:
                            self._use_pairs.add((vid, _tgt))
                            use_edges.append((vid, _tgt))
                            use_attrs.append({
                                "label": "use",
                                "call_type": cg_call_type,
                                "lineno": lineno,
                            })
                            count += 1
                    continue

            # Build fullname
            if resolved_type:
                fullname = f"{resolved_type}.{callee_name}"
                # Fix 143i (CVE-2026-129448): java nested-class receivers
                # `Base64.Decoder` are indexed as `Decoder.write`, so the
                # qualified form only ever matched (or created) an external
                # stub and the call edge left the corpus.
                if (language == "java" and "." in resolved_type
                        and self._func_fullname_idx.get(fullname) is None):
                    _simple = f"{resolved_type.rsplit('.', 1)[-1]}.{callee_name}"
                    if self._func_fullname_idx.get(_simple) is not None:
                        fullname = _simple
            elif op_type == OperatorType.NEW.value:
                fullname = callee_name
            else:
                # Fix 106 (CVE-2026-126482): PHP static calls carry a
                # qualified fullname from the normalizer (e.g.
                # 'SLEOB.slInvoiceNumber') even when receiver-type
                # resolution fails (no dtype on the class-ref identifier).
                # Prefer it over the bare callee name — the bare name
                # matched a synthetic external stub instead of the real
                # method, cutting the callgraph at every Class::method()
                # in name-imported (use ...;) code.
                cand = op_name or ""
                if op_type == OperatorType.STATIC_CALL.value:
                    op_fn = self._vfullname[vid]
                    if op_fn and "." in op_fn:
                        cand = op_fn
                fullname = cand or callee_name

            func_name = callee_name

            # Find existing function node or create external one
            caller_file = self._vfile_path[vid]
            # Fix 137f (CVE-2026-83542 OFBiz): for receiver-RELATIVE call
            # names ("this.x", "$this->x", "self::x", "cls.x") resolve the
            # enclosing class's own method first — see the guard inside
            # _find_or_create_function.
            enc_cls = None
            if op_type == OperatorType.METHOD_CALL.value:
                enc_cls = self._enclosing_class_name(graph, vid)

            # ── Fix 169a/171 (CVE-2024-44065 Cloudlog): PHP explicit-this
            # receiver chains bind BEFORE the generic name path ──
            # (a) REMOVED by Fix 171 (see `_php_this_chain_target`): binding
            #     `$this->method()` to the enclosing class's corpus method and
            #     skipping the generic path also skipped the unresolved-call
            #     passthrough that stood in for it, and let parameter-back
            #     walk the real method body.  On the osticket anchor that is a
            #     deterministic +8/-8 swap (3 osTicket/pear TPs lost: mimePart
            #     fwrite 539/551/571/584, Imap fwrite 348/360, mime.php:503,
            #     class.forms.php:4734; and 8 fabricated rows gained, four of
            #     them the CVE-2024-44065 target FPs).  Cloudlog's LIMIT chain
            #     does not need it — (b) alone carries the controller→model leg
            #     (repro arm: Logbookadvanced_model.php:232 + :282).
            # (b) `$this->prop->method()` — CodeIgniter / CakePHP injected-
            #     model convention: `$this->load->model('logbookadvanced_model')`
            #     exposes the instance as `$this->logbookadvanced_model`
            #     (CakePHP `$this->Foo` from loadModel).  The property is never
            #     assigned in the corpus, so no receiver type exists and the
            #     call bound a stub — the controller→model callgraph leg was
            #     invisible.  Bind to the unique corpus class whose name
            #     matches the property case-insensitively, only when that
            #     class declares the method.
            # The remaining (b) path binds corpus (file-backed) definitions
            # only and falls through to the generic path on a miss, so stub
            # creation for truly external callees is unchanged.
            if (language == "php"
                    and op_type == OperatorType.METHOD_CALL.value
                    and resolved_type is None):
                _this_tgt = self._php_this_chain_target(
                    graph, vid, callee_name, enc_cls or "")
                if _this_tgt is not None:
                    if (vid, _this_tgt) not in self._use_pairs:
                        self._use_pairs.add((vid, _this_tgt))
                        use_edges.append((vid, _this_tgt))
                        use_attrs.append({
                            "label": "use",
                            "call_type": cg_call_type,
                            "lineno": lineno,
                        })
                        count += 1
                    continue

            key = _vattr(v, "php_function_key", "") if language == "php" else ""
            # Lua 的名字读取已按调用时的词法槽绑定，不能退回到最后一个同名声明。
            lexical = set()
            if language == "lua" and op_type == OperatorType.CALL.value:
                for target, role in self._ast_src_from.get(vid, ()):
                    if role == "callee" and self._vlabel[target] == NodeLabel.IDENTIFIER.value:
                        lexical.update(edge.source for edge in graph.es[graph.incident(target, mode="in")]
                                       if edge["label"] == "dfg" and edge["type"] == "same")
            if len(lexical) == 1 and self._vlabel[next(iter(lexical))] == NodeLabel.FUNCTION.value:
                target_vid = next(iter(lexical))
            elif key:
                if key not in self._php_func_lower_idx and v["php_name_form"] == "bare":
                    key = callee_name.lower()
                if key in self._php_func_lower_idx:
                    target_vid = self._php_func_lower_idx[key]
                else:
                    target_vid = self._func_fullname_idx.get(key)
                    if target_vid is None:
                        target_vid = self._create_external_function(graph, func_name, key)
            else:
                target_vid = self._find_or_create_function(
                    graph, func_name, fullname, lineno,
                    caller_file=caller_file, enclosing_class=enc_cls or "",
                    language=language
                )

            # 显式接收者不能仅凭短名借用顶层 Ruby 定义。
            if (language == "ruby" and op_type == OperatorType.METHOD_CALL.value
                    and target_vid is not None and _vattr(graph.vs[target_vid], "raw_type", "") == "method"
                    and self._vfullname[target_vid] == self._vname[target_vid]):
                continue

            if language == "java" and target_vid is not None and op_type != OperatorType.NEW.value:
                owner, _, method = self._vfullname[target_vid].rpartition(".")
                if owner and method == callee_name:
                    arity = sum(role == "arg" for _, role in self._ast_src_from.get(vid, ()))
                    receiver = self._java_type_key(resolved_type or owner, vid)
                    matches = self._java_candidates(receiver, method, arity, caller)
                    if matches is not None:
                        target_vid = self._java_select(graph, vid, matches)
                    elif target_vid in self._java_access:
                        target_vid = None

            if target_vid is not None:
                if (vid, target_vid) not in self._use_pairs:
                    self._use_pairs.add((vid, target_vid))
                    use_edges.append((vid, target_vid))
                    use_attrs.append({
                        "label": "use",
                        "call_type": cg_call_type,
                        "lineno": lineno,
                    })
                    count += 1

                # Fix 137g (CVE-2026-83542 OFBiz): java 接口虚分发。
                # 当调用绑定的 target 是 corpus 内声明的接口方法
                # （enclosing class raw_type=InterfaceDeclaration，无体），
                # 运行时实际执行的是某个实现类的同签名方法——把 use 边
                # 同时建到所有 implements 该接口的类（crg implements 索引）
                # JDK 接口（Serializable/Map…）在 corpus 无
                # InterfaceDeclaration 节点，天然不触发，无边爆炸。
                # java 里小写接收者的实例调用常被归为 static_call
                # （resolver.resolveLocation），两种类型都放行——真正的
                # 闸门是 target 的 InterfaceDeclaration 判定。
                if op_type in (OperatorType.METHOD_CALL.value,
                               OperatorType.STATIC_CALL.value):
                    for impl_vid in self._java_iface_dispatch_targets(
                            graph, target_vid, func_name, vid):
                        if (vid, impl_vid) not in self._use_pairs:
                            self._use_pairs.add((vid, impl_vid))
                            use_edges.append((vid, impl_vid))
                            use_attrs.append({
                                "label": "use",
                                "call_type": cg_call_type,
                                "lineno": lineno,
                            })
                            count += 1

                    # ── Fix 143c (CVE-2026-129448): subtype-closure
                    # virtual dispatch ──
                    # Two shapes the 137g direct-implementor fan misses:
                    # (a) receiver's DECLARED type is a corpus class or
                    #     interface but the bound target sits elsewhere
                    #     (same-file mis-bind / base-class method): the
                    #     runtime callee is a matching override in the
                    #     receiver type's SUBTYPE CLOSURE — xmlrpc
                    #     `typeParser.getResult` (TypeParser interface,
                    #     real target SerializableParser.getResult two
                    #     subclass hops down).
                    # (b) the bound target has NO body (interface method
                    #     or abstract): overrides in the enclosing class's
                    #     subtype closure are the real dispatch targets —
                    #     xmlrpc Base64 Decoder.writeBuffer (abstract) →
                    #     the anonymous override in ByteArrayParser.
                    # Both fans only bind corpus (file-backed) nodes and
                    # cap the closure at 16 classes.
                    _fan_targets: set[int] = set()
                    if language == "java":
                        if resolved_type:
                            _rt = self._java_type_key(resolved_type, vid)
                            if (_rt in self._java_classes
                                    or _rt in self._iface_implementors):
                                for _child in self._java_subtype_closure(_rt):
                                    _fv = self._java_override(target_vid, _child, vid)
                                    if (_fv is not None
                                            and self._vfile_path[_fv]
                                            and _fv != target_vid):
                                        _fan_targets.add(_fv)
                        if (target_vid is not None
                                and self._vfile_path[target_vid]
                                and not self._fn_has_body(
                                    graph, target_vid)):
                            _tcls = self._class_of_function(graph, target_vid)
                            if _tcls:
                                for _child in self._java_subtype_closure(
                                        _tcls):
                                    _fv = self._java_override(target_vid, _child, vid)
                                    if (_fv is not None
                                            and self._vfile_path[_fv]
                                            and _fv != target_vid):
                                        _fan_targets.add(_fv)
                    for _fv in _fan_targets:
                        if (vid, _fv) not in self._use_pairs:
                            self._use_pairs.add((vid, _fv))
                            use_edges.append((vid, _fv))
                            use_attrs.append({
                                "label": "use",
                                "call_type": cg_call_type,
                                "lineno": lineno,
                            })
                            count += 1

        # 限定符仅用于寻找目标。声明全部已知且静态性一致时再校准调用及其边。
        if language == "java":
            calls = defaultdict(list)
            for (src, tgt), attrs in zip(use_edges, use_attrs):
                if self._vraw_type[src] == "MethodInvocation":
                    calls[src].append((tgt, attrs))
            for src, targets in calls.items():
                flags = {str(_vattr(graph.vs[tgt], "static", ""))
                         if _vattr(graph.vs[tgt], "raw_type", "") == "MethodDeclaration" else ""
                         for tgt, _ in targets}
                if flags == {"True"}:
                    node_type, edge_type = OperatorType.STATIC_CALL.value, CgCallType.STATIC.value
                elif flags == {"False"}:
                    node_type, edge_type = OperatorType.METHOD_CALL.value, CgCallType.METHOD.value
                else:
                    continue
                graph.vs[src]["type"] = self._vtype[src] = node_type
                for _, attrs in targets:
                    attrs["call_type"] = edge_type

        # ── 批量写入 use 边 ──
        if use_edges:
            graph.add_edges(use_edges)
            n_existing = graph.ecount() - len(use_edges)
            for i, attrs in enumerate(use_attrs):
                eid = n_existing + i
                for k, val in attrs.items():
                    graph.es[eid][k] = val

        # ── Fix 143d (CVE-2026-129448): SAX parse → ContentHandler
        # dispatch (xmlrpc-style framework callback bridging) ──
        count += self._sax_dispatch_edges(graph)

        # ── Fix 106 (CVE-2026-126482): string-const callback dispatch ──
        # PHP dynamic call `$cb($out)` where the callee variable is a
        # formal parameter bound at the (sole/all) call site(s) of the
        # enclosing function to a string constant naming a defined
        # function (parseERA($tmp, 'era_payments_callback')).  Rebuild
        # the use edge from the caller's const arg so the callgraph
        # reaches the callback body.
        count += self._resolve_string_callbacks(graph)

        return count

    def _resolve_string_callbacks(self, graph: "ig.Graph") -> int:
        """Bind variable-callee calls to functions named by const args.

        For each `call` operator whose callee is a variable that is a
        formal param of the enclosing function, collect the const-string
        values that can reach that param position through caller chains
        (direct const arg, param-to-param pass-through, one-hop const
        assignment via dfg), and add a use edge to each defined function
        named by those constants.  Only binds to real (file-backed,
        non-external) function nodes; caps distinct targets at 8.
        """
        # use-edge reverse index: function vid → caller op vids
        callers_of: dict[int, list[int]] = defaultdict(list)
        for (src, tgt) in self._use_pairs:
            if self._vlabel[tgt] == NodeLabel.FUNCTION.value:
                callers_of[tgt].append(src)

        added = 0
        new_edges: list[tuple[int, int]] = []
        new_attrs: list[dict] = []
        for v in graph.vs:
            vid = v.index
            if self._vlabel[vid] != NodeLabel.OPERATOR.value:
                continue
            if self._vtype[vid] != OperatorType.CALL.value:
                continue
            callee_name = self._extract_callee_name(
                graph, vid, self._vname[vid])
            if not callee_name or not callee_name.startswith("$"):
                continue
            enc = self._enclosing_function(graph, vid)
            if enc is None:
                continue
            param_idx = self._param_position(graph, enc, callee_name)
            if param_idx is None:
                continue

            values = self._collect_const_values(
                graph, enc, param_idx, callers_of)
            if not values:
                if os.environ.get("KM_DBG_CB"):
                    print(f"[cb-dbg] op {vid} enc={enc} pidx={param_idx}: "
                          f"no values (callers={callers_of.get(enc, [])})")
                continue

            targets: dict[str, int] = {}
            for fname in values:
                if len(targets) >= 8:
                    break
                cand = self._func_name_file_idx.get(fname, {}).get(
                    self._vfile_path[vid])
                if cand is None:
                    fids = list(
                        self._func_name_file_idx.get(fname, {}).values())
                    if len(fids) == 1:
                        cand = fids[0]
                if cand is not None:
                    targets.setdefault(fname, cand)

            for _fname, tgt_vid in targets.items():
                if (vid, tgt_vid) in self._use_pairs:
                    continue
                self._use_pairs.add((vid, tgt_vid))
                new_edges.append((vid, tgt_vid))
                new_attrs.append({
                    "label": "use",
                    "call_type": CgCallType.DIRECT.value,
                    "lineno": self._vlineno[vid],
                })
                added += 1

        if new_edges:
            graph.add_edges(new_edges)
            n_existing = graph.ecount() - len(new_edges)
            for i, attrs in enumerate(new_attrs):
                eid = n_existing + i
                for k, val in attrs.items():
                    graph.es[eid][k] = val
        return added

    def _param_position(self, graph: "ig.Graph", fn_vid: int,
                        var_name: str) -> int | None:
        """Positional index of the formal param named var_name (params
        carry no `index` attr — mirror the analyzer's positional
        convention from own-edge order).  NB: ``_own_to`` is a
        child→parent index; children must come from own OUT-edges."""
        pos = 0
        for eid in graph.incident(fn_vid, mode="out"):
            e = graph.es[eid]
            if _vattr(e, "label", "") != "own":
                continue
            tgt = e.target
            if self._vlabel[tgt] == NodeLabel.PARAMETER.value:
                if self._vname[tgt] == var_name:
                    return pos
                pos += 1
        return None

    def _arg_at(self, graph: "ig.Graph", call_vid: int,
                position: int) -> int | None:
        """vid of the arg at `position` (positional, like the analyzer)."""
        arg_counter = 0
        for eid in graph.incident(call_vid, mode="out"):
            e = graph.es[eid]
            if _vattr(e, "label", "") != "ast":
                continue
            if _vattr(e, "role", "") != "arg":
                continue
            if arg_counter == position:
                return e.target
            arg_counter += 1
        return None

    def _collect_const_values(self, graph: "ig.Graph", fn_vid: int,
                              param_idx: int,
                              callers_of: dict[int, list[int]],
                              depth: int = 0,
                              seen: set[int] | None = None) -> set[str]:
        """Const-string values that can reach (fn_vid, param_idx).

        Bounded backward walk over caller chains:
        * direct const-string actual arg,
        * actual arg that is the caller function's own formal param
          (pass-through: parseERA2100($out, $cb) ← parseERA(..., $cb)),
        * one-hop dfg const assignment into the actual arg identifier.
        """
        values: set[str] = set()
        if depth > 4:
            return values
        if seen is None:
            seen = set()
        if fn_vid in seen:
            return values
        seen.add(fn_vid)

        for caller_op in callers_of.get(fn_vid, ()):
            if self._vlabel[caller_op] != NodeLabel.OPERATOR.value:
                continue
            arg_vid = self._arg_at(graph, caller_op, param_idx)
            if arg_vid is None:
                continue
            fname = self._const_string_value(arg_vid)
            if fname:
                values.add(fname)
                continue
            # pass-through: arg is the caller's own formal param
            caller_fn = self._enclosing_function(graph, caller_op)
            if caller_fn is not None:
                arg_name = self._vname[arg_vid]
                if arg_name:
                    pidx = self._param_position(graph, caller_fn, arg_name)
                    if pidx is not None:
                        values |= self._collect_const_values(
                            graph, caller_fn, pidx, callers_of,
                            depth + 1, seen)
            # one-hop const assignment: $x = 'name'; f($x)
            for src_vid in self._dfg_to.get(arg_vid, ()):
                fname = self._const_string_value(src_vid)
                if fname:
                    values.add(fname)
        return values

    def _const_string_value(self, vid: int) -> str | None:
        """Sanitized function-name string if vid is a string const."""
        if self._vlabel[vid] != NodeLabel.CONST.value:
            return None
        raw = self._vvalue[vid] or self._vname[vid]
        if not raw:
            return None
        fname = str(raw).strip("'\" ")
        if not fname or not fname.replace("_", "a").isalnum():
            return None
        return fname

    # -- helpers -----------------------------------------------------------

    def _extract_callee_name(self, graph: "ig.Graph", op_vid: int,
                             op_name: str) -> str:
        """Extract callee method name from ast[callee] edges."""
        callee_names: list[tuple[str, int]] = []
        for tgt, role in self._ast_src_from.get(op_vid, []):
            if role == "callee":
                t = graph.vs[tgt]
                name = self._vname[tgt] or self._vvalue[tgt]
                if name:
                    callee_names.append((name, t.index))

        for name, tvid in reversed(callee_names):
            if self._vlabel[tvid] == NodeLabel.IDENTIFIER.value:
                return name
        if callee_names:
            return callee_names[-1][0]
        if op_name:
            parts = op_name.replace("::", ".").rsplit(".", 1)
            if len(parts) == 2 and parts[1]:
                return parts[1]
            # Fix 31e: bare function call ("gets", "dir" -- no qualifier).
            # The previous fallback returned "" here, so bare calls never
            # got a use edge to their function stub and builtin-knowledge
            # annotations (source/safe) on that stub were unreachable from
            # the call site.
            return parts[0]
        return ""

    @staticmethod
    def _cls_from_hint(hint: str) -> str | None:
        """Fix 157b: sanitize a PHP type hint into a class candidate.

        Mirrors Fix 115b's ``_cls_from_hint``: strip nullable ``?`` and FQCN
        separators, accept only first-char-uppercase results — PHP primitive
        hints (array/string/int/bool/float/callable/iterable/mixed/object)
        are all lowercase and rejected here, so they can neither bind a
        receiver nor shadow a later real-class candidate.
        """
        if not hint:
            return None
        h = hint.lstrip("?").strip()
        base = h.replace("::", "\\").rsplit("\\", 1)[-1]
        if base and base[0:1].isupper() and base.isidentifier():
            return base
        return None

    def _resolve_receiver_type(self, graph: "ig.Graph", op_vid: int,
                               callee_name: str,
                               name_index: dict[str, list[int]]) -> str | None:
        """Resolve the declared type of the method call's receiver."""
        receiver_names = self._get_receiver_ident_names(graph, op_vid)
        if not receiver_names:
            op_name = self._vname[op_vid]
            if op_name and "." in op_name:
                parts = op_name.replace("::", ".").rsplit(".", 1)
                prefix = parts[0].rsplit(".", 1)[-1]
                if prefix and prefix not in ("this", "self", "super", "cls"):
                    receiver_names = [prefix]
        if not receiver_names:
            return None

        call_file = self._vfile_path[op_vid]
        op_scope = self._enclosing_function_lineno(graph, op_vid)

        for qualifier_name in receiver_names:
            candidates = name_index.get(qualifier_name, [])
            same_scope: list[int] = []
            same_file: list[int] = []
            other_file: list[int] = []
            # 限制候选数量，避免同文件同名变量过多导致性能问题
            for vid in candidates[:50]:
                cand_scope = self._enclosing_function_lineno(graph, vid)
                if op_scope and cand_scope and op_scope[0] == cand_scope[0]:
                    same_scope.append(vid)
                else:
                    vfile = self._vfile_path[vid]
                    if vfile == call_file:
                        same_file.append(vid)
                    else:
                        other_file.append(vid)
            sorted_candidates = same_scope + same_file + other_file

            for vid in sorted_candidates:
                dtype = self._vjava_type[vid] or self._vdtype[vid]
                if dtype and dtype != "var":
                    return dtype

                # Fix 157b (CVE-2026-124444 OpenEMR/Phreeze corpus): PHP
                # parameter type hints are recorded by the normalizer as the
                # vertex attr ``type_hint`` (``Phreezer $phreezer`` in a ctor
                # or DI setter), NOT ``dtype`` — the java normalizer writes
                # ``java_type`` for the same role.  A receiver variable whose
                # candidates include a typed parameter resolved to nothing
                # before, so constructor-injected services
                # (``$this->Phreezer->Query(...)`` where PortalController's
                # ctor does ``Phreezer $phreezer`` +
                # ``$this->Phreezer = & $phreezer``) bound to a bare-name
                # external stub and the whole ORM callgraph leg was
                # invisible.  Primitive hints are rejected by
                # _cls_from_hint, so they cannot shadow a later real-class
                # candidate.
                if self._vlabel[vid] == NodeLabel.PARAMETER.value:
                    hint_cls = self._cls_from_hint(self._vtype_hint[vid])
                    if hint_cls:
                        return hint_cls

                # Trace DFG backward to find definition site
                visited: set[int] = set()
                current = vid
                for _ in range(5):
                    if current in visited:
                        break
                    visited.add(current)
                    for src_vid in self._get_dfg_sources(graph, current):
                        dtype = self._vjava_type[src_vid] or self._vdtype[src_vid]
                        if dtype:
                            return dtype
                        # Fix 157b: typed parameter reached through the
                        # backward walk (write-site property name node →
                        # assigned variable → typed ctor/DI parameter).
                        if self._vlabel[src_vid] == NodeLabel.PARAMETER.value:
                            hint_cls = self._cls_from_hint(
                                self._vtype_hint[src_vid])
                            if hint_cls:
                                return hint_cls
                        # PHP/JS "new ClassName" operator: name IS the type
                        if self._vtype[src_vid] == OperatorType.NEW.value:
                            # Fix 155c (CVE-2026-61649): note that the
                            # receiver traces back to a `new` op regardless
                            # of whether its class expr resolves (a dynamic
                            # `new $dashlets[$id]['className'](...)` starts
                            # with '$' and never yields a type).  The flag
                            # drives the PHP dynamic-new virtual-dispatch
                            # fan below.
                            self._recv_saw_new = True
                            new_name = self._vname[src_vid]
                            if new_name and new_name[0:1].isupper():
                                return new_name
                        if self._vlabel[src_vid] == NodeLabel.IDENTIFIER.value:
                            current = src_vid
                            break
                    else:
                        break

        return self._resolve_chain_receiver_type(graph, op_vid)

    def _resolve_chain_receiver_type(self, graph: "ig.Graph",
                                     op_vid: int) -> str | None:
        """Resolve receiver type from a chained call's return type."""
        for tgt, role in self._ast_src_from.get(op_vid, []):
            if role != "callee":
                continue
            target_label = self._vlabel[tgt]
            if target_label != NodeLabel.OPERATOR.value:
                continue
            inner_type = self._vtype[tgt]
            if inner_type not in _CALL_TYPES:
                continue

            inner_op_name = self._vname[tgt]
            inner_callee = self._extract_callee_name(
                graph, tgt, inner_op_name
            )
            if not inner_callee:
                continue

            # Fix 190e (CVE-2025-56316 MCMS): java implicit-this factory call
            # as the receiver — ``getDao().excuteSql(sql)`` inside
            # BaseBizImpl.  The inner op name is ``.getDao`` (no qualifier),
            # so the generic fullname below was ``".getDao"`` and the lookup
            # missed; the outer call then fell to the same-file name
            # fallback and bound BaseBizImpl.excuteSql to ITSELF (a
            # recursive mis-bind), so the mapper call site never carried the
            # interface-qualified name the MyBatis ${} nomination (Fix 172a
            # Path B) needs.  Resolve the factory through the enclosing
            # class + extends chain (Fix 143b resolver) and use its declared
            # return type (generic arguments stripped: ``IBaseDao<T>``).
            if (getattr(self, "_lang", "") == "java"
                    and inner_type != OperatorType.NEW.value):
                _q190 = inner_op_name.split(".")[0] if "." in inner_op_name else ""
                if not _q190 or _q190.lstrip("$") in ("this", "super"):
                    _enc190 = self._enclosing_class_name_ast(graph, op_vid)
                    if _enc190:
                        _iv190 = self._java_lookup_method(
                            graph, self._java_type_key(_enc190, op_vid), inner_callee)
                        if _iv190 is not None:
                            _rt190 = (self._vreturn_type[_iv190] or "").split("<")[0].strip()
                            if _rt190 and _rt190 != "void":
                                return _rt190

            if inner_type == OperatorType.STATIC_CALL.value and \
                    "." in inner_op_name:
                qualifier = inner_op_name.split(".")[0]
                inner_fullname = f"{qualifier}.{inner_callee}"
            else:
                inner_fullname = inner_callee

            if inner_type == OperatorType.NEW.value:
                # Chained "new X(...).method()": the receiver type IS the
                # constructed class. _extract_callee_name returns the bare
                # class identifier here ("X"), never the "new X" op name, so
                # the legacy startswith("new") hint below could never fire
                # and these receivers resolved to None (external stub).
                if inner_callee and inner_callee[0:1].isupper():
                    return inner_callee

            vid = self._func_fullname_idx.get(inner_fullname)
            if vid is not None:
                rt = self._vreturn_type[vid]
                if rt and rt != "void":
                    return rt
                # Fix 115b (CVE-2026-126478): getter with no declared return
                # type — body is `return $this->prop;` (Zend/Laminas module
                # controllers: getSyndromicsurveillanceTable()).  Resolve the
                # property's class from its assignment sources (constructor
                # DI param type hint / `new X`), so the chained call
                # `$this->getter()->method()` binds to the real method def
                # instead of an external stub (no cg edge → in-body sinks
                # invisible).
                rt = self._infer_getter_return_type(graph, vid)
                if rt:
                    return rt

            if inner_callee.startswith("new") and len(inner_callee) > 3:
                hint = inner_callee[3:]
                if hint[0:1].isupper():
                    return hint

            return None

        return None

    def _infer_getter_return_type(self, graph: "ig.Graph",
                                  func_vid: int) -> str | None:
        """Fix 115b (CVE-2026-126478): infer a getter's return type from its
        body when no declared return type exists.

        Recognized shape (the Zend/Laminas module-controller idiom):
            public function getXyzTable() { return $this->xyzTable; }
        Walk the function's own subtree for `return` statements whose value
        is a ``$this->prop`` member read, then resolve the property's class
        via :meth:`_infer_property_class_type`.  Only single-hop property
        returns are recognized — anything more complex stays unresolved.
        """
        # own-subtree walk (Fix 34b doctrine: full subtree, not just children)
        stack = [func_vid]
        seen: set[int] = set()
        return_stmts: list[int] = []
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            stack.extend(self._own_to.get(cur, ()))
            if cur != func_vid and self._vlabel[cur] == NodeLabel.RETURN.value:
                return_stmts.append(cur)
        if not return_stmts:
            return None
        for rop in return_stmts:
            for tgt, role in self._ast_src_from.get(rop, []):
                if role != "value":
                    continue
                if self._vlabel[tgt] != NodeLabel.IDENTIFIER.value:
                    continue
                # must be a property read on $this (member edge from this)
                member_srcs = self._member_to.get(tgt) or []
                if not member_srcs:
                    continue
                if not any(self._vname[ms] in ("this", "$this", "self")
                           for ms in member_srcs):
                    continue
                prop_name = self._vname[tgt]
                if not prop_name:
                    continue
                pt = self._infer_property_class_type(graph, func_vid, prop_name)
                if pt:
                    return pt
        return None

    def _infer_property_class_type(self, graph: "ig.Graph",
                                   func_vid: int,
                                   prop_name: str) -> str | None:
        """Fix 115b: resolve the class of a ``$this-><prop_name>`` property.

        Finds property-write identifier nodes named ``prop_name`` (member of
        ``$this``) in the getter's own file and walks their DFG sources (≤3
        hops) for a typed constructor/DI parameter or a ``new X`` operator:

            function __construct(Cls $table) {  # FQCN type hint, e.g. Ns\\Cls
                $this->xyzTable = $table;   // ← type hint is the class
            }

        File-scoped approximation of class scope (PSR-1: one class per PHP
        file); the ``$this`` receiver requirement keeps unrelated same-name
        locals out.
        """
        ffile = self._vfile_path[func_vid]
        if not ffile or not prop_name:
            return None

        def _cls_from_hint(hint: str) -> str | None:
            if not hint:
                return None
            base = hint.replace("::", "\\").rsplit("\\", 1)[-1]
            if base and base[0:1].isupper():
                return base
            return None

        for v in graph.vs:
            i = v.index
            if self._vlabel[i] != NodeLabel.IDENTIFIER.value:
                continue
            if self._vname[i] != prop_name:
                continue
            if self._vfile_path[i] != ffile:
                continue
            member_srcs = self._member_to.get(i) or []
            if not any(self._vname[ms] in ("this", "$this", "self")
                       for ms in member_srcs):
                continue
            # walk DFG sources up to 3 hops looking for a typed param or new
            frontier = [i]
            visited: set[int] = set()
            for _ in range(3):
                nxt: list[int] = []
                for u in frontier:
                    for s in self._dfg_to.get(u, ()):
                        if s in visited:
                            continue
                        visited.add(s)
                        if self._vlabel[s] == NodeLabel.PARAMETER.value:
                            cls = _cls_from_hint(
                                _vattr(graph.vs[s], "type_hint", "") or "")
                            if cls:
                                return cls
                        if self._vlabel[s] == NodeLabel.OPERATOR.value and \
                                self._vtype[s] == OperatorType.NEW.value:
                            cls = _cls_from_hint(self._vname[s])
                            if cls:
                                return cls
                        nxt.append(s)
                frontier = nxt
        return None

    def _get_receiver_ident_names(self, graph: "ig.Graph",
                                  call_vid: int) -> list[str]:
        """Extract receiver identifier names from callee chain."""
        callee_vids: list[int] = []
        for tgt, role in self._ast_src_from.get(call_vid, []):
            if role == "callee":
                callee_vids.append(tgt)

        names: list[str] = []

        for cv in callee_vids:
            cv_label = self._vlabel[cv]
            cv_name = self._vname[cv]

            if cv_label == NodeLabel.IDENTIFIER.value:
                for source in self._member_to.get(cv, []):
                    src_label = self._vlabel[source]
                    if src_label == NodeLabel.IDENTIFIER.value:
                        src_name = self._vname[source]
                        if src_name and src_name not in ("this", "self"):
                            names.append(src_name)
                    elif src_label == NodeLabel.OPERATOR.value:
                        names.extend(self._get_receiver_ident_names(graph, source))
                continue

            if cv_label == NodeLabel.OPERATOR.value:
                current = cv
                visited: set[int] = set()
                while current not in visited:
                    visited.add(current)
                    found = False
                    for source in self._member_to.get(current, []):
                        src_label = self._vlabel[source]
                        if src_label == NodeLabel.IDENTIFIER.value:
                            src_name = self._vname[source]
                            src_type = self._vtype[source]
                            if src_name and src_name not in ("this", "self"):
                                if src_type != "this":
                                    names.append(src_name)
                            found = True
                            break
                        elif src_label == NodeLabel.OPERATOR.value:
                            current = source
                            found = True
                            break
                    if not found:
                        break

        return names

    def _get_dfg_sources(self, graph: "ig.Graph", vid: int) -> list[int]:
        """Get upstream DFG source vertex IDs."""
        return list(self._dfg_to.get(vid, []))

    def _php_dynnew_candidates(self, graph: "ig.Graph", name: str) -> list[int]:
        """Fix 155c (CVE-2026-61649): all PHP class METHODS with this exact
        name — the virtual-dispatch target set for a method call whose
        receiver traces back to a dynamic `new $expr(...)` (class name is
        data, no static type).  Own-parent = class node keeps file-scoped
        functions out (an `->` call can only land on class methods), which
        also keeps the candidate set small when a name is shared by both
        forms.  Returns [] unless there are 2..8 candidates: a single
        candidate is left to the normal single-bind path, and a storm
        (>8 same-named methods) keeps old behavior to bound edge growth.
        """
        if not name:
            return []
        if self._php_dynnew_idx is None:
            idx: dict[str, list[int]] = {}
            own_to: dict[int, list[int]] = defaultdict(list)
            for e in graph.es:
                if _vattr(e, "label", "") == "own":
                    own_to[e.source].append(e.target)
            for i in range(graph.vcount()):
                if self._vlabel[i] != NodeLabel.CLASS.value:
                    continue
                for ch in own_to.get(i, ()):
                    if self._vlabel[ch] != NodeLabel.FUNCTION.value:
                        continue
                    if self._vis_external[ch]:
                        continue
                    if not str(self._vfile_path[ch]).endswith(".php"):
                        continue
                    nm = self._vname[ch]
                    if nm:
                        idx.setdefault(nm, []).append(ch)
            self._php_dynnew_idx = idx
        cands = self._php_dynnew_idx.get(name, [])
        if 1 < len(cands) <= 8:
            return cands
        return []

    def _py_dispatch_candidates(self, graph: "ig.Graph", name: str) -> list[int]:
        """Fix 97 (CVE-2026-29080): all python METHODS with this exact name
        — the virtual-dispatch target set for an opaque-RECEIVER method
        call.  An instance receiver (`selected_plugin_to_use.list_dids()`)
        can only dispatch to methods (own-parent = class node), never to
        module-level functions, so module functions are excluded — that
        also keeps the candidate set small when a name is shared by both
        forms (rucio has 4 plugin methods + 5 module-level list_dids;
        the module functions would blow the storm cap).  Returns []
        unless there are 2..8 candidates: a single candidate is left to
        the normal single-bind path, and a storm (>8 same-named methods)
        also keeps old behavior to bound edge growth on huge corpora.
        """
        if not name:
            return []
        if self._py_dispatch_idx is None:
            idx: dict[str, list[int]] = {}
            # own-edge index: parent → children (class → its methods)
            own_to: dict[int, list[int]] = defaultdict(list)
            for e in graph.es:
                if _vattr(e, "label", "") == "own":
                    own_to[e.source].append(e.target)
            for i in range(graph.vcount()):
                if self._vlabel[i] != NodeLabel.CLASS.value:
                    continue
                for ch in own_to.get(i, ()):
                    if self._vlabel[ch] != NodeLabel.FUNCTION.value:
                        continue
                    if self._vis_external[ch]:
                        continue
                    if not str(self._vfile_path[ch]).endswith(".py"):
                        continue
                    nm = self._vname[ch]
                    if nm:
                        idx.setdefault(nm, []).append(ch)
            self._py_dispatch_idx = idx
        cands = self._py_dispatch_idx.get(name, [])
        if 1 < len(cands) <= 8:
            return cands
        return []

    def _py_external_import_roots(self, graph: "ig.Graph") -> dict[str, set[str]]:
        """Fix 192d (CVE-2026-40114 PraisonAI): per python file, the names
        bound by an ``import`` whose target module the corpus does NOT
        provide (stdlib / site-packages: ``subprocess``, ``os``,
        ``load_dotenv`` from ``dotenv``…).

        Built from the normalizer's ``import`` nodes (``type`` =
        import / from_import, ``module``, ``names``).  A module root
        counts as corpus-provided when a scanned ``.py`` file or package
        directory carries that name — so ``from .models import Job`` and
        ``from praisonai.deploy import CloudDeployer`` stay internal, while
        ``import subprocess`` / ``from dotenv import load_dotenv`` are
        external.  ``import x.y`` binds the root ``x``; ``import x as y``
        only records ``x`` (the alias is not on the node) and therefore
        never vetoes — conservative by construction.
        """
        if self._py_ext_import_names is not None:
            return self._py_ext_import_names
        corpus_mods: set[str] = set()
        for fp in self._vfile_path:
            if not fp or not fp.endswith(".py"):
                continue
            corpus_mods.add(os.path.basename(fp)[:-3])
            corpus_mods.add(os.path.basename(os.path.dirname(fp.rstrip("/"))))
        result: dict[str, set[str]] = {}
        for i in range(graph.vcount()):
            if self._vlabel[i] != NodeLabel.IMPORT.value:
                continue
            fp = self._vfile_path[i]
            if not fp.endswith(".py"):
                continue
            itype = self._vtype[i]
            names = _vattr(graph.vs[i], "names", []) or []
            if isinstance(names, str):
                # igraph stringified the list attribute
                names = re.findall(r"[A-Za-z_]\w*", names)
            bound: set[str] = set()
            if itype == ImportType.IMPORT.value:
                for n in names:
                    root = n.split(".", 1)[0]
                    if root and root not in corpus_mods:
                        bound.add(root)
            elif itype == ImportType.FROM_IMPORT.value:
                module = _vattr(graph.vs[i], "module", "") or ""
                root = module.split(".", 1)[0] if module else ""
                if root and root not in corpus_mods:
                    bound.update(n for n in names if n and n != "*")
            if bound:
                result.setdefault(fp, set()).update(bound)
        self._py_ext_import_names = result
        return result

    def _py_receiver_chain(self, vid: int) -> str:
        """Fix 192d: the dotted receiver chain (root first, e.g.
        'os.environ' / 'subprocess') of a python method call whose callee
        identifier is reached through ``member`` edges; '' when the chain
        roots at ``self``/``cls`` or has no identifier root."""
        chain: list[str] = []
        for cv, role in self._ast_src_from.get(vid, ()):
            if role != "callee":
                continue
            cur = cv
            seen: set[int] = set()
            while cur not in seen:
                seen.add(cur)
                if self._vlabel[cur] != NodeLabel.IDENTIFIER.value:
                    break
                chain.append(self._vname[cur])
                nxt = None
                for src in self._member_to.get(cur, ()):
                    if self._vlabel[src] == NodeLabel.IDENTIFIER.value:
                        nxt = src
                        break
                if nxt is None:
                    break
                cur = nxt
            break
        if not chain:
            return ""
        if chain[-1] in ("self", "cls"):
            return ""
        return ".".join(reversed(chain))

    def _php_member_chain(self, graph: "ig.Graph", op_vid: int) -> list[int] | None:
        """PHP: callee node walked back through ``member`` edges to the chain
        root.  Returns ``[callee, ..., root]`` (root last) or None when the
        call has no ast[callee] target.

        ``$this->m()``            -> [property(m), this]
        ``$this->prop->m()``      -> [property(m), property(prop), this]
        ``$obj->m()``             -> [property(m), variable($obj)]
        """
        cur = None
        for tgt, role in self._ast_src_from.get(op_vid, []):
            if role == "callee":
                cur = tgt
                break
        if cur is None:
            return None
        chain = [cur]
        for _ in range(8):
            preds = self._member_to.get(cur)
            if not preds:
                break
            cur = preds[0]
            chain.append(cur)
        return chain

    def _php_this_chain_target(self, graph: "ig.Graph", op_vid: int,
                               callee_name: str, enc_cls: str) -> int | None:
        """Fix 169a (CVE-2024-44065): corpus method for a PHP explicit-this
        receiver chain, or None (caller falls through to the generic path).

        Fix 171 (CVE-2024-44065): case (a) — ``$this->method()`` bound to the
        enclosing class's own/inherited corpus method — is REMOVED.  It was a
        net loss for recall: skipping the generic path for those calls also
        skipped the unresolved-call passthrough they used to ride, and let
        parameter-back descend into the real method body (osticket anchor
        anchor +8/-8: 8 baselined pear/laminas fwrite TPs lost, 8 fabricated
        rows gained).  Both CVE-2024-44065 GT families stay green without it
        (Cloudlog :232/:282 via (b); SugarRelationship 247/274/299/325 via the
        passthrough).  Only case (b) remains:

        (b) ``$this->prop->method()``: the unique corpus class whose name
            equals *prop* case-insensitively (CI ``load->model('foo')`` →
            ``$this->foo``; CakePHP ``$this->Foo``) — only if it declares
            *method*.
        """
        chain = self._php_member_chain(graph, op_vid)
        if not chain or len(chain) < 2:
            return None
        root = chain[-1]
        if not (self._vtype[root] == "this" or self._vname[root] == "$this"):
            return None
        if len(chain) == 2:
            # Fix 171: `$this->method()` stays on the generic path — see the
            # docstring.  (enc_cls is still used by the (b) arm below.)
            return None
        if len(chain) == 3:
            prop = self._vname[chain[1]]
            if not prop:
                return None
            idx = self._php_cls_lower_idx
            if idx is None:
                idx = defaultdict(list)
                for v in graph.vs:
                    i = v.index
                    if (self._vlabel[i] == "class" and not self._vis_external[i]
                            and self._vfile_path[i] and self._vname[i]):
                        idx[self._vname[i].lower()].append(i)
                idx = dict(idx)
                self._php_cls_lower_idx = idx
            cands = idx.get(prop.lstrip("$").lower())
            if not cands or len(cands) != 1:
                return None
            cls_name = self._vname[cands[0]]
            return self._php_method_in_class_chain(cls_name, callee_name)
        return None

    def _php_method_in_class_chain(self, cls: str, name: str) -> int | None:
        """Fix 169d (CVE-2024-44065): own class then corpus superclass chain.

        A PHP subclass calls inherited methods with the same implicit-this
        syntax (`M2MRelationship extends SugarRelationship` →
        `$this->removeRow($dataToRemove)` executes the parent's protected
        method).  Fix 169a bound only the enclosing class's OWN methods, so
        every inherited-method call still minted a bare-name stub: the
        parent definition kept no real caller, and once 169a stopped the
        stub passthrough from polluting same-named corpus functions the
        relationship-table UPDATE chain (SugarRelationship.php:299) vanished
        from the CVE-2026-69134 repro arm.  Walk the crg extends map (bounded
        8, file-backed targets only) so the callgraph leg is real.
        """
        cur = cls
        seen: set[str] = set()
        for _ in range(8):
            if not cur or cur in seen:
                return None
            seen.add(cur)
            t = self._func_fullname_idx.get(f"{cur}.{name}")
            if t is not None and not self._vis_external[t]:
                return t
            cur = self._cls_extends.get(cur, "")
        return None

    def _find_or_create_function(self, graph: "ig.Graph",
                                func_name: str, fullname: str,
                                lineno: int = 0,
                                caller_file: str = "",
                                enclosing_class: str = "",
                                language: str = "") -> int | None:
        """Find an existing function node or create an external one.

        Uses pre-built indexes instead of O(V) vs.select() scans.
        """
        # Fix 137f (CVE-2026-83542 OFBiz): receiver-RELATIVE call fullnames
        # ("this.getLocation", "$this.method", "self::x", "cls.x") must
        # resolve to the ENCLOSING CLASS's own method (java inner classes:
        # real fullname 'DecoratorScreen.getLocation'), then any same-file
        # definition — BEFORE the exact-fullname step.  Without this, an
        # unrelated file's earlier this.X call creates a synthetic external
        # hub whose fullname is ALSO "this.X", and the exact match silently
        # hijacks every later this.X call even in files that DO define X
        # (callee bare-name cross-file hijack — on the OFBiz corpus all 14
        # ModelScreenWidget getLocation call sites bound to a hub polluted
        # by SimpleServiceEngine/GroovyEngine, killing the return-value
        # propagation and with it the whole screen-render taint chain).
        # "super"/"parent" are excluded: they legitimately target a
        # superclass that may live in another file.
        if "." in fullname:
            _rt, _rm = fullname.rsplit(".", 1)
            if _rt.lstrip("$") in ("this", "self", "cls"):
                if enclosing_class:
                    _vid = self._func_fullname_idx.get(
                        f"{enclosing_class}.{_rm}")
                    if _vid is not None:
                        return _vid
                if caller_file:
                    _vid = self._func_name_file_idx.get(_rm, {}).get(caller_file)
                    if _vid is not None:
                        return _vid

        # Fix 156b (CVE-2026-133968): bare-name DIRECT calls bind same-file
        # FIRST.  Python module-level functions and same-named methods of
        # imported classes share the BARE fullname key ("add_image" — python
        # method nodes are not class-qualified in the fullname index), so the
        # exact-match step resolved the call to whichever same-named node the
        # index kept — an arbitrary cross-file METHOD — while the module-level
        # function defined in the CALLER's own file lost (MONAI Label
        # endpoints/datastore.py: api_add_image's helper call ``add_image(...)``
        # bound to the abstract Datastore.add_image in interfaces/datastore.py
        # instead of the module-level add_image 155 lines up, cutting the
        # endpoint -> datastore chain).  A dot-less fullname is exactly the
        # ambiguous shape: prefer the same-file non-external declaration —
        # the direct-call analog of the Fix 137f receiver-relative doctrine.
        # A bare-name call site whose own module defines that name is
        # module-local scoping in python semantics.  PHP-GATED (156b2,
        # 2026-11-26 anchor task 7867 + repro gate): in PHP a class method
        # NEVER shadows a global/builtin function, so same-file-first
        # mis-bound bare builtins to same-class methods — osticket
        # class.util.php:93 ``sort($this->storage)`` bound to BaseList::sort,
        # the storage arg positionally mis-mapped into the $key callable
        # param and fired a false CVI 1009 at array_map($key,...):81, while
        # suitecrm69134 ``$this->removeRow(...)`` correctly bound to the
        # real method but that killed the baselined passthrough-source
        # verdict (SugarRelationship.php:300, -1 row) and 10 baselined
        # osticket XSS passthrough rows.  Scope the doctrine to python
        # caller files only.
        if caller_file.endswith(".py") and "." not in fullname:
            _sf = self._func_name_file_idx.get(func_name, {}).get(caller_file)
            if _sf is not None and not self._vis_external[_sf]:
                return _sf

        if language == 'javascript' and self._script_scopes and '.' not in fullname:
            choices = self._func_name_file_idx.get(func_name, {})
            scopes = self._script_scopes.get(caller_file)
            if scopes:
                # 不能以目录里的最后一个同名声明替代页面实际加载的脚本。
                targets = set()
                for units, last in scopes:
                    # 类型属于本次装载。同一文件在另一页面可作为经典脚本运行。
                    if units[last].get('type') == 'module' and caller_file in choices:
                        targets.add(choices[caller_file])
                        continue
                    visible = {choices[unit['path']] for unit in units[:last+1]
                               if unit.get('type') != 'module' and unit['path'] in choices}
                    if len(visible) != 1:
                        return None
                    targets.update(visible)
                return next(iter(targets)) if len(targets) == 1 else None
            if any(path in self._script_scopes for path in choices):
                return choices.get(caller_file)

        # 1. Exact fullname match
        vid = self._func_fullname_idx.get(fullname)
        if vid is not None:
            return vid

        # PHP 全局函数名不区分大小写：直接调用按小写名回退到已声明的全局函数，
        # 避免大小写不同的同义调用被当作未解析外部函数而截断调用链。
        if (language == "php" and "." not in fullname and "\\" not in fullname):
            vid = self._php_func_lower_idx.get(fullname.lower())
            if vid is not None:
                return vid

        # Fix 106 (CVE-2026-126482): a qualified fullname may carry a
        # namespace the method node doesn't ('OpenEMR\Billing\SLEOB.x'
        # vs 'SLEOB.x') — retry with the namespace-stripped type part.
        if "." in fullname:
            _t, _m = fullname.rsplit(".", 1)
            _short = f"{_t.rsplit(chr(92), 1)[-1]}.{_m}"
            if _short != fullname:
                vid = self._func_fullname_idx.get(_short)
                if vid is not None:
                    return vid

        # 2. Same-file name match (non-external declarations)
        if caller_file:
            vid = self._func_name_file_idx.get(func_name, {}).get(caller_file)
            if vid is not None:
                return vid

        # 3. Name match on external nodes (with type compatibility check)
        for vid in self._func_name_ext_idx.get(func_name, []):
            existing_fn = self._vfullname[vid]
            existing_type = existing_fn.rsplit(".", 1)[0] if "." in existing_fn else ""
            new_type = fullname.rsplit(".", 1)[0] if "." in fullname else ""
            if not existing_type or not new_type or existing_type == new_type:
                return vid

        # 4. Create new external function node
        return self._create_external_function(graph, func_name, fullname)

    def _create_external_function(self, graph: "ig.Graph",
                                  func_name: str, fullname: str) -> int:
        """Step 4 of _find_or_create_function: add an external stub node
        (no corpus definition) and register it in the indexes."""
        new_v = graph.add_vertex(
            label=NodeLabel.FUNCTION.value,
            name=func_name,
            lineno=0,
            language="",
            fullname=fullname,
            type=FunctionType.FUNCTION.value,
            is_external=True,
        )
        new_vid = new_v.index
        # 扩展属性缓存以覆盖新节点
        for arr, default in [
            ("_vlabel", NodeLabel.FUNCTION.value),
            ("_vname", func_name),
            ("_vtype", FunctionType.FUNCTION.value),
            ("_vpath", ""),
            ("_vlineno", 0),
            ("_vfile_path", ""),
            ("_vis_external", True),
            ("_vfullname", fullname),
            ("_vjava_type", ""),
            ("_vdtype", ""),
            ("_vtype_hint", ""),
            ("_vreturn_type", ""),
            ("_vvalue", ""),
        ]:
            lst = getattr(self, arr)
            while len(lst) <= new_vid:
                lst.append(default if isinstance(default, str) or isinstance(default, bool) or isinstance(default, int) else "")
            lst[new_vid] = default
        # 更新索引，使后续查找能命中
        self._func_fullname_idx[fullname] = new_vid
        self._func_name_ext_idx.setdefault(func_name, []).append(new_vid)
        return new_vid

    def _enclosing_function(self, graph: "ig.Graph", vid: int) -> int | None:
        """Find the ancestor function node of *vid* via ``own`` edges."""
        cached = self._enclosing_fn_cache.get(vid)
        if cached is not None or vid in self._enclosing_fn_cache:
            return cached

        visited: set[int] = set()
        current = vid
        for _ in range(10):
            if current in visited:
                break
            visited.add(current)
            for parent_vid in self._own_to.get(current, []):
                parent_label = self._vlabel[parent_vid]
                if parent_label == NodeLabel.FUNCTION.value:
                    self._enclosing_fn_cache[vid] = parent_vid
                    return parent_vid
                current = parent_vid
                break
            else:
                break

        self._enclosing_fn_cache[vid] = None
        return None

    def _enclosing_class_name(self, graph: "ig.Graph", vid: int) -> str:
        """Fix 137f: name of the class enclosing *vid* (inner-class aware).

        Walks own-parents from the enclosing FUNCTION up to the nearest
        'class' node (java inner classes: DecoratorScreen nested inside
        ModelScreenWidget resolves to 'DecoratorScreen').  Cached per
        enclosing function; '' when no class scope is found (top-level
        function / php procedural file).
        """
        fn_vid = self._enclosing_function(graph, vid)
        if fn_vid is None:
            return ""
        cached = getattr(self, "_enclosing_cls_cache", None)
        if cached is None:
            cached = self._enclosing_cls_cache = {}
        if fn_vid in cached:
            return cached[fn_vid]

        result = ""
        visited: set[int] = set()
        current = fn_vid
        for _ in range(10):
            if current in visited:
                break
            visited.add(current)
            if self._vlabel[current] == "class":
                result = self._vname[current] or ""
                break
            parents = self._own_to.get(current, [])
            if not parents:
                break
            current = parents[0]

        cached[fn_vid] = result
        return result

    # ── Fix 143 (CVE-2026-129448): java class-hierarchy helpers ──

    def _enclosing_function_ast(self, graph: "ig.Graph", vid: int) -> int | None:
        """Fix 143j: enclosing function via own edges, falling back to
        ast parents.

        ``_enclosing_function`` walks ``own`` edges only, but ops under
        branch containers can sit on a branch node whose own chain ends
        (``<else>`` hangs off the if-condition identifier via an ast
        iffalse edge) — ``super.characters``/``xr.parse``-style ops then
        resolved to NO enclosing function and every enclosing-scope
        feature (super dispatch, SAX registration) silently died.  Mixed
        bounded walk: prefer own parent, else first ast parent; stop at
        any function node.
        """
        fn = self._enclosing_function(graph, vid)
        if fn is not None:
            return fn
        cached = getattr(self, "_enclosing_fn_ast_cache", None)
        if cached is None:
            cached = self._enclosing_fn_ast_cache = {}
        if vid in cached:
            return cached[vid]
        visited: set[int] = {vid}
        current = vid
        for _ in range(15):
            own = self._own_to.get(current, [])
            if own:
                nxt = own[0]
                if self._vlabel[nxt] == NodeLabel.FUNCTION.value:
                    cached[vid] = nxt
                    return nxt
                if nxt not in visited:
                    visited.add(nxt)
                    current = nxt
                    continue
            astp = self._ast_to.get(current, [])
            found = None
            for p, _role in astp:
                if self._vlabel[p] == NodeLabel.FUNCTION.value:
                    found = p
                    break
            if found is not None:
                cached[vid] = found
                return found
            if astp and astp[0][0] not in visited:
                visited.add(astp[0][0])
                current = astp[0][0]
                continue
            break
        cached[vid] = None
        return None

    def _enclosing_class_name_ast(self, graph: "ig.Graph", vid: int) -> str:
        """Fix 143j: ``_enclosing_class_name`` on the ast-fallback walk."""
        fn_vid = self._enclosing_function_ast(graph, vid)
        if fn_vid is None:
            return ""
        cached = getattr(self, "_enclosing_cls_cache", None)
        if cached is None:
            cached = self._enclosing_cls_cache = {}
        if fn_vid in cached:
            return cached[fn_vid]
        current = fn_vid
        visited: set[int] = set()
        for _ in range(10):
            if current in visited:
                break
            visited.add(current)
            if self._vlabel[current] == NodeLabel.CLASS.value:
                cached[fn_vid] = self._vname[current] or ""
                return cached[fn_vid]
            own = self._own_to.get(current, [])
            if not own:
                break
            current = own[0]
        cached[fn_vid] = ""
        return ""

    def java_local_return_type(self, graph, call):
        """数据流阶段只查询本类调用的声明，不发射边或执行调用。"""
        if not hasattr(self, "_java_methods"):
            self._index_declarations(graph, "java", annotate=False)
            self._java_index_slots(graph)
        op = self._vname[call]
        name = self._extract_callee_name(graph, call, op)
        if not name or op not in (name, "." + name, "this." + name):
            return None
        caller = self._java_type_key(self._enclosing_class_name_ast(graph, call), call)
        if not caller:
            return None
        arity = sum(role == "arg" for _, role in self._ast_src_from.get(call, ()))
        choices = self._java_candidates(caller, name, arity, caller)
        selected = self._java_exact_overload(graph, call, choices) if choices else None
        return self._vreturn_type[selected] if selected is not None else None

    def _java_index_slots(self, graph):
        # 声明槽仅在本编译单元内唯一。赋值改变值来源，但不改变声明类型。
        self._java_var_types = {}
        self._java_field_types = {}
        for i, declared in enumerate(self._vjava_type):
            if declared and declared != "var":
                if self._vraw_type[i] == "FieldDeclaration":
                    field = _vattr(graph.vs[i], "java_field_slot", "")
                    if field:
                        self._java_field_types[self._vfile_path[i], field] = declared
                slot = _vattr(graph.vs[i], "java_local_slot", "")
                if slot:
                    self._java_var_types[self._vfile_path[i], slot] = declared

    def _java_call_order(self, graph):
        """调用按表达式后序解析。各语句仍按原顺序处理，每个节点至多展开一次。"""
        self._java_index_slots(graph)
        seen = set()
        for root, kind in enumerate(tuple(self._vtype)):
            slot = (_vattr(graph.vs[root], "java_var_slot", "")
                    if self._vraw_type[root] == "VariableDeclarator" else "")
            if (kind not in _CALL_TYPES and not slot) or root in seen:
                continue
            stack = [(root, False)]
            while stack:
                node, ready = stack.pop()
                if ready:
                    if slot and node == root:
                        values = [i for i, role in self._ast_src_from.get(node, ()) if role == "value"]
                        if len(values) == 1:
                            result = self._java_expression_type(graph, node, values[0])
                            if result and result != "null":
                                self._vjava_type[node] = graph.vs[node]["java_type"] = result
                                self._java_var_types[self._vfile_path[node], slot] = result
                    else:
                        yield graph.vs[node]
                elif node not in seen:
                    seen.add(node)
                    if self._vtype[node] in _CALL_TYPES or (node == root and slot):
                        stack.append((node, True))
                    stack.extend((child, False) for child, _ in reversed(self._ast_src_from.get(node, ())))

    def _java_select(self, graph, call, choices):
        if not choices:
            return None
        if len(choices) == 1 and choices[0] not in self._java_bounds and choices[0] not in self._java_varargs:
            selected = choices[0]
        else:
            selected = self._java_exact_overload(graph, call, choices)
        if selected is None:
            return None
        text = self._vreturn_type[selected]
        owner = self._java_classes.get(self._java_owners.get(selected))
        base = text.split("[", 1)[0]
        if (text and text != "void" and base not in self._java_bounds.get(selected, {})
                and base not in self._java_bounds.get(owner, {})):
            result = self._java_type_key(text, selected)
            if result:
                self._vjava_type[call] = graph.vs[call]["java_type"] = result
        return selected

    @staticmethod
    def _java_add_dimensions(value, suffix):
        if isinstance(value, tuple):
            owner, position, dimensions = value
            return owner, position, dimensions + suffix
        return value + suffix if value else None

    def _java_type_argument(self, text, unit, env):
        if not text:
            return None
        base = text.split("[", 1)[0]
        if base in env:
            return self._java_add_dimensions(env[base], text[len(base):])
        key = self._java_type_key(text, unit)
        if not key:
            return None
        root = key.split("[", 1)[0]
        if root in self._java_classes or root.startswith("java.lang.") or root == "java.io.Serializable":
            return key
        return None

    def _java_environments_for(self, child, actuals=()):
        """按边的声明文件逐层代入，不在不同接收类型间共用父声明的实参。"""
        key = (child, actuals)
        if key in self._java_environments:
            return self._java_environments[key]
        envs = {}
        pending = [(child, actuals)]
        while pending and len(envs) < 16:
            current, args = pending.pop()
            unit = self._java_classes.get(current)
            if unit is None:
                continue
            names = self._java_bounds.get(unit, {})
            env = dict(zip(names, args)) if len(names) == len(args) else dict.fromkeys(names)
            if current in envs:
                if envs[current] != env:
                    envs = {}
                    break
                continue
            envs[current] = env
            for parent in self._java_bases.get(current, ()):
                variants = self._java_edge_args[current, parent]
                actual = next(iter(variants)) if len(variants) == 1 else ()
                pending.append((parent, tuple(self._java_type_argument(t, unit, env) for t in actual)))
        if pending:
            envs = {}
        self._java_environments[key] = envs
        return envs

    def _java_dispatch_signature(self, fn, child):
        """比较声明单元中的形参类型。前端已将可变参数记为数组。"""
        cache_key = (fn, child)
        if cache_key in self._java_dispatch_signatures:
            return self._java_dispatch_signatures[cache_key]
        owner = self._java_owners[fn]
        variables = self._java_bounds.get(self._java_classes.get(owner), {})
        types = []
        for param in self._fn_params.get(fn, ()):
            text = self._vjava_type[param]
            base = text.split("[", 1)[0] if text else ""
            if not base or base in self._java_bounds.get(fn, {}):
                return None
            if base in variables:
                # 以接收类声明及形参位置作为符号，沿继承边传递，避免同名
                # 异义或不同拼写。覆写只依赖声明，不受调用点专门化污染。
                unit = self._java_classes.get(child)
                slots = tuple((unit, i, "") for i, _ in enumerate(self._java_bounds.get(unit, {})))
                env = self._java_environments_for(child, slots).get(owner, {})
                key = self._java_add_dimensions(env.get(base), text[len(base):])
                if isinstance(key, tuple):
                    types.append(key)
                    continue
            else:
                key = self._java_type_key(text, fn)
            if not key:
                return None
            root = key.split("[", 1)[0]
            if ("." not in root and root not in self._java_classes and
                    root not in {"int", "long", "char", "byte", "short", "float", "double", "boolean"}):
                return None
            types.append(key)
        signature = tuple(types)
        self._java_dispatch_signatures[cache_key] = signature
        return signature

    def _java_override(self, selected, child, call):
        """四个分派入口按已选声明和接收类型共享实现查找结果。"""
        if call in self._java_receiver_args:
            declared, args = self._java_receiver_args[call]
            root = self._java_type_key(declared, call)
            env = self._java_environments_for(child).get(root)
            wanted = tuple(self._java_type_argument(t, call, {}) for t in args)
            if not env or None in wanted or tuple(env.values()) != wanted:
                return None
        # 最近声明也可能是抽象重声明。它阻断祖先实现，但本身不能作为运行目标。
        override = self._java_override_declaration(selected, child)
        return None if override in self._java_abstract else override

    def _java_override_declaration(self, selected, child):
        key = (selected, child)
        if key not in self._java_override_declarations:
            self._java_override_declarations[key] = self._java_find_override_declaration(selected, child)
        return self._java_override_declarations[key]

    def _java_find_override_declaration(self, selected, child):
        """取最近合法覆写声明，包含抽象声明。只要求接收类满足接口关系。"""
        owner = self._java_owners.get(selected)
        if not owner or selected in self._java_final or self._vraw_type[selected] != "MethodDeclaration":
            return None
        access, static = self._java_access[selected]
        if static or access == "private" or owner not in self._java_supertypes(child)[0]:
            return None
        if access == "package" and owner.rpartition(".")[0] != child.rpartition(".")[0]:
            return None
        signature = self._java_dispatch_signature(selected, child)
        if signature is None:
            return None
        chain = [child] + self._java_superclass_chain(child)
        for depth, provider in enumerate(chain):
            if provider == owner or provider not in self._java_classes:
                return None
            matches = []
            for fn in self._java_methods.get((provider, self._vname[selected]), ()):
                visibility, is_static = self._java_access[fn]
                if is_static or visibility == "private" or self._vraw_type[fn] != "MethodDeclaration":
                    continue
                if not self._java_accessible(fn, provider, chain[:depth], child, False):
                    continue
                if len(self._fn_params.get(fn, ())) != len(signature):
                    continue
                candidate = self._java_dispatch_signature(fn, child)
                if candidate is None:
                    return None
                if candidate != signature:
                    continue
                if access == "public" and visibility != "public":
                    return None
                if access == "protected" and visibility not in ("protected", "public"):
                    return None
                matches.append(fn)
            if matches:
                return matches[0] if len(matches) == 1 else None
        return None

    def _java_supertypes(self, source):
        """适用性沿 extends 和 implements 上溯。保留已证实的边，缺证及截断不证明无关。"""
        if source in self._java_base_cache:
            return self._java_base_cache[source]
        known = set()
        visited = set()
        pending = [source]
        incomplete = False
        while pending and len(visited) < 16:
            current = pending.pop()
            if current in visited:
                continue
            visited.add(current)
            incomplete |= current in self._java_incomplete_bases
            for parent in sorted(self._java_bases.get(current, ())):
                if parent not in known:
                    known.add(parent)
                    pending.append(parent)
        result = frozenset(known), incomplete or bool(pending)
        self._java_base_cache[source] = result
        return result

    def _java_superclass_chain(self, cls: str) -> list[str]:
        """Extends-only ancestor chain of a corpus class (bounded 6)."""
        out: list[str] = []
        seen = {cls}
        cur = cls
        for _ in range(6):
            parent = self._cls_extends.get(cur)
            if not parent or parent in seen:
                break
            seen.add(parent)
            out.append(parent)
            cur = parent
        return out

    def _java_field(self, graph, caller, name, parent_field=False):
        """沿类链取最近字段。False 表示已知遮蔽或不可访问，None 表示未找到字段。"""
        chain = [caller] + self._java_superclass_chain(caller)
        # super 仅改变查找起点，访问权限和类型代入仍从调用类计算。
        for depth, owner in enumerate(chain):
            if parent_field and depth == 0:
                continue
            if owner not in self._java_classes:
                # 未知父类可能声明该字段。不能通过简名回退绑定到无关同名方法。
                unit = self._java_classes.get(caller)
                if unit is not None and self._java_type_key(name, unit) not in self._java_classes:
                    return False
                break
            fields = self._java_fields.get((owner, name))
            if not fields:
                continue
            if len(fields) != 1:
                return False
            field = graph.vs[fields[0]]
            access = _vattr(field, "java_access", "")
            if depth and access not in ("public", "protected"):
                if access != "package" or any(cls.rpartition(".")[0] != field["java_package"]
                                              for cls in chain[:depth]):
                    return False
            # 声明中的简名必须在字段文件内解析，类型变量来自调用类到声明类的路径。
            env = self._java_environments_for(caller).get(owner, {})
            text = self._vjava_type[field.index]
            receiver = env.get(text, self._java_type_key(text, field.index))
            if not receiver:
                return False
            args = json.loads(_vattr(field, "java_field_args", "") or "[]")
            return receiver, tuple(self._java_type_argument(t, field.index, env) for t in args), field.index
        return None

    def _java_accessible(self, fn, owner, path, caller, via_super):
        access, static = self._java_access[fn]
        if access == "public":
            return True
        if not caller:
            return False
        if access == "private":
            return not path and not via_super and caller == owner
        package = owner.rpartition(".")[0]
        same = caller.rpartition(".")[0] == package
        if access == "package":
            # 包内方法不能跨过异包中间类重新成为继承成员。
            return same and all(cls.rpartition(".")[0] == package for cls in path)
        if access != "protected":
            return False
        if same:
            return True
        receiver = path[0] if path else owner
        return owner in self._java_superclass_chain(caller) and (
            static or via_super or receiver == caller or caller in self._java_superclass_chain(receiver))

    def _java_candidates(self, root, name, arity, caller, via_super=False):
        # None 表示未找到声明；空列表表示已知声明全部被排除，不能再按名称回退。
        visible = []
        hidden = set()
        declared = False
        chain = [root] + self._java_superclass_chain(root)
        for depth, owner in enumerate(chain):
            local = set()
            for fn in self._java_methods.get((owner, name), ()):
                declared = True
                params = self._fn_params.get(fn, ())
                if not self._java_accessible(fn, owner, chain[:depth], caller, via_super):
                    continue
                if arity is not None and len(params) != arity and not (fn in self._java_varargs and arity >= len(params) - 1):
                    continue
                variables = self._java_bounds.get(self._java_classes.get(owner), {})
                method_variables = self._java_bounds.get(fn, {})
                def plain_type(param):
                    text = self._vjava_type[param]
                    base = text.split("[", 1)[0] if text else ""
                    if base not in variables and base not in method_variables:
                        return self._java_type_key(text, fn)

                signature = tuple(plain_type(p) for p in params)
                # 泛型祖先的源码形参可能与子类拼写不同。只在接收类型下
                # 已证明合法覆写且该实现也可见时，才移除重复的祖先候选。
                if signature not in hidden and not (
                        depth and visible and self._java_override_declaration(fn, root) in visible):
                    visible.append(fn)
                # 类型变量受声明作用域约束，不按原始名字参与普通签名遮蔽。
                if all(signature):
                    local.add(signature)
            hidden.update(local)
        return visible if declared else None

    def _java_type_key(self, text, owner):
        if not text:
            return None
        base = text.split("[", 1)[0]
        path = self._vfile_path[owner]
        if "." in base:
            return text
        package = self._java_packages.get(path)
        local = f"{package}.{text}" if package else text
        if base in self._java_unit_types.get(path, ()):
            return local
        imports = self._java_imports.get(path, {})
        explicit = [s for s in imports.get("single", ()) if s.rpartition(".")[2] == base]
        if explicit:
            return explicit[0] + text[len(base):] if len(explicit) == 1 else None
        if package is not None and base in self._java_package_types.get(package, ()):
            return local
        if package is None and base in self._java_classes:
            return None
        packages = imports.get("wildcard", set())
        visible = {pkg for pkg in packages if base in self._java_package_types.get(pkg, ())}
        if base == "Serializable":
            if "java.io" in packages:
                if packages.difference({"java.io", "java.lang", "java.util"}) - visible:
                    return None
                visible.add("java.io")
            elif not visible:
                return None
        if base in {"String", "Integer", "Long", "Float", "Double", "Number", "Object", "Boolean",
                    "Character", "Byte", "Short", "CharSequence", "Cloneable", "Comparable"}:
            visible.add("java.lang")
        if visible:
            return next(iter(visible)) + "." + text if len(visible) == 1 else None
        # 具名包不能借用默认包中同名但不可见的声明。
        if package and base in self._java_package_types.get("", ()):
            return None
        return text

    @staticmethod
    def _java_conversions():
        boxed = {"int": "Integer", "long": "Long", "float": "Float", "double": "Double",
                 "byte": "Byte", "short": "Short", "boolean": "Boolean", "char": "Character"}
        numbers = {"java.lang." + boxed[k] for k in ("int", "long", "float", "double", "byte", "short")}

        wrappers = {k: "java.lang." + v for k, v in boxed.items()}
        unbox = {v: k for k, v in wrappers.items()}
        numeric = ("byte", "short", "int", "long", "float", "double")
        return boxed, numbers, wrappers, unbox, numeric

    def _java_expression_type(self, graph, call, root):
        """在调用或声明的编译单元内求整个表达式的静态类型。"""
        _, _, _, unbox, numeric = self._java_conversions()

        def argument_type(v, depth=0):
            if depth > 64:
                return None
            name = self._vname[v]
            if self._vtype[v] == OperatorType.AUG_ASSIGN.value and _vattr(graph.vs[v], "operator", "") in ("++", "--"):
                target = java_update_target(graph, v)
                if target is None:
                    return None
                # 更新结果沿用变量类型，前后缀只影响取值时刻。
                base = argument_type(target, depth + 1)
                key = self._java_type_key(base, call)
                if self._vjava_type[v] and self._java_type_key(self._vjava_type[v], call) != key:
                    return None
                return base if unbox.get(key, key) in (*numeric, "char") else None
            if self._vtype[v] == OperatorType.UNARY_OP.value:
                if self._vjava_type[v]:
                    return self._vjava_type[v]
                if name not in ('+', '-', '~'):
                    return None
                operand = [i for i, role in self._ast_src_from.get(v, ()) if role == 'operand']
                if len(operand) == 1:
                    base = argument_type(operand[0], depth + 1)
                    primitive = unbox.get(self._java_type_key(base, call), base)
                    if primitive in ('byte', 'short', 'char'):
                        return 'int'
                    return primitive if primitive in ('int', 'long', 'float', 'double') else None
                return None
            raw = self._vraw_type[v]
            children = self._ast_src_from.get(v, ())

            def part(role):
                nodes = [i for i, r in children if r == role]
                return argument_type(nodes[0], depth + 1) if len(nodes) == 1 else None

            field = _vattr(graph.vs[v], "java_field_slot", "")
            if field:
                result = self._java_field_types.get((self._vfile_path[v], field))
                if any(role == "operand" for _, role in children):
                    return result[:-2] if result and result.endswith("[]") else None
                return result
            if raw == "MethodInvocation":
                callee = [i for i, role in children if role == "callee"]
                if (callee and self._vname[callee[-1]] == "length"
                        and not any(role == "arg" for _, role in children)):
                    # 限定名由声明槽或字段提供类型，复合接收者按同一表达式规则求型。
                    receiver = (_vattr(graph.vs[v], "java_receiver_type", "") if len(callee) == 1
                                else argument_type(callee[0], depth + 1) if len(callee) == 2 else None)
                    if self._java_type_key(receiver, v) == "java.lang.String":
                        return "int"
                return self._vjava_type[v] or None
            if raw == "Assignment":
                # 赋值转换后的表达式类型取决于目标，右侧仅提供值来源。
                return part("lhs")
            if raw == "TernaryExpression":
                left, right = part("iftrue"), part("iffalse")
                return left if left and left == right else None
            if raw == "BinaryOperation" and name in ("+", "-", "*", "/", "%"):
                left, right = part("left"), part("right")
                keys = [self._java_type_key(x, call) for x in (left, right)]
                if name == "+" and "java.lang.String" in keys:
                    return "java.lang.String"
                pair = [unbox.get(x, x) for x in keys]
                if all(x in numeric or x == "char" for x in pair):
                    return next((x for x in ("double", "float", "long") if x in pair), "int")
                return None
            if raw == "ArraySelector":
                base = part("base")
                return base[:-2] if base and base.endswith("[]") else None
            if raw == "MemberReference" and any(
                    role == "right" and self._vname[i] == "length" for i, role in children):
                base = part("base")
                return "int" if base and base.endswith("[]") else None
            if self._vlabel[v] == 'const' and name == 'null':
                return 'null'
            if self._vlabel[v] == 'const' or self._vraw_type[v] == 'Cast':
                return self._vjava_type[v] or None
            if self._vlabel[v] == 'identifier' and (not children or
                    (len(children) == 1 and children[0][1] == "operand")):
                slot = _vattr(graph.vs[v], "java_local_slot", "")
                result = self._java_var_types.get((self._vfile_path[v], slot))
                if result and children:
                    return result[:-2] if result.endswith("[]") else None
                return result
            return None

        return argument_type(root)

    def _java_exact_overload(self, graph, call, candidates):
        """仅用明确的字面量及声明类型消歧，不推测转换或动态类型。"""
        def parameters(fn):
            return self._fn_params.get(fn, ())

        caller = self._java_type_key(self._enclosing_class_name_ast(graph, call), call)
        boxed, numbers, wrappers, unbox, numeric = self._java_conversions()
        args = [self._java_expression_type(graph, call, v) for v, role in self._ast_src_from.get(call, ()) if role == 'arg']
        if not all(args):
            return None

        def strict(src, dst):
            if not src or not dst:
                return False
            if src == dst:
                return True
            if src == "char":
                return dst in numeric[2:]
            if src in numeric:
                return dst in numeric[numeric.index(src) + 1:]
            if src in boxed or dst in boxed:
                return False
            if dst == "java.lang.Object" or (dst == "java.lang.Number" and src in numbers):
                return True
            if src == 'null':
                return True
            if src.endswith("[]"):
                if dst in ("java.lang.Cloneable", "java.io.Serializable"):
                    return True
                if not dst.endswith("[]") or src[:-2] in boxed or dst[:-2] in boxed:
                    return False
                return strict(src[:-2], dst[:-2])
            if dst == "java.io.Serializable" and (
                    src in unbox or src in ("java.lang.String", "java.lang.Number")):
                return True
            if dst == "java.lang.Comparable" and (src == "java.lang.String" or src in unbox):
                return True
            if src == "java.lang.String" and dst == "java.lang.CharSequence":
                return True
            bases, incomplete = self._java_supertypes(src)
            if dst in bases:
                return True
            if dst.endswith("[]") or src in wrappers.values() or src == "java.lang.String":
                return False
            # 外部声明没有完整父类型证据，不能排除比 Object 更具体的候选。
            if incomplete:
                return None
            if src not in self._java_classes and src not in ("java.lang.Object", "java.lang.Number"):
                return None
            return False

        # 实参先在调用单元解析，再随声明边逐级传入。方法类型变量遮蔽类变量。
        declared = _vattr(graph.vs[call], "java_receiver_type", "")
        receiver = self._java_type_key(declared, call) if declared else caller
        explicit = self._java_receiver_args.get(call, ("", ()))[1]
        actuals = tuple(self._java_type_argument(t, call, {}) for t in explicit)
        environments = self._java_environments_for(receiver, actuals)

        def applicable(fn, loose, expand):
            params = [self._vjava_type[p] for p in parameters(fn)]
            if expand:
                if fn not in self._java_varargs:
                    return None
                tail = params.pop()[:-2]
                params.extend([tail] * (len(args) - len(params)))
            if len(args) != len(params):
                return None
            owner = self._java_owners.get(fn)
            bounds = self._java_bounds.get(fn, {})
            substitutions = environments.get(owner, {})

            def resolve(formal):
                base = formal.split("[", 1)[0]
                if base in substitutions and base not in bounds:
                    value = substitutions[base]
                    return value + formal[len(base):] if value else None
                return self._java_type_key(formal, fn)

            inferred = {}
            uncertain = False
            types = []
            for index, (arg, formal) in enumerate(zip(args, params)):
                actual = self._java_type_key(arg, call)
                if actual is None:
                    return None
                if formal in bounds:
                    if actual in wrappers:
                        if not loose:
                            return None
                        actual = wrappers[actual]
                    if inferred.setdefault(formal, actual) != actual:
                        return None
                    if not all(strict(actual, self._java_type_key(limit, fn)) for limit in bounds[formal]):
                        return None
                    target = actual
                else:
                    target = resolve(formal)
                    if target == "java.lang.Comparable":
                        param = graph.vs[parameters(fn)[min(index, len(parameters(fn)) - 1)]]
                        if _vattr(param, "java_constrained", False):
                            # String 和包装类均实现 Comparable<自身>，按声明单元比较不变实参。
                            text = _vattr(param, "java_single_argument", "")
                            expected = resolve(text) if text and text not in bounds else None
                            source = wrappers.get(actual, actual)
                            if not expected or (source not in unbox and source != "java.lang.String"):
                                target = None
                            elif source != expected:
                                return None
                    if target is None:
                        uncertain = True
                        types.append(None)
                        continue
                    conversion = strict(actual, target)
                    if conversion is None:
                        uncertain = True
                    elif not conversion:
                        converted = wrappers.get(actual) or unbox.get(actual)
                        if not loose or not strict(converted, target):
                            return None
                types.append(target)
            # 仅具体性比较需要多看一个尾部位置，不向实际参数列表补值。
            if expand:
                types.append(inferred.get(tail) if tail in bounds else resolve(tail))
            return types, bool(inferred), uncertain

        def prefers(left, right):
            a, generic_a, _ = left
            b, generic_b, _ = right
            if a == b:
                return generic_b and not generic_a
            return all(strict(x, y) for x, y in zip(a, b))

        # 严格固定、宽松固定、展开尾参。只在第一个可行阶段内比较具体性。
        for loose, expand in ((False, False), (True, False), (True, True)):
            choices = {fn: shape for fn in candidates
                       if (shape := applicable(fn, loose, expand)) is not None}
            if choices:
                # 缺证候选不能胜出；只有确定候选比所有可能匹配者更具体时才可定案。
                winners = [fn for fn, shape in choices.items()
                           if not shape[2] and all(fn == other or prefers(shape, alt)
                                                   for other, alt in choices.items())]
                return winners[0] if len(winners) == 1 else None
        return None

    def _java_lookup_method(self, graph: "ig.Graph", cls: str,
                            name: str, arity: int | None = None) -> int | None:
        """只沿已解析的父类链查询，不按限定名末段回退。"""
        if not cls or not name:
            return None
        matches = self._java_candidates(cls, name, arity, cls)
        return matches[0] if matches and len(matches) == 1 else None

    def _java_subtype_closure(self, cls: str) -> tuple[str, ...]:
        """按完整声明身份缓存反向闭包，同时遍历继承与接口实现。"""
        root = cls
        cached = self._subtype_closure_cache.get(root)
        if cached is not None:
            return cached
        seen: set[str] = {root}
        out: list[str] = []
        frontier = [root]
        while frontier and len(out) < 16:
            cur = frontier.pop()
            for child in sorted(self._iface_implementors.get(cur, ())):
                if len(out) == 16:
                    break
                if child not in seen:
                    seen.add(child)
                    out.append(child)
                    frontier.append(child)
        result = tuple(out)
        self._subtype_closure_cache[root] = result
        return result

    def _fn_has_body(self, graph: "ig.Graph", fn_vid: int) -> bool:
        """True when the function node owns non-parameter children.

        Fix 143k-b: body detection must look at OUTGOING own edges
        (statements/branches the function owns); the previous version
        inspected incoming own parents (the enclosing class), which made
        every corpus method look like it had a body and silently disabled
        the abstract-method override fan.
        """
        for eid in graph.incident(fn_vid, mode="out"):
            e = graph.es[eid]
            if e["label"] != EdgeLabel.OWN.value:
                continue
            if self._vlabel[e.target] != NodeLabel.PARAMETER.value:
                return True
        return False

    def _class_of_function(self, graph: "ig.Graph", fn_vid: int) -> str:
        """Fix 143k-c: name of the class DECLARING *fn_vid*.

        ``_enclosing_class_name`` resolves the enclosing function of an
        OP first — handed a function vid it walks fn→class→file, finds no
        function, and returns '' (the shape-b fan never fired).  Walk
        own-parents from the function directly to the nearest class node.
        """
        current = fn_vid
        visited: set[int] = set()
        for _ in range(6):
            if current in visited:
                break
            visited.add(current)
            if self._vlabel[current] == NodeLabel.CLASS.value:
                return self._java_type_key(self._vname[current], current) or ""
            own = self._own_to.get(current, [])
            if not own:
                break
            current = own[0]
        return ""

    def _sax_dispatch_edges(self, graph: "ig.Graph") -> int:
        """Fix 143d (CVE-2026-129448): SAX parse → ContentHandler dispatch.

        ``xr.setContentHandler(handler); xr.parse(new InputSource(stream))``
        — the XMLReader framework invokes the registered handler's
        startElement/characters/endElement callbacks with the parsed
        document's content.  There is no syntactic call edge, so the
        whole SAX-parsing leg of the xmlrpc deserialization chain was
        invisible.  Binding: same receiver name + same enclosing function
        for setContentHandler/parse; handler class resolved from the
        setter's arg0 identifier (declared java_type, else its dfg NEW
        definition).  Callbacks bound as use edges from the parse op, so
        dfg phase 2's arg→param binding carries the parse-arg taint
        (attacker InputSource) into the callback parameters.
        The SAXParser.parse(InputStream, DefaultHandler) shape (handler
        as arg 1) is bound the same way.
        """
        if not self._cls_decl_names:
            return 0
        added = 0
        # setter registry: (enclosing_fn, receiver) → handler class name
        handlers: dict[tuple[int, str], str] = {}
        parse_ops: list[tuple[int, str, int]] = []  # (op_vid, recv, fn_vid)
        for v in graph.vs:
            vid = v.index
            if self._vlabel[vid] != NodeLabel.OPERATOR.value:
                continue
            if self._vtype[vid] not in _CALL_TYPES:
                continue
            nm = self._vname[vid] or ""
            dot = nm.find(".")
            recv = nm[:dot] if dot > 0 else ""
            meth = nm[dot + 1:] if dot >= 0 else nm
            fn_vid = self._enclosing_function_ast(graph, vid)
            if meth == "setContentHandler" and recv and fn_vid is not None:
                hcls = self._sax_handler_class(graph, vid)
                if hcls:
                    handlers[(fn_vid, recv)] = hcls
            elif meth == "parse" and recv and fn_vid is not None:
                parse_ops.append((vid, recv, fn_vid))

        sax_callbacks = ("startElement", "characters", "endElement")
        for vid, recv, fn_vid in parse_ops:
            hcls = handlers.get((fn_vid, recv))
            if hcls is None:
                # SAXParser.parse(stream, handler) shape
                hcls = self._sax_parse_arg_handler(graph, vid)
            if not hcls:
                continue
            for cb in sax_callbacks:
                fv = self._func_fullname_idx.get(f"{hcls}.{cb}")
                if fv is None or not self._vfile_path[fv]:
                    continue
                if (vid, fv) not in self._use_pairs:
                    self._use_pairs.add((vid, fv))
                    self._add_use_edge_late(graph, vid, fv)
                    added += 1
        return added

    def _add_use_edge_late(self, graph: "ig.Graph", src: int,
                           tgt: int) -> None:
        """Append a use edge directly (post-batch phase)."""
        graph.add_edge(src, tgt)
        e = graph.es[graph.ecount() - 1]
        e["label"] = "use"
        e["call_type"] = "method"
        e["lineno"] = self._vlineno[src] or 0

    def _sax_handler_class(self, graph: "ig.Graph", op_vid: int) -> str:
        """Handler class name from a setContentHandler call's arg0."""
        arg0 = None
        for tgt, role in self._ast_src_from.get(op_vid, ()):
            if role == "arg":
                arg0 = tgt
                break
        if arg0 is None:
            return ""
        jt = self._vjava_type[arg0] or self._vdtype[arg0]
        if jt:
            return jt.rsplit(".", 1)[-1] if "." in jt else jt
        # Fix 143h (CVE-2026-129448): bounded dfg BACK-WALK to the `new X`
        # definition.  The one-hop lookup only reached the declaring
        # identifier (`parser` use → `parser` decl) and stopped — the NEW
        # op sits two+ hops upstream, so every locally-constructed handler
        # resolved to "".
        seen = {arg0}
        frontier = [arg0]
        for _ in range(6):
            nxt: list[int] = []
            for u in frontier:
                for src in self._dfg_to.get(u, ()):
                    if src in seen:
                        continue
                    seen.add(src)
                    nm = self._vname[src] or ""
                    if (self._vlabel[src] == NodeLabel.OPERATOR.value
                            and nm.startswith("new ") and len(nm) > 4):
                        return nm[4:].rsplit(".", 1)[-1]
                    nxt.append(src)
            if not nxt:
                break
            frontier = nxt
        return ""

    def _sax_parse_arg_handler(self, graph: "ig.Graph", op_vid: int) -> str:
        """Handler class from SAXParser.parse(stream, handler) arg1."""
        args = []
        for e in graph.incident(op_vid, mode="out"):
            if self._elabel_is_ast(e, "arg"):
                idx = e["arg_index"] if "arg_index" in e.attributes() else -1
                args.append((idx, e.target))
        args.sort()
        for idx, tgt in args:
            if idx != 1:
                continue
            jt = self._vjava_type[tgt] or self._vdtype[tgt]
            if jt:
                return jt.rsplit(".", 1)[-1] if "." in jt else jt
        return ""

    def _elabel_is_ast(self, e, role: str) -> bool:
        try:
            return e["label"] == "ast" and e["role"] == role
        except Exception:
            return False

    def _java_iface_dispatch_targets(self, graph: "ig.Graph",
                                     target_vid: int,
                                     callee_name: str, call: int) -> list[int]:
        """Fix 137g: 接口方法 target → 实现类重写方法 vids。

        target 的 enclosing class 是 corpus 内 InterfaceDeclaration 时，
        通过 crg implements 索引把所有实现类的重写方法作为分发目标
        （java-only：以 target 节点文件后缀 .java 判定；上限 16 个
        实现类防边爆炸）。非接口方法/无实现/超限一律返回 []。
        """
        if target_vid is None or not callee_name:
            return []
        cached = self._iface_of_target.get(target_vid)
        if cached is not None:
            impls = cached
        else:
            impls = ""
            fp = self._vfile_path[target_vid]
            if fp.endswith(".java"):
                cls_vid = self._enclosing_class_vid(graph, target_vid)
                if cls_vid is not None and self._vraw_type[cls_vid] == \
                        "InterfaceDeclaration":
                    impls = self._java_type_key(self._vname[cls_vid], cls_vid) or ""
            self._iface_of_target[target_vid] = impls
        if not impls:
            return []
        out: list[int] = []
        for impl_cls in list(self._iface_implementors.get(impls, ()))[:16]:
            iv = self._java_override(target_vid, impl_cls, call)
            if iv is not None and iv != target_vid:
                out.append(iv)
        return out

    def _enclosing_class_vid(self, graph: "ig.Graph", vid: int) -> int | None:
        """Fix 137g: *vid* 的 enclosing class 节点（own 父链上溯）。

        先到 enclosing function（*vid* 本身是函数节点时直接从它起
        步——_enclosing_function 对函数节点会返回 None），再逐级 own-父
        上溯到最近的 class 节点。与 _enclosing_class_name 同型，但返回
        节点 vid 供 raw_type 检查。
        """
        if self._vlabel[vid] == NodeLabel.FUNCTION.value:
            start = vid
        else:
            start = self._enclosing_function(graph, vid)
        if start is None:
            return None
        cache = getattr(self, "_enclosing_cls_vid_cache", None)
        if cache is None:
            cache = self._enclosing_cls_vid_cache = {}
        if start in cache:
            return cache[start]
        result = None
        visited: set[int] = set()
        current = start
        for _ in range(10):
            if current in visited:
                break
            visited.add(current)
            if self._vlabel[current] == "class":
                result = current
                break
            parents = self._own_to.get(current, [])
            if not parents:
                break
            current = parents[0]
        cache[start] = result
        return result

    def _enclosing_function_lineno(self, graph: "ig.Graph", vid: int) -> tuple[int, int] | None:
        """Find the enclosing function's lineno range for *vid*.

        Uses cache to avoid repeated upward traversal.
        """
        cached = self._enclosing_fn_lineno_cache.get(vid)
        if cached is not None or vid in self._enclosing_fn_lineno_cache:
            return cached

        fn_vid = self._enclosing_function(graph, vid)
        if fn_vid is None:
            # Fallback: walk all incoming edges (not just own) to find function.
            # Identifiers may only have ast edges to intermediate operator nodes.
            visited: set[int] = set()
            current = vid
            for _ in range(15):
                if current in visited:
                    break
                visited.add(current)
                found = False
                # First pass: check all incoming for a direct function parent
                for source in self._incoming_to.get(current, []):
                    if self._vlabel[source] == NodeLabel.FUNCTION.value:
                        fn_vid = source
                        found = True
                        break
                if found:
                    break
                # Move up one level: prefer own edge, then ast edge
                moved = False
                for parent_vid in self._own_to.get(current, []):
                    current = parent_vid
                    moved = True
                    break
                if not moved:
                    # Walk ast edges in reverse
                    ast_sources = self._ast_to.get(current, [])
                    if ast_sources:
                        current = ast_sources[0][0]  # take first ast parent
                        moved = True
                if not moved:
                    break

        if fn_vid is None:
            self._enclosing_fn_lineno_cache[vid] = None
            return None
        start = self._vlineno[fn_vid]
        result = (start, start + 200)
        self._enclosing_fn_lineno_cache[vid] = result
        return result
