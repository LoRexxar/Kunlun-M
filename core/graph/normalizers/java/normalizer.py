"""Java AST Normalizer — maps javalang AST output to UnifiedNode / UnifiedEdge.

Converts Java source parsed by ``javalang.parse.parse()`` into the unified
intermediate representation used by the AST graph engine.
"""

from __future__ import annotations

import json

import hashlib
import os
from typing import Any

from core.graph.node_edge_schema import (
    NodeLabel,
    EdgeLabel,
    ClassType,
    FunctionType,
    OperatorType,
    BranchType,
    ImportType,
    IdentifierType,
    ConstType,
    CgCallType,
    AstRole,
    MemberAccessType,
    CrgType,
    FrgType,
)

__all__ = ["Normalizer"]

# ---------------------------------------------------------------------------
# javalang node type → classification sets
# ---------------------------------------------------------------------------

_CLASS_TYPES = {
    "ClassDeclaration", "EnumDeclaration", "InterfaceDeclaration",
    "RecordDeclaration",
}

_FUNCTION_TYPES = {
    "MethodDeclaration", "ConstructorDeclaration",
    "LambdaExpression",
}

_CALL_TYPES = {
    "MethodInvocation",
}

_BRANCH_TYPES = {
    "IfStatement", "TernaryExpression",
    "ForStatement", "WhileStatement", "DoStatement",
    "SwitchStatement", "SwitchStatementCase",
    "TryStatement", "CatchClause",
}

_IMPORT_TYPES = {
    "Import",
}

_BINARY_OP_TYPES = {
    "BinaryOperation",
}


# ---------------------------------------------------------------------------
# Normalizer
# ---------------------------------------------------------------------------

class Normalizer:
    """Converts javalang AST output into UnifiedNode / UnifiedEdge lists.

    Usage::

        norm = Normalizer()
        file_node, nodes, edges = norm.normalize(
            ast_nodes=javalang.parse.parse(source),
            file_path="/path/to/File.java",
            source_content=source,
        )
    """

    language = "java"

    def normalize(
        self,
        ast_nodes: Any,
        file_path: str,
        source_content: str | None = None,
    ) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
        content_hash = ""
        if source_content:
            content_hash = hashlib.md5(
                source_content.encode("utf-8", errors="ignore")
            ).hexdigest()

        file_node: dict[str, Any] = {
            "label": NodeLabel.FILE.value,
            "name": os.path.basename(file_path),
            "lineno": 0,
            "language": self.language,
            "attrs": {
                "location": file_path,
                "content_hash": content_hash,
            },
        }

        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []

        def _add_node(nd: dict[str, Any]) -> int:
            pos = len(nodes)
            nodes.append(nd)
            attrs = nd.get("attrs", {})
            if nd["label"] == NodeLabel.PARAMETER.value or attrs.get("raw_type") in (
                    "VariableDeclarator", "TryResource", "CatchClauseParameter"):
                attrs["java_local_slot"] = str(pos)
            if nd.get("attrs", {}).get("java_type"):
                self._types[pos] = nd["attrs"]["java_type"]
            return pos

        def _add_edge(ed: dict[str, Any]) -> None:
            edges.append(ed)

        self._types = {}
        self._type_arguments = {}
        self._fields = {}
        self._field_slots = {}
        self._interfaces = set()
        self._jump_scopes = []
        self._locals = {}
        self._capture = None
        self._statement_labels = {}
        package = getattr(ast_nodes, "package", None)
        self._package = (getattr(package, "name", None) if package is not None
                         else "" if hasattr(ast_nodes, "package") else None)
        file_node["attrs"]["java_package"] = self._package
        file_pos = _add_node(file_node)
        ctx_stack: list[tuple[int, str, str]] = [(file_pos, NodeLabel.FILE.value, "<file>")]

        # CompilationUnit: imports + types
        imports = getattr(ast_nodes, "import", None) or getattr(ast_nodes, "imports", []) or []
        for imp in imports:
            self._walk_node(imp, _add_node, _add_edge, ctx_stack, file_path, 0)

        top_types = getattr(ast_nodes, "types", []) or []
        top_idx = len(imports)
        for td in top_types:
            self._walk_node(td, _add_node, _add_edge, ctx_stack, file_path, top_idx)
            top_idx += 1

        for index, label in self._statement_labels.items():
            nodes[index]["attrs"]["statement_label"] = label
        assert nodes[0] is file_node
        return file_node, nodes[1:], edges

    # ===================================================================
    # Walk dispatch
    # ===================================================================

    def _walk_node(self, ast_node, add_node, add_edge, ctx_stack, file_path, depth):
        kind = type(ast_node).__name__
        label = getattr(ast_node, "label", None)
        loop = kind in ("ForStatement", "WhileStatement", "DoStatement")
        boundary = kind in _FUNCTION_TYPES
        args = ast_node, add_node, add_edge, ctx_stack, file_path, depth
        scoped = loop or kind in ("BlockStatement", "SwitchStatement")
        if not (scoped or label or boundary):
            return self._walk_expression(*args)
        if scoped:
            saved = self._locals
            self._locals = saved.copy()
        pending = []
        self._jump_scopes.append((label, loop, kind, pending))
        try:
            pos = self._walk_expression(*args)
        finally:
            self._jump_scopes.pop()
            if scoped:
                self._locals = saved
        if pos is not None:
            if label:
                self._statement_labels[pos] = label
            for jump in pending:
                add_edge({"label": EdgeLabel.USE.value, "source": jump, "target": pos,
                          "attrs": {"role": "jump_target"}})
        return pos

    def _walk_expression(
        self,
        ast_node: Any,
        add_node,
        add_edge,
        ctx_stack: list[tuple[int, str]],
        file_path: str,
        depth: int,
    ) -> int | None:
        if ast_node is None:
            return None

        node_type = type(ast_node).__name__

        # 括号外前缀也可能挂在 BinaryOperation 上，且不出现在其打印字段中。
        prefix = getattr(ast_node, "prefix_operators", None)
        postfix = getattr(ast_node, "postfix_operators", None)
        # Assignment 的括号外前缀是解析器附加属性，赋值结果本身不能自增或自减。
        wrapped_assignment = (node_type == "Assignment" and prefix and not postfix
                              and all(op in ("!", "+", "-", "~") for op in prefix))
        if wrapped_assignment or (prefix or postfix) and node_type in (
                "MemberReference", "BinaryOperation", "Literal", "MethodInvocation", "ArrayCreator", "Cast", "TernaryExpression"):
            from copy import copy

            bare = copy(ast_node)
            bare.prefix_operators = []
            bare.postfix_operators = []
            # 链式调用的接收者可能共享同一份前缀列表，只在最外层消费一次。
            receiver = bare
            while prefix and getattr(getattr(receiver, "qualifier", None), "prefix_operators", None) is prefix:
                receiver.qualifier = copy(receiver.qualifier)
                receiver = receiver.qualifier
                receiver.prefix_operators = []
            operand = self._walk_node(bare, add_node, add_edge, ctx_stack, file_path, depth)
            inferred = self._types.get(operand, "")
            if node_type == "MemberReference" and not bare.qualifier and not bare.selectors:
                inferred = self._types.get(self._local_slot(bare.member), "")
            operations = [(op, "old") for op in postfix or ()]
            operations.extend((op, "new") for op in reversed(prefix or ()))
            for op, version in operations:
                update = op in ("++", "--")
                if op in ("+", "-", "~"):
                    if inferred in ("byte", "short", "char"):
                        inferred = "int"
                    elif inferred not in ("int", "long", "float", "double"):
                        inferred = ""
                elif op == "!":
                    inferred = "boolean"
                pos = add_node({
                    "label": NodeLabel.OPERATOR.value, "name": op,
                    "lineno": self._loc(ast_node)[0], "language": self.language,
                    "attrs": {"type": (OperatorType.AUG_ASSIGN if update else OperatorType.UNARY_OP).value,
                              "operator": op, "raw_type": node_type, "java_type": inferred,
                              **({"result_version": version} if update else {})},
                })
                self._own_edge(add_edge, ctx_stack, pos, depth)
                if operand is not None:
                    self._ast_edge(add_edge, pos, operand, AstRole.OPERAND.value)
                    if update:
                        self._ast_edge(add_edge, pos, operand, AstRole.LHS.value)
                operand = pos
            return operand

        if node_type in ("ArrayCreator", "ArrayInitializer"):
            creator = node_type == "ArrayCreator"
            entries = ast_node.dimensions if creator else ast_node.initializers
            attrs = {"raw_type": node_type, "type": ConstType.CONSTANT.value}
            if creator:
                attrs.update(rank=len(entries), java_type=self._type_text(ast_node.type))
            else:
                attrs.update(item_count=len(entries))
            array = add_node({"label": NodeLabel.CONST.value, "name": node_type,
                              "lineno": self._loc(ast_node)[0], "language": self.language,
                              "attrs": attrs})
            for index, entry in enumerate(entries):
                if entry is not None:
                    value = self._walk_node(entry, add_node, add_edge, ctx_stack, file_path, index)
                    if value is not None:
                        self._ast_edge(add_edge, array, value, "dimension" if creator else "value",
                                       {"index": index})
            if creator and ast_node.initializer is not None:
                init = self._walk_node(ast_node.initializer, add_node, add_edge, ctx_stack, file_path, 0)
                self._ast_edge(add_edge, array, init, "initializer")
            if creator and ast_node.selectors:
                return self._selectors(array, ast_node.selectors, self._loc(ast_node)[0],
                                       add_node, add_edge, ctx_stack, file_path, depth)
            return array

        # ---- Class ----------------------------------------------------
        if node_type in _CLASS_TYPES:
            return self._walk_class(ast_node, add_node, add_edge, ctx_stack,
                                     file_path, depth)

        # ---- Function / Method / Constructor / Lambda ----------------
        if node_type in _FUNCTION_TYPES:
            return self._walk_function(ast_node, add_node, add_edge, ctx_stack,
                                        file_path, depth)

        # ---- Import ----------------------------------------------------
        if node_type in _IMPORT_TYPES:
            return self._walk_import(ast_node, add_node, add_edge, ctx_stack,
                                      file_path, depth)

        # ---- Branch: IfStatement --------------------------------------
        if node_type == "IfStatement":
            return self._walk_if(ast_node, add_node, add_edge, ctx_stack,
                                  file_path, depth)

        # ---- Branch: TernaryExpression --------------------------------
        if node_type == "TernaryExpression":
            return self._walk_ternary(ast_node, add_node, add_edge, ctx_stack,
                                       file_path, depth)

        # ---- Branch: ForStatement -------------------------------------
        if node_type == "ForStatement":
            return self._walk_for(ast_node, add_node, add_edge, ctx_stack,
                                   file_path, depth)

        # ---- Branch: WhileStatement -----------------------------------
        if node_type == "WhileStatement":
            return self._walk_while(ast_node, add_node, add_edge, ctx_stack,
                                    file_path, depth)

        # ---- Branch: DoStatement --------------------------------------
        if node_type == "DoStatement":
            return self._walk_do_while(ast_node, add_node, add_edge, ctx_stack,
                                        file_path, depth)

        # ---- Branch: SwitchStatement ----------------------------------
        if node_type == "SwitchStatement":
            return self._walk_switch(ast_node, add_node, add_edge, ctx_stack,
                                      file_path, depth)

        # ---- Branch: TryStatement ------------------------------------
        if node_type == "TryStatement":
            return self._walk_try(ast_node, add_node, add_edge, ctx_stack,
                                   file_path, depth)

        # ---- Operators -----------------------------------------------
        if node_type == "MethodInvocation":
            return self._walk_call(ast_node, add_node, add_edge, ctx_stack,
                                    file_path, depth)

        if node_type == "ClassCreator":
            return self._walk_new(ast_node, add_node, add_edge, ctx_stack,
                                   file_path, depth)

        if node_type == "Assignment":
            return self._walk_assign(ast_node, add_node, add_edge, ctx_stack,
                                       file_path, depth)

        if node_type in _BINARY_OP_TYPES:
            return self._walk_binary(ast_node, add_node, add_edge, ctx_stack,
                                      file_path, depth)

        if node_type == "This":
            return self._emit_identifier(add_node, "this", 0,
                                           IdentifierType.THIS)

        if node_type in ("MemberReference", "SuperMemberReference"):
            return self._walk_member_ref(ast_node, add_node, add_edge, ctx_stack,
                                          file_path, depth)

        if node_type == "Cast":
            return self._walk_cast(ast_node, add_node, add_edge, ctx_stack,
                                    file_path, depth)

        if node_type == "SuperMethodInvocation":
            return self._walk_super_call(ast_node, add_node, add_edge,
                                          ctx_stack, file_path, depth)

        if node_type == "SuperConstructorInvocation":
            return self._walk_super_call(ast_node, add_node, add_edge,
                                          ctx_stack, file_path, depth)

        # Fix 211a (CVE-2026-133679 OFBiz): explicit constructor delegation
        # ``this(...)`` — ljavalang parses it as ExplicitConstructorInvocation
        # (distinct from SuperConstructorInvocation), but this normalizer had
        # no branch, so the statement fell into the generic child walk: its
        # argument nodes were emitted WITHOUT a call operator and without an
        # own-edge into the delegating ctor's body.  OFBiz
        # ProductStoreSurveyWrapper chains all request-shaped taint through
        # exactly this hop — the 3-arg ctor :65 delegates
        # ``this(productStoreSurveyAppl, partyId, passThru, null)`` into the
        # 4-arg ctor :42, and the :50 ``this.surveyTemplate =
        # productStoreSurveyAppl.getString("surveyTemplate")`` field write
        # lives ONLY in :42.  Without the hop the 4-arg ctor's parameter
        # stays an entry parameter (no caller-side dfg in-edge) and
        # parameters_back died at the :50 receiver with "unresolved method
        # 'getString' — return inconclusive".  Mirror _walk_super_call: emit
        # a METHOD_CALL op named 'this' (raw_type keeps the AST node type so
        # the dfg builder can recognize the delegation) with a THIS callee
        # identifier and arg_index-tagged arguments.
        if node_type == "ExplicitConstructorInvocation":
            return self._walk_ctor_delegation(ast_node, add_node, add_edge,
                                              ctx_stack, file_path, depth)

        # ---- Control flow ---------------------------------------------
        if node_type == "ReturnStatement":
            return self._walk_return(ast_node, add_node, add_edge, ctx_stack,
                                      file_path, depth)

        if node_type == "ThrowStatement":
            return self._walk_throw(ast_node, add_node, add_edge, ctx_stack,
                                      file_path, depth)

        if node_type in ("BreakStatement", "ContinueStatement"):
            return self._walk_jump(ast_node, add_node, add_edge, ctx_stack, depth)

        if node_type == "YieldStatement":
            return self._walk_yield(ast_node, add_node, add_edge, ctx_stack,
                                     file_path, depth)

        if node_type == "AssertStatement":
            return self._walk_assert(ast_node, add_node, add_edge, ctx_stack,
                                      file_path, depth)

        if node_type == "SynchronizedStatement":
            return self._walk_synchronized(ast_node, add_node, add_edge,
                                            ctx_stack, file_path, depth)

        # ---- Variable declarations ------------------------------------
        if node_type == "LocalVariableDeclaration":
            return self._walk_var_decl(ast_node, add_node, add_edge, ctx_stack,
                                        file_path, depth)

        if node_type == "FieldDeclaration":
            return self._walk_field_decl(ast_node, add_node, add_edge,
                                          ctx_stack, file_path, depth)

        # ---- Statements -----------------------------------------------
        if node_type == "BlockStatement":
            return self._walk_block(ast_node, add_node, add_edge, ctx_stack,
                                     file_path, depth)

        if node_type == "StatementExpression":
            return self._walk_expr_stmt(ast_node, add_node, add_edge, ctx_stack,
                                         file_path, depth)

        # ---- Leaf nodes -----------------------------------------------
        if node_type == "Literal":
            return self._walk_literal(ast_node, add_node, file_path)

        if node_type == "Annotation":
            return self._walk_annotation(ast_node, add_node, add_edge,
                                           ctx_stack, file_path, depth)

        # ---- Fallback: walk children ----------------------------------
        return self._walk_children(ast_node, add_node, add_edge, ctx_stack,
                                    file_path, depth)

    # ===================================================================
    # Leaf helpers
    # ===================================================================

    def _local_slot(self, name):
        # Lambda 的局部表独立，捕获的外层声明仍优先于同名字段。
        if name in self._locals:
            return self._locals[name]
        if self._capture:
            return self._capture[1].get(name)
        return None

    def _emit_identifier(self, add_node, name: str, lineno: int,
                          id_type: IdentifierType) -> int:
        binding = {}
        if id_type == IdentifierType.VARIABLE:
            local = self._local_slot(name)
            if local is not None:
                binding["java_local_slot"] = str(local)
            elif name in self._field_slots:
                binding["java_field_slot"] = self._field_slots[name]
        return add_node({
            "label": NodeLabel.IDENTIFIER.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {"type": id_type.value, **binding},
        })

    @staticmethod
    def _literal_type(text):
        if text.startswith('"'):
            return "java.lang.String"
        if text.startswith("'"):
            return "char"
        if text in ("true", "false"):
            return "boolean"
        if not text or not (text[0].isdigit() or text.startswith(".")):
            return ""
        token = text.lower()
        if token.endswith("l"):
            return "long"
        if token.startswith("0x") and "p" not in token:
            return "int"
        if token.endswith("f"):
            return "float"
        if token.endswith("d") or any(c in token for c in ".ep"):
            return "double"
        return "int"

    def _emit_const(self, add_node, name: str, lineno: int,
                     const_type: ConstType) -> int:
        return add_node({
            "label": NodeLabel.CONST.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {"type": const_type.value, "java_type": self._literal_type(name)},
        })

    def _own_edge(self, add_edge, ctx_stack, pos, depth):
        if ctx_stack:
            add_edge({
                "label": EdgeLabel.OWN.value,
                "source": ctx_stack[-1][0],
                "target": pos,
                "attrs": {"index": depth},
            })

    def _ast_edge(self, add_edge, source, target, role: str, extra=None):
        attrs: dict[str, Any] = {"role": role}
        if extra:
            attrs.update(extra)
        add_edge({
            "label": EdgeLabel.AST.value,
            "source": source,
            "target": target,
            "attrs": attrs,
        })

    # ===================================================================
    # Location helper
    # ===================================================================

    @staticmethod
    def _loc(node) -> tuple[int, int]:
        lineno = 0
        pos = getattr(node, "position", None)
        if pos and hasattr(pos, "line"):
            lineno = pos.line
        return lineno, lineno  # javalang doesn't provide end_lineno reliably

    # ===================================================================
    # Class
    # ===================================================================

    def _explicit_arguments(self, ref):
        """只保留可直接代入的实参；限定名的实参位于末段。"""
        for _ in range(9):
            if not getattr(ref, "sub_type", None):
                break
            if getattr(ref, "arguments", None):
                return [None]
            ref = ref.sub_type
        result = []
        for arg in getattr(ref, "arguments", None) or ():
            part = arg.type
            while part and not getattr(part, "arguments", None):
                part = getattr(part, "sub_type", None)
            result.append(None if part or arg.pattern_type or not arg.type else self._type_text(arg.type))
        return result

    def _type_bounds(self, node):
        return {p.name: [self._type_text(b) for b in p.extends or ()]
                for p in getattr(node, "type_parameters", None) or ()}

    def _walk_class(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno, _ = self._loc(node)
        name = getattr(node, "name", "") or "<anonymous>"
        node_type = type(node).__name__

        cls_type = ClassType.CLASS.value
        if node_type == "InterfaceDeclaration":
            cls_type = ClassType.INTERFACE.value
        elif node_type == "EnumDeclaration":
            cls_type = ClassType.ENUM.value
        elif node_type == "RecordDeclaration":
            cls_type = ClassType.CLASS.value

        pos = add_node({
            "label": NodeLabel.CLASS.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "fullname": name,
                "type": cls_type,
                "java_package": self._package,
                "java_declared_type": (f"{self._package}.{name}" if self._package else name),
                "java_bounds": json.dumps(self._type_bounds(node)),
                "java_parent_args": json.dumps([
                    self._type_text(a.type) for a in getattr(
                        getattr(node, "extends", None), "arguments", None) or ()
                ]),
                "raw_type": node_type,
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        if node_type == "InterfaceDeclaration":
            self._interfaces.add(pos)

        # CRG: extends
        extends = getattr(node, "extends", None)
        for parent in extends if isinstance(extends, list) else [extends]:
            ext_name = self._type_text(parent)
            if ext_name:
                parent_pos = add_node({
                    "label": NodeLabel.CLASS.value,
                    "name": ext_name,
                    "lineno": 0,
                    "language": self.language,
                    "attrs": {
                        "fullname": ext_name,
                        "type": ClassType.CLASS.value,
                        "is_external": True,
                    },
                })
                add_edge({
                    "label": EdgeLabel.CRG.value,
                    "source": pos,
                    "target": parent_pos,
                    "attrs": {"type": CrgType.EXTENDS.value,
                              "java_type_args": json.dumps(self._explicit_arguments(parent))},
                })

        # CRG: implements
        implements = getattr(node, "implements", []) or []
        for impl in implements:
            impl_name = self._type_text(impl)
            if impl_name:
                impl_pos = add_node({
                    "label": NodeLabel.CLASS.value,
                    "name": impl_name,
                    "lineno": 0,
                    "language": self.language,
                    "attrs": {
                        "fullname": impl_name,
                        "type": ClassType.INTERFACE.value,
                        "is_external": True,
                    },
                })
                add_edge({
                    "label": EdgeLabel.CRG.value,
                    "source": pos,
                    "target": impl_pos,
                    "attrs": {"type": CrgType.IMPLEMENTS.value,
                              "java_type_args": json.dumps(self._explicit_arguments(impl))},
                })

        # Body (methods, fields, inner classes)
        body = getattr(node, "body", []) or []
        ctx_stack.append((pos, NodeLabel.CLASS.value, name))

        previous_fields, previous_slots = self._enter_fields(pos, body)

        # Annotations — must be after class push so annotation own edges
        # point to the class node (find_sinks a: prefix relies on this)
        annotations = getattr(node, "annotations", []) or []
        for ann in annotations:
            self._walk_node(ann, add_node, add_edge, ctx_stack, file_path, 0)

        for idx, child in enumerate(body):
            self._walk_node(child, add_node, add_edge, ctx_stack, file_path,
                           idx)
        self._fields, self._field_slots = previous_fields, previous_slots
        ctx_stack.pop()

        return pos

    def _enter_fields(self, pos, body):
        # 字段可在方法之后声明。以当前类为边界，和局部变量共用声明类型表示。
        previous_fields, previous_slots = self._fields, self._field_slots
        self._fields = {
            decl.name: (self._declared_type(self._type_text(field.type), decl),
                        self._explicit_arguments(field.type))
            for field in body if type(field).__name__ == "FieldDeclaration"
            for decl in field.declarators
        }

        # 同一编译单元内用所属类节点与成员名标识字段，声明顺序不影响查找。
        self._field_slots = {key: f"{pos}:{key}" for key in self._fields}
        return previous_fields, previous_slots

    # ===================================================================
    # Function / Method / Constructor / Lambda
    # ===================================================================

    def _walk_function(self, node, add_node, add_edge,
                       ctx_stack, file_path, depth) -> int:
        lineno, _ = self._loc(node)
        node_type = type(node).__name__

        if node_type == "MethodDeclaration":
            name = getattr(node, "name", "") or "<anonymous>"
            return_type = getattr(node, "return_type", "")
            modifiers = getattr(node, "modifiers", set()) or set()
            is_static = "static" in modifiers
        elif node_type == "ConstructorDeclaration":
            name = getattr(node, "name", "") or "<init>"
            return_type = ""
            modifiers = getattr(node, "modifiers", set()) or set()
            is_static = False
        elif node_type == "LambdaExpression":
            name = "<lambda>"
            return_type = ""
            modifiers = set()
            is_static = False
        else:
            name = "<anonymous>"
            return_type = ""
            modifiers = set()
            is_static = False

        # Parameters
        params = getattr(node, "parameters", []) or []
        param_strs = []
        for p in params:
            pname = p if isinstance(p, str) else getattr(p, "name", None) or getattr(p, "member", "?")
            ptype = getattr(p, "type", None)
            type_text = self._type_text(ptype) if ptype else "?"
            if getattr(p, "varargs", False):
                type_text += "..."
            param_strs.append(f"{type_text} {pname}")

        signature = f"{name}({', '.join(param_strs)})"
        if return_type:
            rt_text = self._type_text(return_type) if not isinstance(return_type, str) else return_type
            signature = f"{rt_text} {signature}"

        if node_type == "ConstructorDeclaration":
            func_type = FunctionType.CONSTRUCTOR.value
        elif node_type == "LambdaExpression":
            func_type = FunctionType.LAMBDA.value
        else:
            func_type = FunctionType.METHOD.value

        # Resolve enclosing class name from ctx_stack for qualified fullname
        # e.g. "CommentsCache.parse" instead of bare "parse"
        enclosing_class = ""
        interface = False
        for entry in reversed(ctx_stack):
            if entry[1] == NodeLabel.CLASS.value:
                enclosing_class = entry[2]
                interface = entry[0] in self._interfaces
                break
        fullname = f"{enclosing_class}.{name}" if enclosing_class else name

        pos = add_node({
            "label": NodeLabel.FUNCTION.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "fullname": fullname,
                "type": func_type,
                "java_owner": f"{self._package}.{enclosing_class}" if self._package else enclosing_class,
                "java_package": self._package,
                "java_final": "final" in modifiers,
                "java_abstract": "abstract" in modifiers or (
                    interface and getattr(node, "body", None) is None),
                "java_access": next((m for m in ("private", "protected", "public") if m in modifiers),
                                    "public" if interface else "package"),
                "java_bounds": json.dumps(self._type_bounds(node)),
                "java_varargs": bool(params and getattr(params[-1], "varargs", False)),
                "signature": signature,
                "return_type": rt_text if return_type else "",
                "file_path": file_path,
                "raw_type": node_type,
                "static": is_static,
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Push context first — annotations must be after function push
        # so annotation own edges point to the function node
        ctx_stack.append((pos, NodeLabel.FUNCTION.value, name))
        # Reset per-function local variable type tracking (for var inference)
        previous = self._locals, self._capture
        self._locals = {}
        self._capture = None
        if node_type == "LambdaExpression":
            visible = dict(previous[1][1]) if previous[1] else {}
            visible.update(previous[0])
            self._capture = pos, visible, set()

        # Annotations
        annotations = getattr(node, "annotations", []) or []
        for ann in annotations:
            self._walk_node(ann, add_node, add_edge, ctx_stack, file_path, 0)

        # Parameters
        for idx, param in enumerate(params):
            p_pos = self._walk_parameter(param, add_node, add_edge, file_path)
            if p_pos is not None:
                pname = param if isinstance(param, str) else getattr(param, "name", None) or getattr(param, "member", "")
                self._locals[pname] = p_pos
                self._type_arguments[p_pos] = self._explicit_arguments(getattr(param, "type", None))
                add_edge({
                    "label": EdgeLabel.OWN.value,
                    "source": pos,
                    "target": p_pos,
                    "attrs": {"index": idx},
                })

        # Body
        body = getattr(node, "body", None)
        if body is not None:
            if isinstance(body, list):
                body_offset = len(params)
                for child_idx, child in enumerate(body):
                    self._walk_node(child, add_node, add_edge, ctx_stack,
                                   file_path, body_offset + child_idx)
            elif hasattr(body, "statements"):
                body_offset = len(params)
                for child_idx, child in enumerate(body.statements or []):
                    self._walk_node(child, add_node, add_edge, ctx_stack,
                                   file_path, body_offset + child_idx)
            elif node_type == "LambdaExpression":
                # 目标接口可能为 void，保留表达式根而不虚构 return。
                root = self._walk_node(body, add_node, add_edge, ctx_stack, file_path, len(params))
                if root is not None:
                    self._ast_edge(add_edge, pos, root, "expression_body")
            elif isinstance(body, type(node)):  # Could be a Node
                self._walk_node(body, add_node, add_edge, ctx_stack,
                               file_path, len(params))

        self._locals, self._capture = previous
        ctx_stack.pop()
        return pos

    def _walk_parameter(self, param_node, add_node, add_edge,
                       file_path) -> int | None:
        if param_node is None:
            return None
        # Fix 79e (CVE-2026-32613): javalang/ljavalang types an INFERRED
        # lambda parameter (`artifact -> ...`, no parentheses/types) as a
        # plain str in LambdaExpression.parameters.  getattr(str, 'name')
        # is '' → the parameter node was silently dropped, leaving every
        # body use of the lambda param an orphan with no dfg upstream.
        if isinstance(param_node, str):
            if not param_node:
                return None
            p_pos = add_node({
                "label": NodeLabel.PARAMETER.value,
                "name": param_node,
                "lineno": 0,
                "language": self.language,
                "attrs": {
                    "type": IdentifierType.VARIABLE.value,
                    "java_type": "",
                    "file_path": file_path,
                },
            })
            return p_pos
        # Fix 79e-2: ljavalang types an INFERRED lambda parameter
        # (``artifact -> ...``) as a MemberReference (member='artifact')
        # rather than a FormalParameter — no 'name' attr, so it was dropped.
        lineno, _ = self._loc(param_node)
        name = getattr(param_node, "name", "") or ""
        if not name and getattr(param_node, "member", ""):
            name = param_node.member
            p_pos = add_node({
                "label": NodeLabel.PARAMETER.value,
                "name": name,
                "lineno": lineno,
                "language": self.language,
                "attrs": {
                    "type": IdentifierType.VARIABLE.value,
                    "java_type": "",
                    "file_path": file_path,
                },
            })
            return p_pos
        if not name:
            return None
        ptype = getattr(param_node, "type", None)
        type_text = self._type_text(ptype) if ptype else ""
        if getattr(param_node, "varargs", False):
            type_text += "[]"

        ref = ptype
        while getattr(ref, "sub_type", None):
            ref = ref.sub_type
        type_args = getattr(ref, "arguments", None) or ()
        constrained = any(arg.type or arg.pattern_type not in (None, "?") for arg in type_args)
        # Collect parameter-level annotations (e.g. @RequestParam)
        param_annotations = getattr(param_node, "annotations", []) or []

        p_pos = add_node({
            "label": NodeLabel.PARAMETER.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": IdentifierType.VARIABLE.value,
                "java_type": type_text,
                **({"java_constrained": True,
                    "java_single_argument": self._explicit_arguments(ptype)[0] or ""}
                   if constrained and len(type_args) == 1 else
                   {"java_constrained": True} if constrained else {}),
                "file_path": file_path,
            },
        })

        # Create annotation nodes with own edges: parameter → annotation
        for ann in param_annotations:
            ann_name = getattr(ann, "name", "") or "<annotation>"
            ann_lineno, _ = self._loc(ann)
            a_pos = add_node({
                "label": NodeLabel.ANNOTATION.value,
                "name": ann_name,
                "lineno": ann_lineno,
                "language": self.language,
                "attrs": {"raw_type": "Annotation", "scope": "param-annotation"},
            })
            add_edge({
                "label": EdgeLabel.OWN.value,
                "source": p_pos,
                "target": a_pos,
                "attrs": {"scope": "param-annotation"},
            })

        return p_pos

    # ===================================================================
    # Type text helper
    # ===================================================================

    @staticmethod
    def _declared_type(base, declarator):
        return base + "[]" * len(getattr(declarator, "dimensions", None) or ())

    @staticmethod
    def _type_text(tnode) -> str:
        if tnode is None:
            return ""
        if isinstance(tnode, str):
            return tnode
        # Fix 79 (CVE-2026-32613): nested declared types are name+sub_type
        # chains in javalang — `Map.Entry<String,Object>` is
        # ReferenceType(name=Map, sub_type=ReferenceType(name=Entry,...)).
        # Returning only `.name` collapsed it to "Map", so receiver-typed
        # builtin lookups (Map.Entry.getValue) could never hit.
        name = getattr(tnode, "name", "") or ""
        parts = [name]
        sub = getattr(tnode, "sub_type", None)
        _guard = 0
        while sub is not None and _guard < 8:
            sub_name = getattr(sub, "name", "") or ""
            if not sub_name:
                break
            parts.append(sub_name)
            sub = getattr(sub, "sub_type", None)
            _guard += 1
        text = ".".join(p for p in parts if p)
        # Fix 143q (CVE-2026-129448): array dimensions are part of the
        # type's injectability semantics.  javalang carries them as a
        # `dimensions` list ([None] for `byte[]`, [None, None] for
        # `int[][]`) — dropping the suffix collapsed `byte[] pBytes` to
        # java_type "byte", and the numeric-primitive gate
        # (GraphAnalyzer entry-param handling) legitimately terminated
        # the walk: a scalar byte can never carry a payload.  But a
        # byte[] IS the payload container (xmlrpc SerializableParser:
        # the anonymous Base64.Decoder.writeBuffer(byte[] pBytes,...)
        # hands attacker base64 through to baos.write).  Preserving
        # "[]" keeps arrays out of the numeric set (BFS continues into
        # the caller binding) and makes typed-receiver lookups MORE
        # precise — a String[] receiver no longer falsely matches the
        # "String.*" builtin entries.
        dims = getattr(tnode, "dimensions", None) or []
        if dims:
            text = text + ("[]" * len(dims))
        return text

    # ===================================================================
    # Import
    # ===================================================================

    def _walk_import(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno, _ = self._loc(node)
        path = getattr(node, "path", "") or ""
        static = getattr(node, "static", False)
        import_type = ImportType.IMPORT.value

        name = path
        if static:
            name = f"static {path}"

        pos = add_node({
            "label": NodeLabel.IMPORT.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": import_type,
                "source": path,
                "raw_type": "Import",
                "java_import_kind": ("static_" if static else "") + (
                    "wildcard" if getattr(node, "wildcard", False) else "single"),
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        if path:
            dep_pos = add_node({
                "label": NodeLabel.DEPENDENCY.value,
                "name": path,
                "lineno": lineno,
                "language": self.language,
                "attrs": {"source": path},
            })
            add_edge({
                "label": EdgeLabel.FRG.value,
                "source": pos,
                "target": dep_pos,
                "attrs": {"type": FrgType.IMPORT.value},
            })

        return pos

    # ===================================================================
    # Branch: IfStatement
    # ===================================================================

    def _walk_if(self, node, add_node, add_edge,
                 ctx_stack, file_path, depth) -> int:
        lineno, _ = self._loc(node)
        condition = getattr(node, "condition", None)
        then_stmt = getattr(node, "then_statement", None)
        else_stmt = getattr(node, "else_statement", None)

        cond_text = self._expr_text(condition)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": cond_text or "<if>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.IF.value,
                "condition": cond_text,
                "raw_type": "IfStatement",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # condition
        if condition is not None:
            cond_pos = self._walk_node(condition, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if cond_pos is not None:
                self._ast_edge(add_edge, pos, cond_pos, AstRole.CONDITION.value)

        # then
        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        if then_stmt is not None:
            self._walk_stmt_list(then_stmt, add_node, add_edge, ctx_stack,
                                file_path, 0)
        ctx_stack.pop()

        # else / elif
        if else_stmt is not None:
            # else if 也必须通过假分支进入，不能成为真分支的后继。
            if hasattr(else_stmt, "statements"):
                # else block
                else_pos = add_node({
                    "label": NodeLabel.BRANCH.value,
                    "name": "<else>",
                    "lineno": 0,
                    "language": self.language,
                    "attrs": {
                        "type": BranchType.ELSE.value,
                        "condition": "",
                        "raw_type": "Else",
                    },
                })
                self._ast_edge(add_edge, pos, else_pos, AstRole.IFFALSE.value)
                ctx_stack.append((else_pos, NodeLabel.BRANCH.value))
                for idx, stmt in enumerate(else_stmt.statements or []):
                    self._walk_node(stmt, add_node, add_edge, ctx_stack,
                                   file_path, idx)
                ctx_stack.pop()
            else:
                # else with single statement
                else_pos = add_node({
                    "label": NodeLabel.BRANCH.value,
                    "name": "<else>",
                    "lineno": 0,
                    "language": self.language,
                    "attrs": {
                        "type": BranchType.ELSE.value,
                        "condition": "",
                        "raw_type": "Else",
                    },
                })
                self._ast_edge(add_edge, pos, else_pos, AstRole.IFFALSE.value)
                ctx_stack.append((else_pos, NodeLabel.BRANCH.value))
                self._walk_node(else_stmt, add_node, add_edge, ctx_stack,
                               file_path, 0)
                ctx_stack.pop()

        return pos

    # ===================================================================
    # Branch: TernaryExpression
    # ===================================================================

    def _walk_ternary(self, node, add_node, add_edge,
                      ctx_stack, file_path, depth) -> int:
        lineno, _ = self._loc(node)
        condition = getattr(node, "condition", None)
        if_true = getattr(node, "if_true", None)
        if_false = getattr(node, "if_false", None)

        cond_text = self._expr_text(condition)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": cond_text or "<ternary>",
            "lineno": lineno,
            "language": self.language,
            "attrs": (attrs := {"type": BranchType.TERNARY.value, "condition": cond_text,
                                "raw_type": "TernaryExpression"}),
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        if condition is not None:
            cond_pos = self._walk_node(condition, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if cond_pos is not None:
                self._ast_edge(add_edge, pos, cond_pos, AstRole.CONDITION.value)

        true_pos = false_pos = None
        if if_true is not None:
            true_pos = self._walk_node(if_true, add_node, add_edge,
                                         ctx_stack, file_path, 0)
            if true_pos is not None:
                self._ast_edge(add_edge, pos, true_pos, AstRole.IFTRUE.value)

        if if_false is not None:
            false_pos = self._walk_node(if_false, add_node, add_edge,
                                          ctx_stack, file_path, 0)
            if false_pos is not None:
                self._ast_edge(add_edge, pos, false_pos, AstRole.IFFALSE.value)

        left = self._types.get(true_pos)
        if left and left == self._types.get(false_pos):
            self._types[pos] = left
            attrs["java_type"] = left
        return pos

    # ===================================================================
    # Branch: ForStatement
    # ===================================================================

    def _walk_for(self, node, add_node, add_edge,
                  ctx_stack, file_path, depth) -> int:
        lineno, _ = self._loc(node)
        control = getattr(node, "control", None)
        body = getattr(node, "body", None)
        loop_attrs = {}
        if type(control).__name__ == "ForControl" and control.condition is None:
            loop_attrs["no_condition"] = True
        elif type(control).__name__ == "EnhancedForControl":
            iterable = control.iterable
            if type(iterable).__name__ == "ArrayCreator" and not iterable.selectors:
                init = iterable.initializer
                if init is not None:
                    loop_attrs["iteration_size"] = len(init.initializers or [])

        node_dict = {
            "label": NodeLabel.BRANCH.value,
            "name": "<for>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.FOR.value,
                "condition": "",
                "raw_type": "ForStatement",
                **loop_attrs,
            },
        }
        pos = add_node(node_dict)

        self._own_edge(add_edge, ctx_stack, pos, depth)

        if control is not None:
            ctrl_type = type(control).__name__

            if ctrl_type == "ForControl":
                init = getattr(control, "init", None)
                cond = getattr(control, "condition", None)
                update = getattr(control, "update", []) or []

                ctrl_condition = self._expr_text(cond)
                node_dict["attrs"]["condition"] = ctrl_condition

                loop_ctx = ctx_stack + [(pos, NodeLabel.BRANCH.value)]
                if init is not None:
                    from copy import copy
                    if isinstance(init, list):
                        items = init
                    else:
                        items = []
                        for decl in init.declarators:
                            item = copy(init)
                            item.declarators = [decl]
                            item._position = (getattr(decl, "position", None)
                                              or getattr(init, "position", None)
                                              or getattr(decl.initializer, "position", None)
                                              or node.position)
                            items.append(item)
                    for i, item in enumerate(items):
                        walk = self._walk_var_decl if type(item).__name__ == "VariableDeclaration" else self._walk_node
                        init_pos = walk(item, add_node, add_edge, loop_ctx, file_path, i)
                        if init_pos is not None:
                            self._ast_edge(add_edge, pos, init_pos, "init", {"index": i})

                if cond is not None:
                    cond_pos = self._walk_node(cond, add_node, add_edge,
                                                ctx_stack, file_path, 0)
                    if cond_pos is not None:
                        self._ast_edge(add_edge, pos, cond_pos,
                                        AstRole.CONDITION.value)

                for i, upd in enumerate(update):
                    upd_pos = self._walk_node(upd, add_node, add_edge,
                                               loop_ctx, file_path, i)
                    if upd_pos is not None:
                        self._ast_edge(add_edge, pos, upd_pos, "update", {"index": i})

            elif ctrl_type == "EnhancedForControl":
                var = getattr(control, "var", None)
                iterable = getattr(control, "iterable", None)

                # Change type to foreach
                node_dict["attrs"]["type"] = BranchType.FOREACH.value
                node_dict["name"] = "<for-each>"

                # 先在外层读取迭代源，再让循环变量在正文中生效。
                if iterable is not None:
                    iter_pos = self._walk_node(iterable, add_node, add_edge,
                                                ctx_stack, file_path, 0)
                    if iter_pos is not None:
                        self._ast_edge(add_edge, pos, iter_pos,
                                        AstRole.RHS.value)

                if var is not None:
                    # Fix 79 (CVE-2026-32613): javalang/ljavalang types the
                    # enhanced-for loop variable as VariableDeclaration (NOT
                    # LocalVariableDeclaration), which no dispatcher case
                    # handles — the generic children fallback silently
                    # dropped it, so `for (Map.Entry e : m.entrySet())`
                    # produced NO node for `e` and every use of `e` in the
                    # loop body was an unresolvable receiver.  Emit one
                    # identifier per declarator with its declared java_type.
                    var_type_name = type(var).__name__
                    if var_type_name == "VariableDeclaration":
                        _vd_lineno, _ = self._loc(var)
                        _vd_type = self._type_text(getattr(var, "type", None))
                        for _decl in (getattr(var, "declarators", []) or []):
                            _decl_name = getattr(_decl, "name", "")
                            if not _decl_name:
                                continue
                            _id_attrs = {
                                "type": IdentifierType.VARIABLE.value,
                                "raw_type": "VariableDeclarator",
                            }
                            if _vd_type:
                                _id_attrs["java_type"] = self._declared_type(_vd_type, _decl)
                            _id_pos = add_node({
                                "label": NodeLabel.IDENTIFIER.value,
                                "name": _decl_name,
                                "lineno": _vd_lineno,
                                "language": self.language,
                                "attrs": _id_attrs,
                            })
                            self._locals[_decl_name] = _id_pos
                            self._type_arguments[_id_pos] = self._explicit_arguments(var.type)
                            self._ast_edge(add_edge, pos, _id_pos,
                                           AstRole.LHS.value)
                    else:
                        var_pos = self._walk_node(var, add_node, add_edge,
                                                  ctx_stack, file_path, 0)
                        if var_pos is not None:
                            self._ast_edge(add_edge, pos, var_pos, AstRole.LHS.value)

        # Body
        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        if body is not None:
            self._walk_stmt_list(body, add_node, add_edge, ctx_stack,
                                file_path, 0)
        ctx_stack.pop()

        return pos

    # ===================================================================
    # Branch: WhileStatement
    # ===================================================================

    def _walk_while(self, node, add_node, add_edge,
                    ctx_stack, file_path, depth) -> int:
        lineno, _ = self._loc(node)
        condition = getattr(node, "condition", None)
        body = getattr(node, "body", None)

        cond_text = self._expr_text(condition)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": cond_text or "<while>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.WHILE.value,
                "condition": cond_text,
                "raw_type": "WhileStatement",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        if condition is not None:
            cond_pos = self._walk_node(condition, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if cond_pos is not None:
                self._ast_edge(add_edge, pos, cond_pos, AstRole.CONDITION.value)

        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        if body is not None:
            self._walk_stmt_list(body, add_node, add_edge, ctx_stack,
                                file_path, 0)
        ctx_stack.pop()

        return pos

    # ===================================================================
    # Branch: DoStatement
    # ===================================================================

    def _walk_do_while(self, node, add_node, add_edge,
                       ctx_stack, file_path, depth) -> int:
        lineno, _ = self._loc(node)
        body = getattr(node, "body", None)
        condition = getattr(node, "condition", None)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": "<do-while>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.WHILE.value,
                "condition": self._expr_text(condition),
                "raw_type": "DoStatement",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        if body is not None:
            self._walk_stmt_list(body, add_node, add_edge, ctx_stack,
                                file_path, 0)

        if condition is not None:
            cond_pos = self._walk_node(condition, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if cond_pos is not None:
                self._ast_edge(add_edge, pos, cond_pos, AstRole.CONDITION.value)
        ctx_stack.pop()

        return pos

    # ===================================================================
    # Branch: SwitchStatement
    # ===================================================================

    def _walk_switch(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno, _ = self._loc(node)
        expression = getattr(node, "expression", None)
        cases = getattr(node, "cases", []) or []

        subject = self._expr_text(expression)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": f"switch {subject}" if subject else "<switch>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.SWITCH.value,
                "condition": subject,
                "raw_type": "SwitchStatement",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        if expression is not None:
            expr_pos = self._walk_node(expression, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if expr_pos is not None:
                self._ast_edge(add_edge, pos, expr_pos, AstRole.CONDITION.value)

        for c_idx, case in enumerate(cases):
            case_val = getattr(case, "case", None)
            statements = getattr(case, "statements", []) or []

            # javalang: case_val is a list (Java supports "case a, b:")
            if not case_val:  # None or empty list
                case_name = "<default>"
                case_type = BranchType.DEFAULT.value
            else:
                # case_val is a list of Literal nodes
                case_parts = [self._expr_text(v) for v in case_val if v is not None]
                case_name = ", ".join(case_parts) if case_parts else f"<case {c_idx}>"
                case_type = BranchType.CASE.value

            case_pos = add_node({
                "label": NodeLabel.BRANCH.value,
                "name": case_name or f"<case {c_idx}>",
                "lineno": 0,
                "language": self.language,
                "attrs": {
                    "type": case_type,
                    "condition": case_name if case_val else "",
                    "raw_type": "SwitchStatementCase",
                },
            })

            add_edge({
                "label": EdgeLabel.OWN.value,
                "source": pos,
                "target": case_pos,
                "attrs": {"index": c_idx},
            })

            if case_val:
                for val_item in case_val:
                    if val_item is not None:
                        val_pos = self._walk_node(val_item, add_node, add_edge,
                                                    ctx_stack, file_path, 0)
                        if val_pos is not None:
                            self._ast_edge(add_edge, case_pos, val_pos,
                                           AstRole.CONDITION.value)

            ctx_stack.append((case_pos, NodeLabel.BRANCH.value))
            for idx, stmt in enumerate(statements):
                self._walk_node(stmt, add_node, add_edge, ctx_stack,
                               file_path, idx)
            ctx_stack.pop()

        return pos

    # ===================================================================
    # Branch: TryStatement
    # ===================================================================

    def _walk_try(self, node, add_node, add_edge,
                  ctx_stack, file_path, depth) -> int:
        lineno, _ = self._loc(node)
        block = getattr(node, "block", None)
        catches = getattr(node, "catches", []) or []
        finally_block = getattr(node, "finally_block", None)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": "<try>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.TRY.value,
                "condition": "",
                "raw_type": "TryStatement",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # 资源声明只延伸到 try 正文，各处理块均从外层词法环境开始。
        outer = self._locals
        self._locals = outer.copy()
        # try-with-resources: 处理 resource 变量声明
        # 每个资源如 try (Response response = client.newCall(request).execute())
        # 需要生成图节点以便 sink 检测能找到这些调用
        resources = getattr(node, "resources", None) or []
        for res in resources:
            res_name = getattr(res, "name", "")
            res_type = self._type_text(getattr(res, "type", None))
            res_value = getattr(res, "value", None)
            if res_value is None:
                continue
            # 用 _walk_node 处理初始化表达式（生成 operator/call 节点 + ast 边）
            val_pos = self._walk_node(res_value, add_node, add_edge,
                                     ctx_stack, file_path, 0)
            if val_pos is not None and res_name:
                # 生成 resource 变量的 identifier 节点
                id_attrs = {
                    "type": IdentifierType.VARIABLE.value,
                    "raw_type": "TryResource",
                }
                if res_type:
                    id_attrs["java_type"] = res_type
                id_pos = add_node({
                    "label": NodeLabel.IDENTIFIER.value,
                    "name": res_name,
                    "lineno": 0,
                    "language": self.language,
                    "attrs": id_attrs,
                })
                self._locals[res_name] = id_pos
                self._type_arguments[id_pos] = self._explicit_arguments(res.type)
                self._ast_edge(add_edge, pos, id_pos, "resource")
                # value → identifier 的 dfg 边（数据流）
                add_edge({
                    "label": EdgeLabel.DFG.value,
                    "source": val_pos,
                    "target": id_pos,
                    "attrs": {"raw_type": "resource_decl"},
                })


        # try body
        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        if block is not None:
            self._walk_stmt_list(block, add_node, add_edge, ctx_stack,
                                file_path, 0)

        # catches
        for c_idx, cc in enumerate(catches):
            self._locals = outer.copy()
            catch_pos = self._walk_catch(cc, add_node, add_edge, ctx_stack,
                                          file_path, 0)
            if catch_pos is not None:
                add_edge({
                    "label": EdgeLabel.OWN.value,
                    "source": pos,
                    "target": catch_pos,
                    "attrs": {"index": 1 + c_idx},
                })
        ctx_stack.pop()

        # finally
        if finally_block is not None:
            self._locals = outer.copy()
            fin_pos = add_node({
                "label": NodeLabel.BRANCH.value,
                "name": "<finally>",
                "lineno": 0,
                "language": self.language,
                "attrs": {
                    "type": BranchType.FINALLY.value,
                    "condition": "",
                    "raw_type": "Finally",
                },
            })
            add_edge({
                "label": EdgeLabel.OWN.value,
                "source": pos,
                "target": fin_pos,
                "attrs": {"index": 1 + len(catches)},
            })
            ctx_stack.append((fin_pos, NodeLabel.BRANCH.value))
            self._walk_stmt_list(finally_block, add_node, add_edge, ctx_stack,
                                 file_path, 0)
            ctx_stack.pop()

        self._locals = outer
        return pos

    def _walk_catch(self, node, add_node, add_edge,
                    ctx_stack, file_path, depth) -> int:
        lineno, _ = self._loc(node)
        parameter = getattr(node, "parameter", None)
        block = getattr(node, "block", None)

        exc_name = ""
        exc_types = []
        if parameter is not None:
            exc_name = getattr(parameter, "name", "")
            exc_types = getattr(parameter, "types", []) or []
            exc_type_text = ", ".join(self._type_text(t) for t in exc_types)
        else:
            exc_type_text = ""

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": f"catch {exc_name}" if exc_name else "<catch>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.CATCH.value,
                "condition": exc_name,
                "exception_name": exc_name,
                "exception_type": exc_type_text,
                "raw_type": "CatchClause",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        if exc_name:
            binding = add_node({
                "label": NodeLabel.IDENTIFIER.value, "name": exc_name,
                "lineno": lineno, "language": self.language,
                "attrs": {"type": IdentifierType.VARIABLE.value,
                          "raw_type": "CatchClauseParameter",
                          "java_type": exc_type_text if len(exc_types) == 1 else ""},
            })
            self._ast_edge(add_edge, pos, binding, AstRole.LHS.value)
            self._locals[exc_name] = binding

        # Walk exception type(s)
        for et in exc_types:
            et_pos = self._walk_node(et, add_node, add_edge, ctx_stack,
                                      file_path, 0)
            if et_pos is not None:
                self._ast_edge(add_edge, pos, et_pos, AstRole.CONDITION.value)

        # Walk block
        if block is not None:
            ctx_stack.append((pos, NodeLabel.BRANCH.value))
            self._walk_stmt_list(block, add_node, add_edge, ctx_stack,
                                file_path, 0)
            ctx_stack.pop()

        return pos

    # ===================================================================
    # Operator: MethodInvocation
    # ===================================================================

    def _capture_root(self, name, add_edge):
        # 字符串限定名只解析根声明，链式调用的接收表达式由原遍历处理。
        if not self._capture or not isinstance(name, str):
            return
        root = name.partition(".")[0]
        fn, visible, used = self._capture
        if root not in self._locals and root in visible and visible[root] not in used:
            used.add(visible[root])
            add_edge({"label": EdgeLabel.USE.value, "source": fn, "target": visible[root],
                      "attrs": {"role": "capture"}})

    def _walk_call(self, node, add_node, add_edge,
                   ctx_stack, file_path, depth) -> int:
        lineno, _ = self._loc(node)
        qualifier = getattr(node, "qualifier", None)
        receiver, args = "", []
        local = None
        field = ""
        parent_field = (type(qualifier).__name__ == "SuperMemberReference"
                        and not qualifier.qualifier and not qualifier.selectors)
        if parent_field:
            field = qualifier.member
        elif isinstance(qualifier, str):
            local = self._local_slot(qualifier)
            if local is not None:
                receiver, args = self._types.get(local, ""), self._type_arguments.get(local, [])
            else:
                field = qualifier
                receiver, args = self._fields.get(qualifier, ("", []))
        elif (type(qualifier).__name__ == "MemberReference"
              and type(qualifier.qualifier).__name__ == "This"
              and not qualifier.qualifier.qualifier and not qualifier.selectors):
            field = qualifier.member
            receiver, args = self._fields.get(field, ("", []))

        member = getattr(node, "member", "")
        arguments = getattr(node, "arguments", []) or []
        selectors = getattr(node, "selectors", []) or []

        self._capture_root(qualifier, add_edge)
        # Detect static calls: qualifier is a plain type name (str), not a node
        is_static_call = qualifier is not None and isinstance(qualifier, str)
        if is_static_call:
            call_type = OperatorType.STATIC_CALL.value
            cg_call_type = CgCallType.STATIC
            callee_text = qualifier + "." + member
            func_name = member
            func_fullname = callee_text
        elif qualifier:
            call_type = OperatorType.METHOD_CALL.value
            cg_call_type = CgCallType.METHOD
            callee_text = ("super." + field if parent_field else self._expr_text(qualifier)) + "." + member
            func_name = member
            func_fullname = callee_text
        else:
            call_type = OperatorType.CALL.value
            cg_call_type = CgCallType.DIRECT
            callee_text = member
            func_name = callee_text
            func_fullname = callee_text

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": callee_text,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": call_type,
                "raw_type": "MethodInvocation",
                "java_receiver_field": field,
                **({"java_receiver_field_slot": self._field_slots[field]}
                   if not parent_field and field in self._field_slots else {}),
                **({"java_receiver_slot": str(local)} if local is not None else {}),
                **({"java_super_field": True} if parent_field else {}),
                "java_receiver_args": json.dumps(args),
                "java_receiver_type": receiver,
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # qualifier
        if qualifier is not None:
            q_pos = self._walk_node(qualifier, add_node, add_edge, ctx_stack,
                                      file_path, 0)
            if q_pos is not None:
                self._ast_edge(add_edge, pos, q_pos, AstRole.CALLEE.value)

        # member name as identifier
        if member:
            mem_pos = self._emit_identifier(add_node, member, lineno,
                                              IdentifierType.PROPERTY)
            self._ast_edge(add_edge, pos, mem_pos, AstRole.CALLEE.value)

        # arguments
        for idx, arg in enumerate(arguments):
            arg_pos = self._walk_node(arg, add_node, add_edge, ctx_stack,
                                       file_path, idx)
            if arg_pos is not None:
                self._ast_edge(add_edge, pos, arg_pos, AstRole.ARG.value,
                               extra={"arg_index": idx})

        return self._selectors(pos, selectors, lineno, add_node, add_edge, ctx_stack, file_path, depth)

    def _selectors(self, pos, selectors, lineno, add_node, add_edge, ctx_stack, file_path, depth):
        # 逐层接续调用结果。遇到未知选择器时不可跨过它连接后面的下标。
        indexed = any(type(sel).__name__ == "ArraySelector" for sel in selectors)
        for sel in selectors:
            kind = type(sel).__name__
            if kind != "ArraySelector":
                selected = self._walk_node(sel, add_node, add_edge, ctx_stack, file_path, 0)
                if indexed:
                    if kind not in ("MethodInvocation", "MemberReference"):
                        selected = None
                    if selected is not None and pos is not None:
                        self._ast_edge(add_edge, selected, pos, "base")
                    pos = selected
                continue
            index = self._walk_node(sel.index, add_node, add_edge, ctx_stack, file_path, 0)
            if pos is None or index is None:
                pos = None
                continue
            access = add_node({
                "label": NodeLabel.OPERATOR.value, "name": "[]",
                "lineno": self._loc(sel)[0] or lineno, "language": self.language,
                "attrs": {"type": OperatorType.BINARY_OP.value, "operator": "[]",
                          "raw_type": kind},
            })
            self._own_edge(add_edge, ctx_stack, access, depth)
            self._ast_edge(add_edge, access, pos, "base")
            self._ast_edge(add_edge, access, index, "index")
            pos = access

        # NOTE: use edge generation moved to UseEdgeBuilder (phase 2).
        # It runs after DFG builder, enabling receiver type resolution.

        return pos

    # ===================================================================
    # Operator: Super calls
    # ===================================================================

    def _walk_super_call(self, node, add_node, add_edge,
                         ctx_stack, file_path, depth) -> int:
        lineno, _ = self._loc(node)
        node_type = type(node).__name__

        member = getattr(node, "member", "")
        arguments = getattr(node, "arguments", []) or []
        qualifier = getattr(node, "qualifier", None)

        callee_text = "super"
        if qualifier:
            callee_text = self._expr_text(qualifier) + ".super"
        if member:
            callee_text += "." + member

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": callee_text,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.METHOD_CALL.value,
                "raw_type": node_type,
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Emit 'super' as SUPER identifier
        super_pos = self._emit_identifier(add_node, "super", lineno,
                                          IdentifierType.SUPER)
        self._ast_edge(add_edge, pos, super_pos, AstRole.CALLEE.value)

        for idx, arg in enumerate(arguments):
            arg_pos = self._walk_node(arg, add_node, add_edge, ctx_stack,
                                       file_path, idx)
            if arg_pos is not None:
                self._ast_edge(add_edge, pos, arg_pos, AstRole.ARG.value,
                               extra={"arg_index": idx})

        return pos

    def _walk_ctor_delegation(self, node, add_node, add_edge,
                              ctx_stack, file_path, depth) -> int:
        """Fix 211a (CVE-2026-133679 OFBiz): explicit constructor delegation
        ``this(...)`` — mirror of _walk_super_call for the ExplicitConstructor-
        Invocation node (see the dispatch-site comment for the OFBiz chain
        this hop carries)."""
        lineno, _ = self._loc(node)
        node_type = type(node).__name__

        arguments = getattr(node, "arguments", []) or []

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": "this",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.METHOD_CALL.value,
                "raw_type": node_type,
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Emit 'this' as THIS identifier (the callee)
        this_pos = self._emit_identifier(add_node, "this", lineno,
                                         IdentifierType.THIS)
        self._ast_edge(add_edge, pos, this_pos, AstRole.CALLEE.value)

        for idx, arg in enumerate(arguments):
            arg_pos = self._walk_node(arg, add_node, add_edge, ctx_stack,
                                      file_path, idx)
            if arg_pos is not None:
                self._ast_edge(add_edge, pos, arg_pos, AstRole.ARG.value,
                               extra={"arg_index": idx})

        return pos

    # ===================================================================
    # Operator: ClassCreator (new)
    # ===================================================================

    def _walk_new(self, node, add_node, add_edge,
                  ctx_stack, file_path, depth) -> int:
        lineno, _ = self._loc(node)
        creator_type = getattr(node, "type", None)
        arguments = getattr(node, "arguments", []) or []

        # javalang ClassCreator and BinaryOperation have no position —
        # fallback: recursively find first child AST node with a valid lineno
        if lineno == 0:
            def _deep_lineno(n, depth=0):
                if depth > 4:
                    return 0
                ln, _ = self._loc(n)
                if ln > 0:
                    return ln
                # javalang children is a list of raw attribute values, not callable
                raw_children = getattr(n, 'children', None)
                if raw_children and isinstance(raw_children, list):
                    for item in raw_children:
                        if item is None:
                            continue
                        # item can be an AST node or a list of AST nodes
                        if hasattr(item, 'position'):
                            result = _deep_lineno(item, depth + 1)
                            if result > 0:
                                return result
                        elif isinstance(item, list):
                            for child in item:
                                if child is not None and hasattr(child, 'position'):
                                    result = _deep_lineno(child, depth + 1)
                                    if result > 0:
                                        return result
                return 0
            lineno = _deep_lineno(node)

        type_text = ""
        if creator_type is not None:
            # Fix 143f-b: javalang represents qualified creators
            # (`new Base64.Decoder(...)`) as ReferenceType(name='Base64')
            # with a sub_type chain — name alone keeps only the first
            # qualifier segment.  Walk the chain so the anonymous-class
            # extends stub and the callee identifier carry the full path.
            parts = [getattr(creator_type, "name", "") or ""]
            sub = getattr(creator_type, "sub_type", None)
            while sub is not None:
                parts.append(getattr(sub, "name", "") or "")
                sub = getattr(sub, "sub_type", None)
            type_text = ".".join(p for p in parts if p)
            if not type_text:
                type_text = self._type_text(creator_type)

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": f"new {type_text}" if type_text else "<new>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.NEW.value,
                "raw_type": "ClassCreator",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Create callee identifier for the class name (e.g. "ProcessBuilder")
        # so find_sinks can resolve the callee name from operator's name
        # "new ProcessBuilder" → callee identifier "ProcessBuilder"
        if type_text:
            callee_pos = add_node({
                "label": NodeLabel.IDENTIFIER.value,
                "name": type_text,
                "lineno": lineno,
                "language": self.language,
                "attrs": {"type": "class_name"},
            })
            self._ast_edge(add_edge, pos, callee_pos, AstRole.CALLEE.value)
            # NOTE: use edge generation moved to UseEdgeBuilder (phase 2).

        # arguments
        for idx, arg in enumerate(arguments):
            arg_pos = self._walk_node(arg, add_node, add_edge, ctx_stack,
                                       file_path, idx)
            if arg_pos is not None:
                self._ast_edge(add_edge, pos, arg_pos, AstRole.ARG.value,
                               extra={"arg_index": idx})

        # Fix 143f (CVE-2026-129448): anonymous class body materialization.
        # javalang parses `new Base64.Decoder(1024){ ...methods... }` as a
        # ClassCreator with a non-empty ``body`` — the body members are real
        # MethodDeclarations that execute at runtime (virtual-dispatch
        # overrides of the base type).  The normalizer previously dropped
        # the body entirely, so the override (and every field it touches
        # through outer-instance capture) was invisible to the graph: the
        # xmlrpc SerializableParser chain died at Decoder.write →
        # writeBuffer → baos.write because "Decoder$1.writeBuffer" never
        # existed as a node.  Materialize a synthetic class node
        # (``{Base}${lineno}``, unique per creation site) with a crg
        # extends edge to the base type stub, then walk the body members
        # under it so their fullnames qualify as ``{Anon}.{method}``.
        body = getattr(node, "body", None)
        if body:
            base_simple = type_text.rsplit(".", 1)[-1] if type_text else ""
            anon_name = f"{base_simple}${lineno}" if base_simple else \
                f"Anonymous${lineno}"
            cls_pos = add_node({
                "label": NodeLabel.CLASS.value,
                "name": anon_name,
                "lineno": lineno,
                "language": self.language,
                "attrs": {
                    "fullname": anon_name,
                    "type": ClassType.CLASS.value,
                    "raw_type": "AnonymousClassDeclaration",
                },
            })
            # own: attach to the current scope (the enclosing method of the
            # creation expression) — enclosing_class climbs to this CLASS
            # node for the body methods.
            self._own_edge(add_edge, ctx_stack, cls_pos, depth)
            if base_simple:
                parent_pos = add_node({
                    "label": NodeLabel.CLASS.value,
                    "name": base_simple,
                    "lineno": 0,
                    "language": self.language,
                    "attrs": {
                        "fullname": base_simple,
                        "type": ClassType.CLASS.value,
                        "is_external": True,
                    },
                })
                add_edge({
                    "label": EdgeLabel.CRG.value,
                    "source": cls_pos,
                    "target": parent_pos,
                    "attrs": {"type": CrgType.EXTENDS.value},
                })
            previous = self._enter_fields(cls_pos, body)
            ctx_stack.append((cls_pos, NodeLabel.CLASS.value, anon_name))
            for idx, child in enumerate(body):
                self._walk_node(child, add_node, add_edge, ctx_stack,
                                file_path, idx)
            ctx_stack.pop()
            self._fields, self._field_slots = previous

        return pos

    # ===================================================================
    # Operator: Assignment
    # ===================================================================

    def _walk_assign(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno, _ = self._loc(node)
        # javalang Assignment is actually MemberReference with qualifier
        # In javalang, assignment is part of MemberReference or VariableDeclarator
        # Check for expressionl, expressionr
        op = node.type
        expressionl = getattr(node, "expressionl", None)
        lineno = lineno or self._loc(expressionl)[0]
        expressionr = getattr(node, "expressionr", None) or getattr(node, "value", None)

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": op,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": (OperatorType.ASSIGN if op == "=" else OperatorType.AUG_ASSIGN).value,
                "operator": op,
                "raw_type": "Assignment",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        if expressionl is not None:
            left_pos = self._walk_node(expressionl, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if left_pos is not None:
                self._ast_edge(add_edge, pos, left_pos, AstRole.LHS.value)

        if expressionr is not None:
            right_pos = self._walk_node(expressionr, add_node, add_edge,
                                         ctx_stack, file_path, 0)
            if right_pos is not None:
                self._ast_edge(add_edge, pos, right_pos, AstRole.RHS.value)

        return pos

    # ===================================================================
    # Operator: BinaryOperation
    # ===================================================================

    def _walk_binary(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno, _ = self._loc(node)
        operandl = getattr(node, "operandl", None)
        operandr = getattr(node, "operandr", None)
        operator = getattr(node, "operator", "")

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": operator,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.BINARY_OP.value,
                "operator": operator,
                "raw_type": "BinaryOperation",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        if operandl is not None:
            left_pos = self._walk_node(operandl, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if left_pos is not None:
                self._ast_edge(add_edge, pos, left_pos, AstRole.LEFT.value)

        if operandr is not None:
            right_pos = self._walk_node(operandr, add_node, add_edge,
                                         ctx_stack, file_path, 0)
            if right_pos is not None:
                self._ast_edge(add_edge, pos, right_pos, AstRole.RIGHT.value)

        return pos

    # ===================================================================
    # MemberReference
    # ===================================================================

    def _walk_member_ref(self, node, add_node, add_edge,
                         ctx_stack, file_path, depth) -> int:
        lineno, _ = self._loc(node)
        qualifier = getattr(node, "qualifier", None)
        member = getattr(node, "member", "")
        selectors = getattr(node, "selectors", []) or []

        if type(node).__name__ == "SuperMemberReference" and not qualifier:
            qualifier = "super"
        self._capture_root(qualifier, add_edge)
        # 无 qualifier 的 MemberReference 实际上是简单变量引用（如 "cmd"、"user"）
        # 不应作为 operator(method_call) 处理，而是作为 identifier(variable)
        if not qualifier:
            var_pos = self._emit_identifier(add_node, member, lineno,
                                            IdentifierType.VARIABLE)
            self._capture_root(member, add_edge)
            # Fix 143l (CVE-2026-129448): `TABLE[i]` arrives as a no-qualifier
            # MemberReference with ArraySelector selectors — the index
            # expression was dropped entirely, so subscript semantics
            # (index-dependent reads) were invisible.  Walk the index and
            # attach it to the container identifier via an ast operand edge
            # (consumed by the const-table read pass in the dfg builder).
            if len(selectors) > 1:
                return self._selectors(var_pos, selectors, lineno, add_node, add_edge, ctx_stack, file_path, depth)
            if var_pos is not None and selectors:
                for sel in selectors:
                    idx_expr = getattr(sel, "index", None)
                    if idx_expr is None:
                        continue
                    ipos = self._walk_node(idx_expr, add_node, add_edge,
                                           ctx_stack, file_path, 0)
                    if ipos is not None:
                        self._ast_edge(add_edge, var_pos, ipos,
                                       AstRole.OPERAND.value)
            return var_pos

        qualifier_text = self._expr_text(qualifier)
        full_name = f"{qualifier_text}.{member}" if qualifier_text else member
        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": full_name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.BINARY_OP.value,
                "operator": ".",
                "raw_type": "MemberReference",
                **({"java_field_slot": self._field_slots[member]}
                   if type(qualifier).__name__ == "This" and not qualifier.qualifier
                   and member in self._field_slots else {}),
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        if qualifier is not None:
            q_pos = (self._emit_identifier(add_node, qualifier, lineno, IdentifierType.VARIABLE)
                     if isinstance(qualifier, str) else
                     self._walk_node(qualifier, add_node, add_edge, ctx_stack, file_path, 0))
            if q_pos is not None:
                self._ast_edge(add_edge, pos, q_pos, "base")
                add_edge({
                    "label": EdgeLabel.MEMBER.value,
                    "source": q_pos,
                    "target": pos,
                    "attrs": {"access_type": MemberAccessType.PROPERTY.value},
                })

        if member:
            mem_pos = self._emit_identifier(add_node, member, lineno,
                                              IdentifierType.PROPERTY)
            self._ast_edge(add_edge, pos, mem_pos, AstRole.RIGHT.value)

        return self._selectors(pos, selectors, lineno, add_node, add_edge, ctx_stack, file_path, depth)

    # ===================================================================
    # Operator: Cast
    # ===================================================================

    def _walk_cast(self, node, add_node, add_edge,
                   ctx_stack, file_path, depth) -> int:
        lineno, _ = self._loc(node)
        cast_type = getattr(node, "type", None)
        expression = getattr(node, "expression", None)

        type_text = self._type_text(cast_type) if cast_type else "<unknown>"
        name = f"({type_text})"

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.TYPE_CAST.value,
                "raw_type": "Cast", "java_type": type_text,
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Expression being cast
        if expression is not None:
            expr_pos = self._walk_node(expression, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if expr_pos is not None:
                self._ast_edge(add_edge, pos, expr_pos, AstRole.RIGHT.value)

        return pos

    # ===================================================================
    # Control Flow
    # ===================================================================

    def _walk_return(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno, _ = self._loc(node)
        expression = getattr(node, "expression", None)

        pos = add_node({
            "label": NodeLabel.RETURN.value,
            "name": "<return>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {"raw_type": "ReturnStatement"},
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Add own edge from enclosing function to return node
        for ctx_item in reversed(ctx_stack):
            ctx_vid = ctx_item[0]
            ctx_label = ctx_item[1] if len(ctx_item) > 1 else ''
            if ctx_label == NodeLabel.FUNCTION.value:
                add_edge({
                    "label": EdgeLabel.OWN.value,
                    "source": ctx_vid,
                    "target": pos,
                    "attrs": {"index": depth, "scope": "function-return"},
                })
                break

        if expression is not None:
            expr_pos = self._walk_node(expression, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if expr_pos is not None:
                self._ast_edge(add_edge, pos, expr_pos, AstRole.VALUE.value)

        return pos

    def _walk_throw(self, node, add_node, add_edge,
                    ctx_stack, file_path, depth) -> int:
        lineno, _ = self._loc(node)
        expression = getattr(node, "expression", None)

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": "<throw>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.THROW.value,
                "raw_type": "ThrowStatement",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        if expression is not None:
            expr_pos = self._walk_node(expression, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if expr_pos is not None:
                self._ast_edge(add_edge, pos, expr_pos, AstRole.VALUE.value)

        return pos

    def _walk_jump(self, node, add_node, add_edge, ctx_stack, depth):
        breaking = type(node).__name__ == "BreakStatement"
        op = OperatorType.BREAK if breaking else OperatorType.CONTINUE
        target = node.goto
        pos = add_node({"label": NodeLabel.OPERATOR.value, "name": f"<{op.value}>",
                        "lineno": self._loc(node)[0], "language": self.language,
                        "attrs": {"type": op.value, "raw_type": type(node).__name__,
                                  "jump_label": target or ""}})
        self._own_edge(add_edge, ctx_stack, pos, depth)
        for label, loop, kind, pending in reversed(self._jump_scopes):
            if kind in _FUNCTION_TYPES:
                break
            if target:
                if label != target:
                    continue
                if not breaking and not loop:
                    break
            elif not loop and not (breaking and kind == "SwitchStatement"):
                continue
            pending.append(pos)
            break
        return pos

    def _walk_yield(self, node, add_node, add_edge,
                    ctx_stack, file_path, depth) -> int:
        lineno, _ = self._loc(node)
        expression = getattr(node, "expression", None)

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": "<yield>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.YIELD.value,
                "raw_type": "YieldStatement",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        if expression is not None:
            expr_pos = self._walk_node(expression, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if expr_pos is not None:
                self._ast_edge(add_edge, pos, expr_pos, AstRole.VALUE.value)

        return pos

    def _walk_assert(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno, _ = self._loc(node)
        condition = getattr(node, "condition", None)
        message = getattr(node, "message", None)

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": "<assert>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.BINARY_OP.value,
                "raw_type": "AssertStatement",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        if condition is not None:
            cond_pos = self._walk_node(condition, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if cond_pos is not None:
                self._ast_edge(add_edge, pos, cond_pos, AstRole.CONDITION.value)

        if message is not None:
            msg_pos = self._walk_node(message, add_node, add_edge,
                                       ctx_stack, file_path, 0)
            if msg_pos is not None:
                self._ast_edge(add_edge, pos, msg_pos, AstRole.VALUE.value)

        return pos

    def _walk_synchronized(self, node, add_node, add_edge,
                            ctx_stack, file_path, depth) -> int:
        lineno, _ = self._loc(node)
        lock = getattr(node, "lock", None)
        block = getattr(node, "block", None)

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": "<synchronized>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {"raw_type": "SynchronizedStatement"},
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        if lock is not None:
            lock_pos = self._walk_node(lock, add_node, add_edge, ctx_stack,
                                        file_path, 0)
            if lock_pos is not None:
                self._ast_edge(add_edge, pos, lock_pos, AstRole.CONDITION.value)

        if block is not None:
            ctx_stack.append((pos, NodeLabel.BRANCH.value))
            self._walk_stmt_list(block, add_node, add_edge, ctx_stack,
                                file_path, 0)
            ctx_stack.pop()

        return pos

    # ===================================================================
    # Variable declarations
    # ===================================================================

    def _infer_var_type_from_init(self, initializer) -> str:
        """只推断语法已明确的类型。调用结果留待选择声明后解析。"""
        init_type = type(initializer).__name__
        if init_type == "ClassCreator":
            tname = self._type_text(getattr(initializer, "type", None))
            if tname and tname[0:1].isupper():
                return tname

        elif init_type in ("Cast", "CastExpression"):
            tname = self._type_text(getattr(initializer, "type", None))
            if tname:
                return tname

        return ""

    def _walk_var_decl(self, node, add_node, add_edge,
                       ctx_stack, file_path, depth) -> int:
        lineno, _ = self._loc(node)
        declarators = getattr(node, "declarators", []) or []
        decl_type = self._type_text(getattr(node, "type", None))

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": "var",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.ASSIGN.value,
                "raw_type": "LocalVariableDeclaration",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        for decl in declarators:
            decl_name = getattr(decl, "name", "")
            initializer = getattr(decl, "initializer", None)

            id_attrs: dict = {
                "type": IdentifierType.VARIABLE.value,
                "raw_type": "VariableDeclarator",
            }
            effective_type = self._declared_type(decl_type, decl)
            if decl_type == "var" and initializer is not None:
                inferred = self._infer_var_type_from_init(initializer)
                if inferred:
                    effective_type = inferred
            if effective_type:
                id_attrs["java_type"] = effective_type

            id_pos = add_node({
                "label": NodeLabel.IDENTIFIER.value,
                "name": decl_name,
                "lineno": lineno,
                "language": self.language,
                "attrs": id_attrs,
            })

            if effective_type == "var":
                id_attrs["java_var_slot"] = str(id_pos)
            self._locals[decl_name] = id_pos
            self._type_arguments[id_pos] = self._explicit_arguments(getattr(node, "type", None))
            # assign → identifier (LHS) — DFG builder 需要 LHS/RHS 才能串联
            self._ast_edge(add_edge, pos, id_pos, AstRole.LHS.value)

            if initializer is not None:
                init_pos = self._walk_node(initializer, add_node, add_edge,
                                            ctx_stack, file_path, 0)
                if init_pos is not None:
                    # assign → initializer (RHS)
                    self._ast_edge(add_edge, pos, init_pos,
                                   AstRole.RHS.value)
                    # identifier → initializer (VALUE) — keep for backward compat
                    self._ast_edge(add_edge, id_pos, init_pos,
                                   AstRole.VALUE.value)

        return pos

    def _walk_field_decl(self, node, add_node, add_edge,
                          ctx_stack, file_path, depth) -> int:
        lineno, _ = self._loc(node)
        declarators = getattr(node, "declarators", []) or []
        decl_type = self._type_text(getattr(node, "type", None))
        owner = next((x[2] for x in reversed(ctx_stack) if x[1] == NodeLabel.CLASS.value), "")
        modifiers = getattr(node, "modifiers", None) or ()
        access = next((x for x in ("public", "protected", "private") if x in modifiers), "package")

        for decl in declarators:
            decl_name = getattr(decl, "name", "")
            initializer = getattr(decl, "initializer", None)

            id_attrs: dict = {
                "java_owner": f"{self._package}.{owner}" if self._package else owner,
                "java_package": self._package,
                "java_access": access,
                **({"java_field_slot": self._field_slots[decl_name]} if decl_name in self._field_slots else {}),
                "java_field_args": json.dumps(self._explicit_arguments(node.type)),
                "type": IdentifierType.FIELD.value,
                "raw_type": "FieldDeclaration",
            }
            if decl_type:
                id_attrs["java_type"] = self._declared_type(decl_type, decl)

            id_pos = add_node({
                "label": NodeLabel.IDENTIFIER.value,
                "name": decl_name,
                "lineno": lineno,
                "language": self.language,
                "attrs": id_attrs,
            })

            self._own_edge(add_edge, ctx_stack, id_pos, depth)

            if initializer is not None:
                init_pos = self._walk_node(initializer, add_node, add_edge,
                                            ctx_stack, file_path, 0)
                if init_pos is not None:
                    self._ast_edge(add_edge, id_pos, init_pos,
                                   AstRole.VALUE.value)

        return id_pos if declarators else None

    # ===================================================================
    # Statements
    # ===================================================================

    def _walk_block(self, node, add_node, add_edge,
                    ctx_stack, file_path, depth) -> int:
        stmts = getattr(node, "statements", []) or []
        if getattr(node, "label", None):
            pos = add_node({"label": NodeLabel.BRANCH.value, "name": "<block>",
                            "lineno": self._loc(node)[0], "language": self.language,
                            "attrs": {"type": "block", "raw_type": "BlockStatement"}})
            self._own_edge(add_edge, ctx_stack, pos, depth)
            self._walk_stmt_list(stmts, add_node, add_edge, ctx_stack + [(pos, NodeLabel.BRANCH.value)], file_path, 0)
            return pos
        last_pos = None
        for idx, child in enumerate(stmts):
            pos = self._walk_node(child, add_node, add_edge, ctx_stack,
                                 file_path, idx)
            if pos is not None:
                last_pos = pos
        return last_pos

    def _walk_expr_stmt(self, node, add_node, add_edge,
                        ctx_stack, file_path, depth) -> int:
        expression = getattr(node, "expression", None)
        if expression is not None:
            return self._walk_node(expression, add_node, add_edge, ctx_stack,
                                    file_path, depth)
        return None

    # ===================================================================
    # Annotation
    # ===================================================================

    def _walk_annotation(self, node, add_node, add_edge,
                         ctx_stack, file_path, depth) -> int:
        lineno, _ = self._loc(node)
        name = getattr(node, "name", "") or "<annotation>"

        pos = add_node({
            "label": NodeLabel.ANNOTATION.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {"raw_type": "Annotation"},
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk element-value pairs
        elements = getattr(node, "element", None)
        if elements is not None:
            if isinstance(elements, list):
                for elem in elements:
                    self._walk_node(elem, add_node, add_edge, ctx_stack,
                                   file_path, 0)
            else:
                self._walk_node(elements, add_node, add_edge, ctx_stack,
                               file_path, 0)

        return pos

    # ===================================================================
    # Literal
    # ===================================================================

    def _walk_literal(self, node, add_node, file_path) -> int:
        lineno, _ = self._loc(node)
        value = getattr(node, "value", None)

        if value is None:
            return None

        # Check for prefix/postfix unary operators (e.g., !true, -1, ++count)
        prefix = getattr(node, "prefix_operators", []) or []
        postfix = getattr(node, "postfix_operators", []) or []

        # If unary operators present, emit as UNARY_OP operator node
        if prefix or postfix:
            val_str = str(value)
            full_name = ""
            if prefix:
                full_name += "".join(prefix)
            full_name += val_str
            if postfix:
                full_name += "".join(postfix)
            pos = add_node({
                "label": NodeLabel.OPERATOR.value,
                "name": full_name,
                "lineno": lineno,
                "language": self.language,
                "attrs": {
                    "type": OperatorType.UNARY_OP.value,
                    "raw_type": "Literal",
                },
            })
            return pos

        # javalang Literal.value is source text: "10", '"hello"', 'true', etc.
        val_str = str(value)
        if val_str.startswith('"') or val_str.startswith("'"):
            const_type = ConstType.STRING
            name = val_str
        elif val_str == "true" or val_str == "false":
            const_type = ConstType.BOOLEAN
            name = val_str
        elif val_str == "null":
            const_type = ConstType.NULL
            name = val_str
        else:
            # Try numeric
            try:
                float(val_str)
                const_type = ConstType.NUMBER
                name = val_str
            except ValueError:
                const_type = ConstType.CONSTANT
                name = val_str

        return self._emit_const(add_node, name=name, lineno=lineno,
                                 const_type=const_type)

    # ===================================================================
    # Fallback: walk children
    # ===================================================================

    def _walk_children(self, node, add_node, add_edge,
                       ctx_stack, file_path, depth) -> int | None:
        if node is None:
            return None

        child_fields = [
            "body", "statements", "declarators", "properties", "elements",
            "arguments", "parameters", "expression", "expressionl",
            "expressionr", "condition", "operandl", "operandr", "qualifier",
            "member", "selectors", "init", "update", "control", "block",
            "catches", "finally_block", "parameter", "name", "value",
            "types", "iterable", "var", "cases", "case", "type", "elements",
            "annotations", "element",
        ]

        last_pos = None
        for field_name in child_fields:
            child = getattr(node, field_name, None)
            if child is None:
                continue
            if isinstance(child, list):
                for item in child:
                    if item is not None:
                        pos = self._walk_node(item, add_node, add_edge,
                                              ctx_stack, file_path, 0)
                        if pos is not None:
                            last_pos = pos
            elif hasattr(child, "position") or hasattr(child, "children"):
                pos = self._walk_node(child, add_node, add_edge, ctx_stack,
                                      file_path, 0)
                if pos is not None:
                    last_pos = pos

        return last_pos

    # ===================================================================
    # Utility: walk statement list (handles list vs BlockStatement)
    # ===================================================================

    def _walk_stmt_list(self, stmt, add_node, add_edge, ctx_stack,
                        file_path, start_idx) -> None:
        if stmt is None:
            return
        if isinstance(stmt, list):
            for idx, child in enumerate(stmt):
                self._walk_node(child, add_node, add_edge, ctx_stack,
                               file_path, start_idx + idx)
        elif type(stmt).__name__ != "BlockStatement" and hasattr(stmt, "statements") and not getattr(stmt, "label", None):
            for idx, child in enumerate(stmt.statements or []):
                self._walk_node(child, add_node, add_edge, ctx_stack,
                               file_path, start_idx + idx)
        else:
            self._walk_node(stmt, add_node, add_edge, ctx_stack,
                           file_path, start_idx)

    # ===================================================================
    # Utility: text representation
    # ===================================================================

    def _expr_text(self, node) -> str:
        if node is None:
            return ""
        if isinstance(node, str):
            return node
        if isinstance(node, (int, float, bool)):
            return str(node)
        if not hasattr(node, "position"):
            return str(node) if node else ""

        ntype = type(node).__name__

        if ntype == "MemberReference":
            q = self._expr_text(getattr(node, "qualifier", None))
            m = getattr(node, "member", "")
            pf = "".join(getattr(node, "postfix_operators", []) or [])
            return f"{q}.{m}{pf}" if q else f"{m}{pf}"
        if ntype == "This":
            return "this"
        if ntype == "Literal":
            val = getattr(node, "value", "")
            if isinstance(val, str):
                return repr(val)
            return str(val)
        if ntype == "BinaryOperation":
            l = self._expr_text(getattr(node, "operandl", None))
            r = self._expr_text(getattr(node, "operandr", None))
            op = getattr(node, "operator", "?")
            return f"{l} {op} {r}"
        if ntype == "TernaryExpression":
            c = self._expr_text(getattr(node, "condition", None))
            t = self._expr_text(getattr(node, "if_true", None))
            f = self._expr_text(getattr(node, "if_false", None))
            return f"{t} if {c} else {f}"
        if ntype == "MethodInvocation":
            q = self._expr_text(getattr(node, "qualifier", None))
            m = getattr(node, "member", "")
            return f"{q}.{m}()" if q else f"{m}()"
        if ntype == "ClassCreator":
            t = getattr(node, "type", None)
            tname = getattr(t, "name", "") if t else ""
            return f"new {tname}()"
        if ntype == "ReferenceType":
            return getattr(node, "name", "")
        if ntype == "Assignment":
            l = self._expr_text(getattr(node, "expressionl", None))
            r = self._expr_text(getattr(node, "expressionr", None) or getattr(node, "value", None))
            return f"{l} = {r}"
        if ntype == "LambdaExpression":
            params = getattr(node, "parameters", []) or []
            pnames = [getattr(p, "name", "?") for p in params]
            return f"({', '.join(pnames)}) -> ..."
        if ntype == "SuperMethodInvocation":
            return "super.method()"
        if ntype == "SuperConstructorInvocation":
            return "super()"

        return str(node) if node else ""
