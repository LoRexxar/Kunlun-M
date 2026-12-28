"""TypeScript AST Normalizer — maps tree-sitter TypeScript AST to UnifiedNode / UnifiedEdge.

Converts TypeScript source parsed by ``tree-sitter-typescript`` (via ``tree_sitter.Parser``)
into the unified intermediate representation used by the AST graph engine.

tree-sitter node model:
  - ``node.type`` → str (e.g. ``"function_declaration"``)
  - ``node.text`` → bytes (UTF-8 source text)
  - ``node.children`` → list of child nodes
  - ``node.start_point`` → (row, col), row is 0-indexed
  - ``node.end_point`` → (row, col)
  - Keywords/punctuation are leaf nodes (e.g. ``"if"``, ``"{"``)
"""

from __future__ import annotations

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
    FrgType,
)

__all__ = ["Normalizer"]

# ---------------------------------------------------------------------------
# tree-sitter TypeScript node type classification
# ---------------------------------------------------------------------------

_SKIP_TYPES = frozenset({
    "(", ")", "{", "}", "[", "]", ";", ":", ",", ".",
    "==", "!=", ">=", "<=", ">", "<", "&&", "||", "??",
    "+", "-", "*", "/", "%", "=", "!", "~",
    "=>", "->", "...", "?", "#", "@", "$",
    "<", ">",
    "if", "else", "for", "in", "of", "while", "do", "switch",
    "let", "const", "var",
    "function", "return", "break", "continue",
    "class", "new", "this", "super",
    "import", "export", "from", "as", "type",
    "async", "await", "yield",
    "interface", "enum", "extends", "implements",
    "abstract", "declare", "readonly", "static", "public", "private",
    "protected", "get", "set",
    "keyof", "infer", "is",
    "void", "delete", "typeof", "instanceof",
    "throw", "try", "catch", "finally",
    "case", "default", "with",
    "debugger", "constructor",
    # TypeScript-specific type syntax nodes to skip
    "type_annotation",
    "type_parameter_declaration",
    "type_arguments",
    "type_parameter",
    "type_identifier",
    "nested_type_identifier",
    "generic_type",
    "qualified_type_identifier",
    "type",
    "predefined_type",
    "union_type",
    "intersection_type",
    "literal_type",
    "conditional_type",
    "mapped_type",
    "indexed_access_type",
    "tuple_type",
    "array_type",
    "parenthesized_type",
    "type_predicate",
    "asserts",
    "implements_clause",
    "abstract_modifier",
    "readonly_modifier",
    "static_modifier",
    "accessibility_modifier",
    "override_modifier",
})

_LITERAL_TYPES = frozenset({
    "number", "string", "true", "false", "null", "undefined",
    "regex",
})

_IDENTIFIER_TYPES = frozenset({
    "identifier", "property_identifier", "private_property_identifier",
    "shorthand_property_identifier",
})


# ---------------------------------------------------------------------------
# Normalizer
# ---------------------------------------------------------------------------

class Normalizer:
    """Converts tree-sitter TypeScript AST output into UnifiedNode / UnifiedEdge lists.

    Usage::

        import tree_sitter_typescript as tsts
        from tree_sitter import Language, Parser

        lang = Language(tsts.language_typescript())
        parser = Parser(lang)
        ts_tree = parser.parse(source.encode())

        norm = Normalizer()
        file_node, nodes, edges = norm.normalize(
            ast_nodes=ts_tree,
            file_path="/path/to/main.ts",
            source_content=source,
        )
    """

    language = "typescript"

    def normalize(
        self,
        ast_nodes: Any,
        file_path: str,
        source_content: str | None = None,
    ) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
        content_hash = ""
        if source_content:
            raw = source_content if isinstance(source_content, str) else source_content.decode("utf-8", errors="ignore")
            content_hash = hashlib.md5(
                raw.encode("utf-8", errors="ignore")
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
            return pos

        def _add_edge(ed: dict[str, Any]) -> None:
            edges.append(ed)

        _add_node.positions = {}
        _add_node.writes = {}
        file_pos = _add_node(file_node)
        ctx_stack: list[tuple[int, str]] = [(file_pos, NodeLabel.FILE.value)]

        root = getattr(ast_nodes, "root_node", ast_nodes)
        if root is not None:
            _add_node.bindings = self._bindings(root)
            for idx, child in enumerate(root.children):
                if child.type in _SKIP_TYPES:
                    continue
                self._walk_node(child, _add_node, _add_edge, ctx_stack,
                                file_path, idx)

        if root is not None:
            from core.graph.typescript import link_updates
            link_updates(root, _add_node.bindings, _add_node.positions, _add_node.writes, nodes, edges)
        assert nodes[0] is file_node
        return file_node, nodes[1:], edges

    # ===================================================================
    # Helpers
    # ===================================================================

    @staticmethod
    def _text(node) -> str:
        if node is None:
            return ""
        raw = node.text
        if isinstance(raw, bytes):
            return raw.decode("utf-8", errors="ignore")
        return str(raw)

    @staticmethod
    def _lineno(node) -> int:
        if node is None:
            return 0
        try:
            return node.start_point[0] + 1
        except (AttributeError, IndexError):
            return 0

    def _end_lineno(self, node) -> int:
        if node is None:
            return 0
        try:
            return node.end_point[0] + 1
        except (AttributeError, IndexError):
            return 0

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

    def _frg_edge(self, add_edge, source, target, frg_type: str):
        add_edge({
            "label": EdgeLabel.FRG.value,
            "source": source,
            "target": target,
            "attrs": {"type": frg_type},
        })

    def _find_child_by_type(self, node, *types):
        """Return first child whose type is in *types*, or None."""
        for child in node.children:
            if child.type in types:
                return child
        return None

    def _find_children_by_type(self, node, *types):
        """Return all children whose type is in *types*."""
        return [c for c in node.children if c.type in types]

    # ===================================================================
    # Main dispatch
    # ===================================================================

    def _walk_node(self, node, add_node, add_edge,
                   ctx_stack, file_path, depth) -> int | None:
        pos = self._dispatch(node, add_node, add_edge, ctx_stack, file_path, depth)
        if pos is not None and node.type in ("identifier", "member_expression", "subscript_expression",
                                             "augmented_assignment_expression"):
            add_node.positions[node] = pos
        return pos

    def _dispatch(self, node, add_node, add_edge, ctx_stack, file_path, depth):
        """Dispatch to the appropriate handler based on node type."""
        if node is None:
            return None
        ntype = node.type

        # Skip type-only nodes
        if ntype in _SKIP_TYPES:
            return None

        # Template string (has interpolation sub-expressions for DFG)
        if ntype == "template_string":
            return self._walk_template_string(node, add_node, add_edge,
                                             ctx_stack, file_path, depth)

        if ntype in ("undefined", "identifier") and self._text(node) == "undefined":
            return add_node({
                "label": NodeLabel.IDENTIFIER.value, "name": "undefined",
                "lineno": self._lineno(node), "language": self.language,
                "attrs": {"type": IdentifierType.VARIABLE.value, "raw_type": "identifier",
                          "undefined_origin": self._undefined_origin(node)},
            })

        # Literals
        if ntype in _LITERAL_TYPES:
            return self._walk_literal(node, add_node, file_path)

        # Identifiers (leaf-level, not inside special constructs)
        if ntype in _IDENTIFIER_TYPES:
            return self._walk_identifier(node, add_node, add_edge,
                                         ctx_stack, file_path, depth)

        # ---- Top-level / declaration nodes ----
        if ntype == "import_statement":
            return self._walk_import(node, add_node, add_edge,
                                    ctx_stack, file_path, depth)
        if ntype in ("function_declaration", "generator_function_declaration",
                     "async_function_declaration"):
            return self._walk_function(node, add_node, add_edge,
                                      ctx_stack, file_path, depth)
        if ntype == "arrow_function":
            return self._walk_arrow_function(node, add_node, add_edge,
                                              ctx_stack, file_path, depth)
        if ntype in ("class_declaration", "abstract_class_declaration"):
            return self._walk_class(node, add_node, add_edge,
                                   ctx_stack, file_path, depth)
        if ntype == "interface_declaration":
            return self._walk_interface(node, add_node, add_edge,
                                       ctx_stack, file_path, depth)
        if ntype == "enum_declaration":
            return self._walk_enum(node, add_node, add_edge,
                                   ctx_stack, file_path, depth)
        if ntype == "type_alias_declaration":
            return self._walk_type_alias(node, add_node, add_edge,
                                         ctx_stack, file_path, depth)

        # ---- Statement nodes ----
        if ntype == "if_statement":
            return self._walk_if(node, add_node, add_edge,
                                 ctx_stack, file_path, depth)
        if ntype in ("for_statement", "for_in_statement"):
            return self._walk_for(node, add_node, add_edge,
                                  ctx_stack, file_path, depth)
        if ntype in ("while_statement", "do_statement"):
            return self._walk_loop(node, add_node, add_edge,
                                   ctx_stack, file_path, depth)
        if ntype == "switch_statement":
            return self._walk_switch(node, add_node, add_edge,
                                      ctx_stack, file_path, depth)
        if ntype == "try_statement":
            return self._walk_try(node, add_node, add_edge,
                                  ctx_stack, file_path, depth)
        if ntype == "return_statement":
            return self._walk_return(node, add_node, add_edge,
                                     ctx_stack, file_path, depth)
        if ntype in ("break_statement", "continue_statement"):
            return self._walk_control(node, add_node, add_edge,
                                      ctx_stack, file_path, depth)
        if ntype == "throw_statement":
            return self._walk_throw(node, add_node, add_edge,
                                     ctx_stack, file_path, depth)

        # ---- Expression nodes ----
        if ntype in ("lexical_declaration", "variable_declaration"):
            return self._walk_var_decl(node, add_node, add_edge,
                                       ctx_stack, file_path, depth)
        if ntype == "expression_statement":
            return self._walk_expr_stmt(node, add_node, add_edge,
                                         ctx_stack, file_path, depth)
        if ntype == "assignment_expression":
            return self._walk_assignment(node, add_node, add_edge,
                                          ctx_stack, file_path, depth)
        if ntype == "augmented_assignment_expression":
            return self._walk_aug_assignment(node, add_node, add_edge,
                                              ctx_stack, file_path, depth)
        if ntype == "binary_expression":
            return self._walk_binary(node, add_node, add_edge,
                                     ctx_stack, file_path, depth)
        if ntype == "update_expression":
            arg = node.child_by_field_name("argument")
            op = node.child_by_field_name("operator")
            if arg is None or op is None:
                return None
            old = self._walk_node(arg, add_node, add_edge, ctx_stack, file_path, depth)
            if old is None:
                return None
            prefix = op.start_byte < arg.start_byte
            delta = 1 if op.type == "++" else -1
            action = add_node({
                "label": "operator", "name": op.type, "language": self.language,
                "lineno": self._lineno(node),
                "attrs": {"type": "update", "raw_type": ntype, "delta": delta,
                          "result_version": "new" if prefix else "old"},
            })
            self._own_edge(add_edge, ctx_stack, action, depth)
            write = add_node({
                "label": "operator", "name": op.type, "language": self.language,
                "lineno": self._lineno(node),
                "attrs": {"type": "writeback", "raw_type": "update_write"},
            })
            result = write if prefix else old
            for role, target in (("operand", old), ("write", write), ("result", result)):
                self._ast_edge(add_edge, action, target, role)
            for source, target in ((old, write), (result, action)):
                add_edge({"label": "dfg", "source": source, "target": target,
                          "attrs": {"type": "forward_slice"}})
            add_node.writes[node] = (write, delta, prefix)
            return action
        if ntype == "object":
            pos = add_node({"label": "operator", "name": "{}", "lineno": self._lineno(node),
                            "language": self.language, "attrs": {"type": "object", "raw_type": ntype}})
            self._own_edge(add_edge, ctx_stack, pos, depth)
            for index, pair in enumerate(c for c in node.named_children if c.type != "comment"):
                key = pair.child_by_field_name("key")
                value = pair.child_by_field_name("value") if key else pair
                static = None
                if key and key.type == "property_identifier":
                    static = self._text(key)
                elif key and key.type == "string" and "\\" not in self._text(key):
                    static = self._text(key)[1:-1]
                elif pair.type == "shorthand_property_identifier":
                    static = self._text(pair)
                entry = add_node({"label": "operator", "name": ":", "language": self.language,
                                  "lineno": self._lineno(pair),
                                  "attrs": {"type": "property", "raw_type": pair.type}})
                self._ast_edge(add_edge, pos, entry, "property", extra={"index": index})
                if static is not None:
                    k = self._emit_const(add_node, static, self._lineno(pair), ConstType.STRING)
                    self._ast_edge(add_edge, entry, k, "key")
                elif key:
                    k = self._walk_node(key, add_node, add_edge, ctx_stack, file_path, index)
                    if k is not None:
                        self._ast_edge(add_edge, entry, k, "computed_key")
                child = self._walk_node(value, add_node, add_edge, ctx_stack, file_path, index)
                if child is not None:
                    self._ast_edge(add_edge, entry, child, "value")
                    add_edge({"label": "dfg", "source": child, "target": pos,
                              "attrs": {"type": "forward_slice"}})
            return pos
        if ntype == "array":
            pos = add_node({"label": "operator", "name": "[]", "lineno": self._lineno(node),
                            "language": self.language, "attrs": {"type": "array", "raw_type": ntype}})
            self._own_edge(add_edge, ctx_stack, pos, depth)
            index = 0
            for item in node.children:
                if item.type == ",":
                    index += 1
                elif item.is_named and item.type != "comment":
                    value = self._walk_node(item, add_node, add_edge, ctx_stack, file_path, index)
                    if value is not None:
                        self._ast_edge(add_edge, pos, value, "item", extra={"index": index})
                        add_edge({"label": "dfg", "source": value, "target": pos,
                                  "attrs": {"type": "forward_slice"}})
            return pos
        if ntype == "unary_expression":
            return self._walk_unary(node, add_node, add_edge,
                                     ctx_stack, file_path, depth)
        if ntype in ("call_expression",):
            return self._walk_call(node, add_node, add_edge,
                                   ctx_stack, file_path, depth)
        if ntype in ("call_member_expression",):
            return self._walk_method_call(node, add_node, add_edge,
                                          ctx_stack, file_path, depth)
        if ntype == "new_expression":
            return self._walk_new(node, add_node, add_edge,
                                  ctx_stack, file_path, depth)
        if ntype == "member_expression":
            return self._walk_member_expr(node, add_node, add_edge,
                                          ctx_stack, file_path, depth)
        if ntype == "subscript_expression":
            return self._walk_subscript(node, add_node, add_edge,
                                        ctx_stack, file_path, depth)

        # ---- TypeScript-specific expression nodes ----
        if ntype == "type_assertion":
            parts = [child for child in node.named_children if child.type != "comment"]
            if len(parts) == 2 and parts[0].type == "type_arguments":
                types = [t for t in parts[0].named_children if t.type != "comment"]
                pos = add_node({
                    "label": NodeLabel.OPERATOR.value, "name": "<>",
                    "lineno": self._lineno(node), "language": self.language,
                    "attrs": {"type": OperatorType.TYPE_CAST.value, "raw_type": ntype,
                              "cast_type": self._text(types[0]) if len(types) == 1 else ""},
                })
                self._own_edge(add_edge, ctx_stack, pos, depth)
                operand = self._walk_node(parts[1], add_node, add_edge, ctx_stack, file_path, depth + 1)
                if operand is not None:
                    self._ast_edge(add_edge, pos, operand, AstRole.OPERAND.value)
                return pos
        if ntype == "as_expression":
            return self._walk_as_expression(node, add_node, add_edge,
                                           ctx_stack, file_path, depth)
        if ntype == "non_null_expression":
            return self._walk_non_null(node, add_node, add_edge,
                                      ctx_stack, file_path, depth)
        if ntype in ("await_expression", "yield_expression"):
            return self._walk_await(node, add_node, add_edge,
                                     ctx_stack, file_path, depth)
        if ntype == "ternary_expression":
            return self._walk_ternary(node, add_node, add_edge,
                                      ctx_stack, file_path, depth)

        # ---- JSX (React TSX) ----
        # Fix 50: jsx_attribute = <p attr={expr}> 的属性节点。
        # 属性名(dangerouslySetInnerHTML 等)与值表达式({{__html: expr}})
        # 必须有 ast 边连接,find_sinks Round 2b 才能取到值表达式。
        if ntype == "jsx_attribute":
            return self._walk_jsx_attribute(node, add_node, add_edge,
                                            ctx_stack, file_path, depth)
        if ntype == "jsx_expression":
            return self._walk_children(node, add_node, add_edge,
                                       ctx_stack, file_path, depth)

        # ---- Container / fallback ----
        if ntype == "statement_block":
            return self._walk_block(node, add_node, add_edge,
                                    ctx_stack, file_path, depth)
        if ntype in ("object", "object_pattern", "array", "array_pattern",
                     "parenthesized_expression", "arguments",
                     "formal_parameters", "object_type", "enum_body",
                     "switch_body", "catch_clause", "finally_clause",
                     "else_clause", "condition", "update",
                     "initializer_clause", "increment", "decrement",
                     "computed_property_name", "spread_element",
                     "rest_pattern", "assignment_pattern",
                     "decorator"):
            return self._walk_children(node, add_node, add_edge,
                                       ctx_stack, file_path, depth)

        # Fallback: walk children
        return self._walk_children(node, add_node, add_edge,
                                  ctx_stack, file_path, depth)

    # ===================================================================
    # Import
    # ===================================================================

    def _walk_import(self, node, add_node, add_edge,
                    ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        text = self._text(node)

        # Extract import source string
        source_str = ""
        for child in node.children:
            if child.type == "string":
                source_str = self._text(child).strip("\"'")

        pos = add_node({
            "label": NodeLabel.IMPORT.value,
            "name": source_str or text,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": ImportType.IMPORT.value,
                "raw_type": "import_statement",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Create DEPENDENCY node linked via FRG USE edge
        dep_pos = add_node({
            "label": NodeLabel.DEPENDENCY.value,
            "name": source_str,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "raw_type": "import_source",
            },
        })
        self._frg_edge(add_edge, pos, dep_pos, FrgType.USE.value)

        # Walk import clauses for named imports
        for child in node.children:
            if child.type in ("import_specifier", "namespace_import",
                              "named_imports", "import_clause"):
                self._walk_node(child, add_node, add_edge, ctx_stack,
                               file_path, 0)
            elif child.type == "identifier":
                # Default import: import X from "module"
                name = self._text(child)
                if name:
                    id_pos = add_node({
                        "label": NodeLabel.IDENTIFIER.value,
                        "name": name,
                        "lineno": self._lineno(child),
                        "language": self.language,
                        "attrs": {
                            "type": IdentifierType.GLOBAL.value,
                            "raw_type": "default_import",
                        },
                    })
                    self._own_edge(add_edge, ctx_stack, id_pos, 0)

        return pos

    # ===================================================================
    # Function
    # ===================================================================

    def _bindings(self, root):
        """先登记声明，再从每个使用点向外查找。槽由原生绑定节点标识。"""
        scopes = {}
        uses = []
        functions = {"function_declaration", "function_expression", "arrow_function",
                     "method_definition", "generator_function", "generator_function_declaration"}

        def declare(scope, pattern):
            if pattern is not None:
                for name, _ in self._pattern_bindings(pattern):
                    scopes[scope].setdefault(name.text, name)

        def collect(node, scope, function):
            kind = node.type
            field = node.child_by_field_name
            if kind in functions:
                if kind.endswith("declaration"):
                    declare(scope, field("name"))
                function = scope = node
                scopes[node] = {}
                declare(scope, field("parameter"))
            elif kind in ("program", "statement_block", "catch_clause"):
                scope = node
                scopes[node] = {}
                if kind == "catch_clause":
                    declare(scope, field("parameter"))
            elif kind in ("required_parameter", "optional_parameter"):
                declare(function, field("pattern"))
            elif kind == "variable_declarator":
                declare(function if node.parent.type == "variable_declaration" else scope, field("name"))
            elif kind in ("identifier", "undefined"):
                uses.append(node)
            for child in node.named_children:
                collect(child, scope, function)

        collect(root, root, root)
        bindings = {}
        for use in uses:
            parent = use.parent
            while parent is not None:
                if parent in scopes and use.text in scopes[parent]:
                    bindings[use] = scopes[parent][use.text]
                    break
                parent = parent.parent
        return bindings

    def _function_vars(self, block):
        """只向当前函数或程序收集 var，跳过嵌套函数和类。"""
        for child in block.named_children:
            if child.type == "variable_declaration":
                yield from (c.child_by_field_name("name") for c in child.named_children)
            elif child.type not in ("function_declaration", "function_expression", "arrow_function",
                                     "generator_function_declaration", "generator_function",
                                     "method_definition", "class_declaration", "class"):
                yield from self._function_vars(child)

    def _undefined_origin(self, node):
        scope = node.parent
        while scope is not None:
            params = scope.child_by_field_name("parameters")
            names = [scope.child_by_field_name("parameter")]
            if params:
                names.extend(p.child_by_field_name("pattern") for p in params.named_children)
            if scope.type in ("program", "statement_block"):
                for child in scope.named_children:
                    if child.type in ("lexical_declaration", "variable_declaration"):
                        names.extend(c.child_by_field_name("name") for c in child.named_children)
                    elif child.type in ("function_declaration", "class_declaration"):
                        names.append(child.child_by_field_name("name"))
            if scope.type == "program" or (scope.type == "statement_block" and scope.parent.type in (
                    "function_declaration", "function_expression", "arrow_function",
                    "generator_function_declaration", "generator_function", "method_definition")):
                names.extend(self._function_vars(scope))
            if any(self._text(binding) == "undefined" for n in names if n
                   for binding, _ in self._pattern_bindings(n)):
                return "local"
            scope = scope.parent
        return "builtin"

    def _parameters(self, node, pos, add_node, add_edge, file_path, kind):
        group = node.child_by_field_name("parameters")
        single = node.child_by_field_name("parameter")
        params = group.named_children if group else [single] if single else []
        scope = [(pos, NodeLabel.FUNCTION.value)]
        # this 在转译时擦除，未展开的解构和剩余形参仍占用运行位置。
        patterns = ((p, p if p == single else p.child_by_field_name("pattern"))
                    for p in params if p.type != "comment")
        runtime = ((p, n) for p, n in patterns if n is None or n.type != "this")
        for index, (param, name) in enumerate(runtime):
            if name is None or name.type != "identifier":
                continue
            target = add_node({
                "label": NodeLabel.PARAMETER.value, "name": self._text(name),
                "lineno": self._lineno(param), "language": self.language,
                "attrs": {"type": IdentifierType.VARIABLE.value, "raw_type": kind},
            })
            add_node.positions[name] = target
            self._own_edge(add_edge, scope, target, index)
            self._ast_edge(add_edge, pos, target, AstRole.ARG.value, extra={"index": index})
            default = param.child_by_field_name("value")
            if default is not None:
                value = self._walk_node(default, add_node, add_edge, scope, file_path, index)
                if value is not None:
                    self._ast_edge(add_edge, target, value, "default", extra={"index": index})

    def _arguments(self, node, pos, add_node, add_edge, ctx_stack, file_path):
        group = self._find_child_by_type(node, "arguments")
        if group is None:
            return
        uncertain = False
        for index, arg in enumerate(a for a in group.named_children if a.type != "comment"):
            uncertain |= arg.type == "spread_element"
            value = self._walk_node(arg, add_node, add_edge, ctx_stack, file_path, 0)
            if value is not None:
                role = "spread_tail" if uncertain else AstRole.ARG.value
                self._ast_edge(add_edge, pos, value, role, extra={"index": index, "arg_index": index})

    def _walk_function(self, node, add_node, add_edge,
                      ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        name = ""

        for child in node.children:
            if child.type == "identifier":
                name = self._text(child)
                break

        pos = add_node({
            "label": NodeLabel.FUNCTION.value,
            "name": name or "<anonymous>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": FunctionType.FUNCTION.value,
                "raw_type": "function_declaration",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        self._parameters(node, pos, add_node, add_edge, file_path, "parameter")

        # Walk function body
        body = self._find_child_by_type(node, "statement_block")
        if body:
            ctx_stack.append((pos, NodeLabel.FUNCTION.value))
            for idx, child in enumerate(body.children):
                if child.type in _SKIP_TYPES:
                    continue
                self._walk_node(child, add_node, add_edge, ctx_stack,
                               file_path, idx)
            ctx_stack.pop()

        return pos

    # ===================================================================
    # Arrow function
    # ===================================================================

    def _walk_arrow_function(self, node, add_node, add_edge,
                             ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        text = self._text(node)

        pos = add_node({
            "label": NodeLabel.FUNCTION.value,
            "name": "<arrow>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": FunctionType.FUNCTION.value,
                "raw_type": "arrow_function",
                "full_text": text,
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        self._parameters(node, pos, add_node, add_edge, file_path, "arrow_param")

        # Walk body (either statement_block or single expression)
        for child in node.children:
            if child.type == "statement_block":
                ctx_stack.append((pos, NodeLabel.FUNCTION.value))
                for idx, c in enumerate(child.children):
                    if c.type in _SKIP_TYPES:
                        continue
                    self._walk_node(c, add_node, add_edge, ctx_stack,
                                   file_path, idx)
                ctx_stack.pop()
                break

        return pos

    # ===================================================================
    # Class
    # ===================================================================

    def _walk_class(self, node, add_node, add_edge,
                    ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        name = ""
        class_type = ClassType.CLASS.value

        for child in node.children:
            if child.type == "identifier":
                name = self._text(child)
                break

        pos = add_node({
            "label": NodeLabel.CLASS.value,
            "name": name or "<anonymous_class>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": class_type,
                "raw_type": node.type,
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk class body
        body = self._find_child_by_type(node, "class_body")
        if body:
            ctx_stack.append((pos, NodeLabel.CLASS.value))
            for idx, child in enumerate(body.children):
                if child.type in _SKIP_TYPES:
                    continue
                self._walk_node(child, add_node, add_edge, ctx_stack,
                               file_path, idx)
            ctx_stack.pop()

        return pos

    # ===================================================================
    # Interface
    # ===================================================================

    def _walk_interface(self, node, add_node, add_edge,
                        ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        name = ""
        for child in node.children:
            if child.type == "identifier":
                name = self._text(child)
                break

        pos = add_node({
            "label": NodeLabel.CLASS.value,
            "name": name or "<anonymous_interface>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": ClassType.INTERFACE.value,
                "raw_type": "interface_declaration",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk interface body for members
        body = self._find_child_by_type(node, "object_type",
                                         "interface_body",
                                         "statement_block")
        if body:
            ctx_stack.append((pos, NodeLabel.CLASS.value))
            for idx, child in enumerate(body.children):
                if child.type in _SKIP_TYPES:
                    continue
                self._walk_node(child, add_node, add_edge, ctx_stack,
                               file_path, idx)
            ctx_stack.pop()

        return pos

    # ===================================================================
    # Enum
    # ===================================================================

    def _walk_enum(self, node, add_node, add_edge,
                   ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        name = ""
        for child in node.children:
            if child.type == "identifier":
                name = self._text(child)
                break

        pos = add_node({
            "label": NodeLabel.CLASS.value,
            "name": name or "<anonymous_enum>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": ClassType.ENUM.value,
                "raw_type": "enum_declaration",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk enum body for members
        body = self._find_child_by_type(node, "enum_body")
        if body:
            for idx, child in enumerate(body.children):
                if child.type in _SKIP_TYPES:
                    continue
                if child.type == "enum_assignment":
                    member_name = ""
                    for c in child.children:
                        if c.type == "identifier":
                            member_name = self._text(c)
                            break
                    if member_name:
                        m_pos = add_node({
                            "label": NodeLabel.IDENTIFIER.value,
                            "name": member_name,
                            "lineno": self._lineno(child),
                            "language": self.language,
                            "attrs": {
                                "type": IdentifierType.FIELD.value,
                                "raw_type": "enum_member",
                            },
                        })
                        self._own_edge(add_edge, [(pos, NodeLabel.CLASS.value)], m_pos, idx)
                elif child.type == "identifier":
                    member_name = self._text(child)
                    m_pos = add_node({
                        "label": NodeLabel.IDENTIFIER.value,
                        "name": member_name,
                        "lineno": self._lineno(child),
                        "language": self.language,
                        "attrs": {
                            "type": IdentifierType.FIELD.value,
                            "raw_type": "enum_member",
                        },
                    })
                    self._own_edge(add_edge, [(pos, NodeLabel.CLASS.value)], m_pos, idx)

        return pos

    # ===================================================================
    # Type alias
    # ===================================================================

    def _walk_type_alias(self, node, add_node, add_edge,
                         ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        name = ""
        for child in node.children:
            if child.type == "identifier":
                name = self._text(child)
                break

        pos = add_node({
            "label": NodeLabel.CLASS.value,
            "name": name or "<type_alias>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": ClassType.CLASS.value,
                "raw_type": "type_alias_declaration",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)
        return pos

    # ===================================================================
    # If
    # ===================================================================

    def _walk_if(self, node, add_node, add_edge,
                 ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": "if",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.IF.value,
                "raw_type": "if_statement",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk condition
        for child in node.children:
            if child.type not in _SKIP_TYPES and child.type not in (
                "statement_block", "else_clause"
            ):
                cond_pos = self._walk_node(child, add_node, add_edge,
                                           ctx_stack, file_path, 0)
                if cond_pos is not None:
                    self._ast_edge(add_edge, pos, cond_pos, AstRole.CONDITION.value)
                break

        # Walk consequent body
        for child in node.children:
            if child.type == "statement_block":
                ctx_stack.append((pos, NodeLabel.BRANCH.value))
                for idx, c in enumerate(child.children):
                    if c.type in _SKIP_TYPES:
                        continue
                    self._walk_node(c, add_node, add_edge, ctx_stack,
                                   file_path, idx)
                ctx_stack.pop()
                break

        # Walk else clause
        else_clause = self._find_child_by_type(node, "else_clause")
        if else_clause:
            for child in else_clause.children:
                if child.type == "statement_block":
                    ctx_stack.append((pos, NodeLabel.BRANCH.value))
                    for idx, c in enumerate(child.children):
                        if c.type in _SKIP_TYPES:
                            continue
                        self._walk_node(c, add_node, add_edge, ctx_stack,
                                       file_path, idx)
                    ctx_stack.pop()
                    break
                elif child.type == "if_statement":
                    else_pos = self._walk_if(child, add_node, add_edge,
                                             [(pos, NodeLabel.BRANCH.value)], file_path, 0)
                    if else_pos is not None:
                        self._ast_edge(add_edge, pos, else_pos, AstRole.IFFALSE.value)

        return pos

    # ===================================================================
    # For
    # ===================================================================

    def _walk_for(self, node, add_node, add_edge,
                  ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": "for",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.FOR.value,
                "raw_type": node.type,
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk non-body children (condition, initializer, etc.)
        body_node = None
        for child in node.children:
            if child.type == "statement_block":
                body_node = child
                continue
            if child.type in _SKIP_TYPES:
                continue
            self._walk_node(child, add_node, add_edge, ctx_stack,
                           file_path, 0)

        # Walk body
        if body_node:
            ctx_stack.append((pos, NodeLabel.BRANCH.value))
            for idx, c in enumerate(body_node.children):
                if c.type in _SKIP_TYPES:
                    continue
                self._walk_node(c, add_node, add_edge, ctx_stack,
                               file_path, idx)
            ctx_stack.pop()

        return pos

    # ===================================================================
    # While / Do-While
    # ===================================================================

    def _walk_loop(self, node, add_node, add_edge,
                   ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": "while",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.WHILE.value,
                "raw_type": node.type,
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        body_node = None
        for child in node.children:
            if child.type == "statement_block":
                body_node = child
                continue
            if child.type in _SKIP_TYPES:
                continue
            cond_pos = self._walk_node(child, add_node, add_edge,
                                       ctx_stack, file_path, 0)
            if cond_pos is not None:
                self._ast_edge(add_edge, pos, cond_pos, AstRole.CONDITION.value)

        if body_node:
            ctx_stack.append((pos, NodeLabel.BRANCH.value))
            for idx, c in enumerate(body_node.children):
                if c.type in _SKIP_TYPES:
                    continue
                self._walk_node(c, add_node, add_edge, ctx_stack,
                               file_path, idx)
            ctx_stack.pop()

        return pos

    # ===================================================================
    # Switch
    # ===================================================================

    def _walk_switch(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": "switch",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.SWITCH.value,
                "raw_type": "switch_statement",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        body = self._find_child_by_type(node, "switch_body")
        if body:
            ctx_stack.append((pos, NodeLabel.BRANCH.value))
            for idx, child in enumerate(body.children):
                if child.type in _SKIP_TYPES:
                    continue
                self._walk_node(child, add_node, add_edge, ctx_stack,
                               file_path, idx)
            ctx_stack.pop()

        return pos

    # ===================================================================
    # Try
    # ===================================================================

    def _walk_try(self, node, add_node, add_edge,
                  ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": "try",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.TRY.value,
                "raw_type": "try_statement",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        for child in node.children:
            if child.type in _SKIP_TYPES:
                continue
            if child.type == "statement_block":
                ctx_stack.append((pos, NodeLabel.BRANCH.value))
                for idx, c in enumerate(child.children):
                    if c.type in _SKIP_TYPES:
                        continue
                    self._walk_node(c, add_node, add_edge, ctx_stack,
                                   file_path, idx)
                ctx_stack.pop()
            elif child.type in ("catch_clause", "finally_clause"):
                # Walk catch/finally body
                for c in child.children:
                    if c.type in _SKIP_TYPES:
                        continue
                    if c.type == "identifier":
                        # Extract error variable
                        err_name = self._text(c)
                        err_pos = add_node({
                            "label": NodeLabel.IDENTIFIER.value,
                            "name": err_name,
                            "lineno": self._lineno(c),
                            "language": self.language,
                            "attrs": {
                                "type": IdentifierType.VARIABLE.value,
                                "raw_type": "catch_variable",
                            },
                        })
                        self._own_edge(add_edge, [(pos, NodeLabel.BRANCH.value)], err_pos, 0)
                    elif c.type == "statement_block":
                        ctx_stack.append((pos, NodeLabel.BRANCH.value))
                        for idx, sc in enumerate(c.children):
                            if sc.type in _SKIP_TYPES:
                                continue
                            self._walk_node(sc, add_node, add_edge, ctx_stack,
                                           file_path, idx)
                        ctx_stack.pop()

        return pos

    # ===================================================================
    # Return
    # ===================================================================

    def _walk_return(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        pos = add_node({
            "label": NodeLabel.RETURN.value,
            "name": "return",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "raw_type": "return_statement",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk return value expression
        for child in node.children:
            if child.type in _SKIP_TYPES:
                continue
            ret_pos = self._walk_node(child, add_node, add_edge,
                                      ctx_stack, file_path, 0)
            if ret_pos is not None:
                self._ast_edge(add_edge, pos, ret_pos, AstRole.VALUE.value)

        return pos

    # ===================================================================
    # Break / Continue
    # ===================================================================

    def _walk_control(self, node, add_node, add_edge,
                      ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        ctrl_type = (OperatorType.BREAK.value
                     if node.type == "break_statement"
                     else OperatorType.CONTINUE.value)
        name = "break" if node.type == "break_statement" else "continue"

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": ctrl_type,
                "raw_type": node.type,
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        for child in node.children:
            if child.type in _SKIP_TYPES:
                continue
            lbl_pos = self._walk_node(child, add_node, add_edge,
                                      ctx_stack, file_path, 0)
            if lbl_pos is not None:
                self._ast_edge(add_edge, pos, lbl_pos, AstRole.VALUE.value)

        return pos

    # ===================================================================
    # Throw
    # ===================================================================

    def _walk_throw(self, node, add_node, add_edge,
                    ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": "throw",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.THROW.value,
                "raw_type": "throw_statement",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        for child in node.children:
            if child.type in _SKIP_TYPES:
                continue
            child_pos = self._walk_node(child, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if child_pos is not None:
                self._ast_edge(add_edge, pos, child_pos, AstRole.OPERAND.value)

        return pos

    # ===================================================================
    # Variable declaration (let / const / var)
    # ===================================================================

    def _walk_var_decl(self, node, add_node, add_edge,
                       ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        kind = ""
        for child in node.children:
            if child.type in ("let", "const", "var"):
                kind = child.type
                break

        # Walk each declarator
        last_pos = None
        for idx, child in enumerate(node.children):
            if child.type in _SKIP_TYPES:
                continue
            if child.type == "variable_declarator":
                pos = self._walk_declarator(child, add_node, add_edge,
                                            ctx_stack, file_path,
                                            depth + idx, kind)
                if pos is not None:
                    last_pos = pos

        return last_pos if last_pos is not None else self._lineno(node)

    def _walk_declarator(self, node, add_node, add_edge,
                         ctx_stack, file_path, depth, kind="let") -> int:
        lineno = self._lineno(node)
        name_node = None
        pattern_node = None
        init_node = None
        seen_eq = False
        for child in node.children:
            ctype = child.type
            if ctype in _SKIP_TYPES:
                if ctype in ("=", "of", "in"):
                    # `=` separates name and initializer; `of` / `in` do the
                    # same in a for-of / for-in head (`for (const x of
                    # items)`): the loop variable takes the iterable's
                    # values.
                    seen_eq = True
                continue
            if not seen_eq:
                # Fix 198d (CVE-2026-45744 Termix): the DECLARED name is the
                # first significant child only.  The old walk took the first
                # `identifier` as the name and then skipped EVERY identifier
                # while looking for the initializer — `let expandPath =
                # rawPath;` emitted the declarator with no `=` operator and
                # no rhs, so an alias declaration was a taint dead end (the
                # GT chain `rawPath → expandPath → replace → exec` died on
                # this hop).  A pattern child declares a destructuring.
                if name_node is None and pattern_node is None:
                    if ctype == "identifier":
                        name_node = child
                    elif ctype in ("object_pattern", "array_pattern"):
                        pattern_node = child
                continue
            if init_node is None:
                init_node = child

        name = ""
        if name_node is not None:
            name = self._text(name_node)
        elif pattern_node is not None:
            name = self._text(pattern_node)
            if len(name) > 40:
                name = name[:37] + "..."

        pos = add_node({
            "label": NodeLabel.IDENTIFIER.value,
            "name": name or "<var>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": IdentifierType.VARIABLE.value,
                "raw_type": "variable_declarator",
                "kind": kind,
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        if name_node is not None:
            add_node.positions[name_node] = pos

        # Walk initializer — create assignment operator node for DFG builder
        init_pos = None
        if init_node is not None:
            init_pos = self._walk_node(init_node, add_node, add_edge,
                                       ctx_stack, file_path, 0)

        def _emit_assign(lhs_pos: int, op_depth: int, rhs_pos: int) -> None:
            eq_pos = add_node({
                "label": NodeLabel.OPERATOR.value,
                "name": "=",
                "lineno": lineno,
                "language": self.language,
                "attrs": {
                    "type": OperatorType.ASSIGN.value,
                    "raw_type": "variable_declarator",
                },
            })
            self._own_edge(add_edge, ctx_stack, eq_pos, op_depth)
            self._ast_edge(add_edge, eq_pos, lhs_pos, AstRole.LHS.value)
            self._ast_edge(add_edge, eq_pos, rhs_pos, AstRole.RHS.value)

        if init_pos is not None:
            if pattern_node is not None:
                # Fix 198d: destructuring declaration — every binding is an
                # assignment target of the initializer object (`const { path }
                # = req.body` → path ← req.body).  The binding identifiers of
                # a pattern were never emitted as nodes before (the pattern
                # node types are not in _IDENTIFIER_TYPES), so each stayed an
                # orphan and `exec(path)` traced nothing.  One `=` operator
                # per binding: the DFG builder links lhs[0]/rhs[0] only.
                for b_idx, (b_node, b_default) in enumerate(
                        self._pattern_bindings(pattern_node)):
                    b_pos = self._emit_identifier(
                        add_node, self._text(b_node), self._lineno(b_node),
                        IdentifierType.VARIABLE)
                    self._own_edge(add_edge, ctx_stack, b_pos, depth)
                    _emit_assign(b_pos, depth + 1 + 3 * b_idx, init_pos)
                    if b_default is not None:
                        # `const { a = <expr> } = src` — the default value is
                        # the binding's value when the property is undefined.
                        d_pos = self._walk_node(b_default, add_node, add_edge,
                                                ctx_stack, file_path, 0)
                        if d_pos is not None:
                            _emit_assign(b_pos, depth + 2 + 3 * b_idx, d_pos)
            else:
                _emit_assign(pos, depth + 1, init_pos)

        return pos

    def _pattern_bindings(self, node):
        """Yield ``(binding identifier node, default-value node | None)`` for
        every variable a destructuring pattern declares (Fix 198d).

        Object patterns: ``shorthand_property_identifier_pattern`` binds,
        ``pair_pattern`` binds its VALUE only (the key is a property name),
        ``rest_pattern`` binds its child.  Array patterns: element
        identifiers / nested patterns.  ``assignment_pattern`` is
        ``binding = default`` — only the left side binds.
        """
        t = node.type
        if t == "shorthand_property_identifier_pattern":
            yield node, None
        elif t in ("identifier", "undefined"):
            yield node, None
        elif t == "pair_pattern":
            value = node.child_by_field_name("value")
            if value:
                yield from self._pattern_bindings(value)
        elif t in ("assignment_pattern", "object_assignment_pattern"):
            left = node.child_by_field_name("left")
            if left:
                for binding, _ in self._pattern_bindings(left):
                    yield binding, node.child_by_field_name("right")
        elif t in ("object_pattern", "array_pattern", "rest_pattern"):
            for c in node.children:
                if c.type in _SKIP_TYPES:
                    continue
                yield from self._pattern_bindings(c)

    # ===================================================================
    # Expression statement
    # ===================================================================

    def _walk_expr_stmt(self, node, add_node, add_edge,
                        ctx_stack, file_path, depth) -> int | None:
        for child in node.children:
            if child.type in _SKIP_TYPES:
                continue
            return self._walk_node(child, add_node, add_edge, ctx_stack,
                                   file_path, depth)
        return None

    # ===================================================================
    # Assignment
    # ===================================================================

    def _walk_assignment(self, node, add_node, add_edge,
                         ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        text = self._text(node)

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": text if len(text) < 80 else "assign",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.ASSIGN.value,
                "raw_type": "assignment_expression",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        left_node = None
        right_node = None
        found_op = False
        for child in node.children:
            if child.type == "=":
                found_op = True
                continue
            if child.type in _SKIP_TYPES:
                continue
            if not found_op and left_node is None:
                left_node = child
            elif found_op and right_node is None:
                right_node = child

        if left_node is not None:
            lhs_pos = self._walk_node(left_node, add_node, add_edge,
                                      ctx_stack, file_path, 0)
            if lhs_pos is not None:
                self._ast_edge(add_edge, pos, lhs_pos, AstRole.LHS.value)

        if right_node is not None:
            rhs_pos = self._walk_node(right_node, add_node, add_edge,
                                      ctx_stack, file_path, 0)
            if rhs_pos is not None:
                self._ast_edge(add_edge, pos, rhs_pos, AstRole.RHS.value)

        return pos

    def _walk_aug_assignment(self, node, add_node, add_edge,
                             ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        text = self._text(node)

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": self._text(node.child_by_field_name("operator")) or "aug_assign",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.AUG_ASSIGN.value,
                "raw_type": "augmented_assignment_expression",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        for field, role in (("left", "operand"), ("right", "rhs")):
            child = node.child_by_field_name(field)
            value = self._walk_node(child, add_node, add_edge, ctx_stack, file_path, 0)
            if value is not None:
                self._ast_edge(add_edge, pos, value, role)
                add_edge({"label": "dfg", "source": value, "target": pos,
                          "attrs": {"type": "forward_slice"}})

        return pos

    # ===================================================================
    # Binary expression
    # ===================================================================

    def _walk_binary(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        # Find operator node
        op_node = None
        for child in node.children:
            if child.type in ("==", "!=", "===", "!==", ">=", "<=", ">", "<",
                              "&&", "||", "??", "+", "-", "*", "/", "%",
                              "**", "&", "|", "^", "<<", ">>", ">>>",
                              "in", "instanceof"):
                op_node = child
                break

        op_text = self._text(op_node) if op_node else "<binary>"

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": op_text,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.BINARY_OP.value,
                "raw_type": "binary_expression",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk left and right operands
        found_op = False
        for child in node.children:
            if child == op_node:
                found_op = True
                continue
            if child.type in _SKIP_TYPES:
                continue
            side = AstRole.RHS.value if found_op else AstRole.LHS.value
            child_pos = self._walk_node(child, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if child_pos is not None:
                self._ast_edge(add_edge, pos, child_pos, side)

        return pos

    # ===================================================================
    # Unary expression
    # ===================================================================

    def _walk_unary(self, node, add_node, add_edge,
                    ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        op_text = ""
        for child in node.children:
            if child.type in ("-", "!", "~", "typeof", "void", "delete"):
                op_text = self._text(child)
                break

        if not op_text:
            op_text = "<unary>"

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": op_text,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.UNARY_OP.value,
                "raw_type": "unary_expression",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk operand (skip the operator token)
        for child in node.children:
            if child.type in _SKIP_TYPES:
                continue
            child_pos = self._walk_node(child, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if child_pos is not None:
                self._ast_edge(add_edge, pos, child_pos, AstRole.OPERAND.value)

        return pos

    # ===================================================================
    # Call expression (func(args))
    # ===================================================================

    def _extract_member_name(self, member_node) -> str:
        """Extract dotted name from a member_expression node.

        Handles nested member expressions like ``a.b.c`` by recursion.
        Returns the full dotted name string, e.g. ``'console.log'``.
        """
        parts = []
        self._collect_member_parts(member_node, parts)
        return ".".join(parts)

    def _collect_member_parts(self, node, parts):
        """Recursively collect identifier/property_identifier names from member_expression."""
        if node.type == "identifier":
            parts.append(self._text(node))
        elif node.type == "property_identifier":
            parts.append(self._text(node))
        elif node.type == "this":
            parts.append("this")
        elif node.type == "member_expression":
            for child in node.children:
                if child.type not in (".", "?."):
                    self._collect_member_parts(child, parts)

    def _walk_call(self, node, add_node, add_edge,
                   ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        callee = None
        member_expr = None  # for a.b() style calls
        for child in node.children:
            if child.type == "identifier":
                callee = child
                break
            elif child.type == "member_expression":
                member_expr = child
                break

        if callee is not None:
            callee_name = self._text(callee)
        elif member_expr is not None:
            # Extract full name from member_expression (e.g. "console.log")
            callee_name = self._extract_member_name(member_expr)
            callee = member_expr  # walk the whole member_expression as callee
        else:
            callee_name = "<call>"

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": callee_name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.CALL.value,
                "raw_type": "call_expression",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk callee
        if callee is not None:
            callee_pos = self._walk_node(callee, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if callee_pos is not None:
                self._ast_edge(add_edge, pos, callee_pos, AstRole.CALLEE.value)

        self._arguments(node, pos, add_node, add_edge, ctx_stack, file_path)

        # NOTE: use edge generation moved to UseEdgeBuilder (phase 2).

        return pos

    # ===================================================================
    # Method call (obj.method(args))
    # ===================================================================

    def _walk_method_call(self, node, add_node, add_edge,
                          ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        method_name_node = self._find_child_by_type(node, "property_identifier")
        method_name = self._text(method_name_node) if method_name_node else "<method>"

        # Get the object (everything before the method name)
        obj_node = None
        for child in node.children:
            if child.type in ("property_identifier", ".", "(", ")", ","):
                continue
            if child.type == "arguments":
                continue
            obj_node = child
            break

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": method_name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.METHOD_CALL.value,
                "raw_type": "call_member_expression",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk object
        if obj_node is not None:
            obj_pos = self._walk_node(obj_node, add_node, add_edge,
                                      ctx_stack, file_path, 0)
            if obj_pos is not None:
                self._ast_edge(add_edge, pos, obj_pos, AstRole.OPERAND.value)

        self._arguments(node, pos, add_node, add_edge, ctx_stack, file_path)

        # NOTE: use edge generation moved to UseEdgeBuilder (phase 2).

        return pos

    # ===================================================================
    # New expression (new Class())
    # ===================================================================

    def _walk_new(self, node, add_node, add_edge,
                  ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        text = self._text(node)

        type_name = ""
        for child in node.children:
            if child.type == "identifier":
                type_name = self._text(child)
                break

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": type_name or "new",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.NEW.value,
                "raw_type": "new_expression",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        self._arguments(node, pos, add_node, add_edge, ctx_stack, file_path)

        return pos

    # ===================================================================
    # Member expression (obj.prop)
    # ===================================================================

    def _walk_member_expr(self, node, add_node, add_edge,
                          ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        text = self._text(node)

        prop_node = self._find_child_by_type(node, "property_identifier",
                                               "private_property_identifier")
        prop_name = self._text(prop_node) if prop_node else ""

        pos = add_node({
            "label": NodeLabel.IDENTIFIER.value,
            "name": prop_name or text,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": IdentifierType.FIELD.value,
                "raw_type": "member_expression",
                "full_text": text,
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk object
        for child in node.children:
            if child.type in ("property_identifier", "private_property_identifier",
                              "."):
                continue
            obj_pos = self._walk_node(child, add_node, add_edge,
                                      ctx_stack, file_path, 0)
            if obj_pos is not None:
                self._ast_edge(add_edge, pos, obj_pos, AstRole.OPERAND.value)
            break

        return pos

    # ===================================================================
    # Subscript expression (arr[i])
    # ===================================================================

    def _walk_subscript(self, node, add_node, add_edge,
                        ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": "[]",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.BINARY_OP.value,
                "raw_type": "subscript_expression",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        for child in node.children:
            if child.type in _SKIP_TYPES:
                continue
            child_pos = self._walk_node(child, add_node, add_edge,
                                         ctx_stack, file_path, 0)
            if child_pos is not None:
                self._ast_edge(add_edge, pos, child_pos, AstRole.OPERAND.value)

        return pos

    # ===================================================================
    # TypeScript-specific: as expression (type cast)
    # ===================================================================

    def _walk_as_expression(self, node, add_node, add_edge,
                           ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        text = self._text(node)

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": "as",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.TYPE_CAST.value,
                "raw_type": "as_expression",
                "full_text": text,
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk the value expression (skip the 'as' keyword and type)
        for child in node.children:
            if child.type in _SKIP_TYPES:
                continue
            if child.type == "as":
                continue
            # Skip type annotation nodes
            if child.type in ("type_annotation", "type_identifier",
                              "predefined_type", "generic_type",
                              "qualified_type_identifier",
                              "union_type", "intersection_type",
                              "literal_type", "conditional_type",
                              "nested_type_identifier"):
                continue
            child_pos = self._walk_node(child, add_node, add_edge,
                                         ctx_stack, file_path, 0)
            if child_pos is not None:
                self._ast_edge(add_edge, pos, child_pos, AstRole.OPERAND.value)
            break

        return pos

    # ===================================================================
    # TypeScript-specific: non-null expression (expr!)
    # ===================================================================

    def _walk_non_null(self, node, add_node, add_edge,
                      ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        text = self._text(node)

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": "!",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.UNARY_OP.value,
                "raw_type": "non_null_expression",
                "full_text": text,
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk the inner expression
        for child in node.children:
            if child.type in _SKIP_TYPES:
                continue
            if child.type == "!":
                continue
            child_pos = self._walk_node(child, add_node, add_edge,
                                         ctx_stack, file_path, 0)
            if child_pos is not None:
                self._ast_edge(add_edge, pos, child_pos, AstRole.OPERAND.value)
            break

        return pos

    # ===================================================================
    # Await / Yield
    # ===================================================================

    def _walk_await(self, node, add_node, add_edge,
                    ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        op_name = "await" if node.type == "await_expression" else "yield"

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": op_name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.AWAIT.value,
                "raw_type": node.type,
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        for child in node.children:
            if child.type in _SKIP_TYPES:
                continue
            child_pos = self._walk_node(child, add_node, add_edge,
                                         ctx_stack, file_path, 0)
            if child_pos is not None:
                self._ast_edge(add_edge, pos, child_pos, AstRole.OPERAND.value)

        return pos

    # ===================================================================
    # Ternary expression
    # ===================================================================

    def _walk_ternary(self, node, add_node, add_edge,
                      ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": "?:",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.IF.value,
                "raw_type": "ternary_expression",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk condition, then consequent, then alternate
        phase = 0  # 0=condition, 1=consequent, 2=alternate
        for child in node.children:
            if child.type in _SKIP_TYPES:
                continue
            child_pos = self._walk_node(child, add_node, add_edge,
                                         ctx_stack, file_path, 0)
            if child_pos is not None:
                role = [AstRole.CONDITION.value, AstRole.IFTRUE.value,
                        AstRole.IFFALSE.value][min(phase, 2)]
                self._ast_edge(add_edge, pos, child_pos, role)
            phase += 1

        return pos

    # ===================================================================
    # Block (walk children only)
    # ===================================================================

    def _walk_block(self, node, add_node, add_edge,
                    ctx_stack, file_path, depth) -> int | None:
        for idx, child in enumerate(node.children):
            if child.type in _SKIP_TYPES:
                continue
            self._walk_node(child, add_node, add_edge, ctx_stack,
                           file_path, depth + idx)
        return None

    # ===================================================================
    # Children walker (fallback)
    # ===================================================================

    def _walk_children(self, node, add_node, add_edge,
                       ctx_stack, file_path, depth) -> int | None:
        last_pos = None
        for idx, child in enumerate(node.children):
            if child.type in _SKIP_TYPES:
                continue
            pos = self._walk_node(child, add_node, add_edge, ctx_stack,
                                  file_path, depth + idx)
            if pos is not None:
                last_pos = pos
        return last_pos

    # ===================================================================
    # Literal
    # ===================================================================

    def _walk_literal(self, node, add_node, file_path) -> int:
        ntype = node.type
        text = self._text(node)
        lineno = self._lineno(node)

        if ntype in ("number",):
            return self._emit_const(add_node, text, lineno, ConstType.NUMBER)
        if ntype in ("string",):
            return self._emit_const(add_node, text, lineno, ConstType.STRING)
        if ntype in ("true", "false"):
            return self._emit_const(add_node, text, lineno, ConstType.BOOLEAN)
        if ntype in ("null", "undefined"):
            return self._emit_const(add_node, text, lineno, ConstType.NULL)
        if ntype == "regex":
            return self._emit_const(add_node, text, lineno, ConstType.CONSTANT)
        return self._emit_const(add_node, text, lineno, ConstType.CONSTANT)

    # ===================================================================
    # Template string interpolation
    # ===================================================================

    def _walk_template_string(self, node, add_node, add_edge,
                              ctx_stack, file_path, depth) -> int:
        """Handle template_string: emit CONST then track interpolation DFG."""
        str_pos = self._emit_const(add_node, self._text(node),
                                   self._lineno(node), ConstType.STRING)
        for child in node.children:
            if child.type == "template_substitution":
                self._walk_template_substitution(
                    child, add_node, add_edge, str_pos,
                    ctx_stack, file_path, depth)
        return str_pos

    def _walk_template_substitution(self, node, add_node, add_edge,
                                    str_pos, ctx_stack, file_path,
                                    depth) -> None:
        """Walk expression children inside a template_substitution node.

        For each expression (identifier, call, etc.), emit a DFG edge from
        the expression to the string constant so taint can propagate.
        """
        if not node.children:
            return
        for child in node.children:
            ctype = child.type
            # Skip punctuation markers
            if ctype in ("${", "}", ";"):
                continue
            expr_pos = self._walk_node(child, add_node, add_edge,
                                       ctx_stack, file_path, depth)
            if expr_pos is not None:
                add_edge({"label": "dfg", "source": expr_pos, "target": str_pos})
                if ctx_stack:
                    self._own_edge(add_edge, ctx_stack, expr_pos, depth)

    # ===================================================================
    # Identifier
    # ===================================================================

    def _walk_jsx_attribute(self, node, add_node, add_edge,
                            ctx_stack, file_path, depth) -> int:
        """Fix 50: JSX 属性节点 — 建属性名与值表达式间的 ast 边。

        (jsx_attribute (property_identifier) (jsx_expression ...))
        形态: 属性名 emit 为 identifier,值子树正常 walk,然后以
        ast[role=attr_value] 边连接(属性名 → 值)。dangerouslySetInnerHTML
        的 {{__html: expr}} 会得到 attr-name → expr 的可回溯链。
        """
        # 属性名 = '=' 之前的第一个直接 child(property_identifier);
        # '=' 之后的是值表达式({{__html: expr}} 的 object 等)。
        attr_vid = None
        value_vids: list[int] = []
        seen_eq = False
        for child in node.children:
            if child.type == "=":
                seen_eq = True
                continue
            if child.type in _SKIP_TYPES:
                continue
            cv = self._walk_node(child, add_node, add_edge,
                                 ctx_stack, file_path, depth + 1)
            if cv is None:
                continue
            if not seen_eq and child.type in _IDENTIFIER_TYPES and attr_vid is None:
                attr_vid = cv
            else:
                value_vids.append(cv)
        if attr_vid is not None:
            for vv in value_vids:
                self._ast_edge(add_edge, attr_vid, vv, "attr_value")
        return attr_vid

    def _walk_identifier(self, node, add_node, add_edge,
                         ctx_stack, file_path, depth) -> int:
        name = self._text(node)
        lineno = self._lineno(node)
        return self._emit_identifier(add_node, name, lineno,
                                      IdentifierType.VARIABLE)

    # ===================================================================
    # Emit helpers
    # ===================================================================

    def _emit_const(self, add_node, name, lineno, const_type) -> int:
        return add_node({
            "label": NodeLabel.CONST.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": const_type.value,
                "raw_type": "literal",
            },
        })

    def _emit_identifier(self, add_node, name, lineno, id_type) -> int:
        return add_node({
            "label": NodeLabel.IDENTIFIER.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": id_type.value,
                "raw_type": "identifier",
            },
        })
