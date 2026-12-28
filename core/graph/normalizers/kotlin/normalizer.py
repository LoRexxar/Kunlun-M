"""Kotlin AST Normalizer — maps tree-sitter Kotlin AST to UnifiedNode / UnifiedEdge.

Converts Kotlin source parsed by ``tree-sitter-kotlin`` (via ``tree_sitter.Parser``)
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
# tree-sitter Kotlin node type classification
# ---------------------------------------------------------------------------

_SKIP_TYPES = frozenset({
    "(", ")", "{", "}", "[", "]", ";", ":", ",",
    "==", "!=", ">=", "<=", ">", "<", "&&", "||",
    "+", "-", "*", "/", "%", "=", "!",
    "->", "::", ".", "..", "?:", "!!", "?",
    "@", "$",
    "if", "else", "for", "in", "while", "do", "when",
    "val", "var", "fun", "class", "object", "interface", "enum",
    "package", "as", "is", "typealias",
    "return", "break", "continue", "throw", "try", "catch", "finally",
    "super", "this", "override", "open", "abstract", "sealed",
    "private", "protected", "public", "internal",
    "data", "inner", "companion", "annotation",
    "suspend", "inline", "noinline", "crossinline", "reified",
    "tailrec", "operator", "infix",
    "const", "true", "false", "null",
    "init", "constructor",
    "modifiers", "class_modifier",
    "\"",
    # NOTE: "import" is NOT in skip — it is both a keyword leaf and a parent
    # node type in tree-sitter-kotlin.  We handle it explicitly in _walk_node
    # before the skip check so the parent ``import`` node becomes an IMPORT.
})

_LITERAL_TYPES = frozenset({
    "number_literal",
    "string_literal",
    "string_content",
})

_IDENTIFIER_TYPES = frozenset({
    "identifier",
})


# ---------------------------------------------------------------------------
# Normalizer
# ---------------------------------------------------------------------------

class Normalizer:
    """Converts tree-sitter Kotlin AST output into UnifiedNode / UnifiedEdge lists.

    Usage::

        from tree_sitter import Language, Parser
        import tree_sitter_kotlin as tsk

        lang = Language(tsk.language())
        parser = Parser(lang)
        ts_tree = parser.parse(source.encode())

        norm = Normalizer()
        file_node, nodes, edges = norm.normalize(
            ast_nodes=ts_tree,
            file_path="/path/to/Main.kt",
            source_content=source,
        )
    """

    language = "kotlin"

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

        _add_node.functions = {}
        _add_node.calls = []
        _add_node.writes = {}
        _add_node.edges = edges
        _add_node.nodes = nodes
        file_pos = _add_node(file_node)
        ctx_stack: list[tuple[int, str]] = [(file_pos, NodeLabel.FILE.value)]

        root = getattr(ast_nodes, "root_node", ast_nodes)
        if root is not None:
            for idx, child in enumerate(root.children):
                if child.type in _SKIP_TYPES or child.type == "package_header":
                    continue
                self._walk_node(child, _add_node, _add_edge, ctx_stack,
                                file_path, idx)

        for call, arguments in _add_node.calls:
            candidates = _add_node.functions.get(nodes[call]["name"], [])
            if not candidates:
                continue
            nodes[call]["attrs"]["kt_target"] = "unresolved"
            if len(candidates) != 1:
                continue
            function, names, defaults = candidates[0]
            slots = {}
            for i, (arg, name) in enumerate(arguments):
                slot = names.index(name) if name in names else (-1 if name else i)
                if slot not in range(len(names)) or slot in slots or arg is None:
                    break
                slots[slot] = arg
            else:
                if any(i not in slots and i not in defaults for i in range(len(names))):
                    continue
                nodes[call]["attrs"]["kt_target"] = "direct"
                _add_edge({"label": "use", "source": call, "target": function, "attrs": {}})
                for i, arg in slots.items():
                    arg["arg_index"] = i
                for i, value in defaults.items():
                    if i not in slots:
                        self._ast_edge(_add_edge, call, value, "default_argument", {"arg_index": i})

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

    def _find_child_by_type(self, node, *types):
        """Return first child matching one of the given types."""
        if node is None:
            return None
        for c in node.children:
            if c.type in types:
                return c
        return None

    def _find_children_by_type(self, node, *types):
        """Return all children matching one of the given types."""
        if node is None:
            return []
        return [c for c in node.children if c.type in types]

    def _is_skip(self, node):
        return node.type in _SKIP_TYPES

    # ===================================================================
    # Walk dispatch
    # ===================================================================

    def _walk_node(self, node, add_node, add_edge,
                   ctx_stack, file_path, depth) -> int | None:
        if node is None:
            return None
        if self._is_skip(node):
            return None

        ntype = node.type

        # ---- Import (parent node) --------------------------------------
        if ntype == "import":
            # tree-sitter-kotlin uses ``import`` as both keyword leaf and
            # parent node type.  A parent ``import`` has children that are
            # ``qualified_identifier`` (or other sub-nodes).  Detect by
            # checking whether this node has children beyond the keyword.
            if node.children and len(node.children) > 1:
                return self._walk_import_direct(node, add_node, add_edge,
                                                ctx_stack, file_path, depth)
            else:
                # Leaf keyword — skip
                return None

        # ---- Import (navigation_expression with import keyword) ------
        if ntype == "navigation_expression":
            return self._walk_maybe_import(node, add_node, add_edge, ctx_stack,
                                           file_path, depth)

        # ---- Class declaration ----------------------------------------
        if ntype == "class_declaration":
            return self._walk_class(node, add_node, add_edge, ctx_stack,
                                    file_path, depth)

        # ---- Object declaration (singleton) ---------------------------
        if ntype == "object_declaration":
            return self._walk_object(node, add_node, add_edge, ctx_stack,
                                     file_path, depth)

        # ---- Interface declaration -------------------------------------
        if ntype == "interface_declaration":
            return self._walk_interface(node, add_node, add_edge, ctx_stack,
                                       file_path, depth)

        # ---- Enum declaration -----------------------------------------
        if ntype == "enum_declaration":
            return self._walk_enum(node, add_node, add_edge, ctx_stack,
                                   file_path, depth)

        # ---- Function declaration (top-level or in class) --------------
        if ntype == "function_declaration":
            return self._walk_function(node, add_node, add_edge, ctx_stack,
                                      file_path, depth)

        # ---- Secondary constructor ------------------------------------
        if ntype == "secondary_constructor":
            return self._walk_secondary_constructor(node, add_node, add_edge,
                                                     ctx_stack, file_path, depth)

        # ---- Lambda / Anonymous function ------------------------------
        if ntype in ("lambda_expression", "anonymous_function"):
            return self._walk_lambda(node, add_node, add_edge, ctx_stack,
                                     file_path, depth)

        # ---- If expression --------------------------------------------
        if ntype == "if_expression":
            return self._walk_if(node, add_node, add_edge, ctx_stack,
                                 file_path, depth)

        # ---- When expression ------------------------------------------
        if ntype == "when_expression":
            return self._walk_when(node, add_node, add_edge, ctx_stack,
                                   file_path, depth)

        # ---- For statement --------------------------------------------
        if ntype == "for_statement":
            return self._walk_for(node, add_node, add_edge, ctx_stack,
                                  file_path, depth)

        # ---- While / Do-While statement -------------------------------
        if ntype in ("while_statement", "do_while_statement"):
            return self._walk_while(node, add_node, add_edge, ctx_stack,
                                    file_path, depth)

        # ---- Try expression -------------------------------------------
        if ntype == "try_expression":
            return self._walk_try(node, add_node, add_edge, ctx_stack,
                                 file_path, depth)

        # ---- Call expression ------------------------------------------
        if ntype in ("call_expression", "index_expression"):
            return self._walk_suffixes(node, add_node, add_edge, ctx_stack, file_path, depth)

        # ---- Binary expression (includes >=, .., +, -, etc.) ----------
        if ntype == "binary_expression":
            return self._walk_binary(node, add_node, add_edge, ctx_stack,
                                     file_path, depth)

        # ---- Prefix expression ----------------------------------------
        if ntype in ("prefix_expression", "unary_expression"):
            return self._walk_prefix(node, add_node, add_edge, ctx_stack,
                                     file_path, depth)

        # ---- Postfix expression ---------------------------------------
        if ntype == "postfix_expression":
            return self._walk_children(node, add_node, add_edge, ctx_stack,
                                        file_path, depth)

        # ---- Assignment ----------------------------------------------
        if ntype == "assignment":
            return self._walk_assignment(node, add_node, add_edge, ctx_stack,
                                        file_path, depth)

        # ---- Throw expression -----------------------------------------
        if ntype == "throw_expression":
            return self._walk_throw(node, add_node, add_edge, ctx_stack,
                                    file_path, depth)

        # ---- Return expression ----------------------------------------
        if ntype == "return_expression":
            return self._walk_return(node, add_node, add_edge, ctx_stack,
                                     file_path, depth)

        # ---- Break / Continue -----------------------------------------
        if ntype in ("break_expression", "continue_expression"):
            return self._walk_control(node, add_node, add_edge, ctx_stack,
                                      file_path, depth)

        # ---- Property declaration --------------------------------------
        if ntype == "property_declaration":
            return self._walk_property(node, add_node, add_edge, ctx_stack,
                                       file_path, depth)

        # ---- this / super keywords ------------------------------------
        if ntype == "this":
            return self._emit_identifier(add_node, "this", self._lineno(node),
                                         IdentifierType.THIS)
        if ntype == "super":
            return self._emit_identifier(add_node, "super", self._lineno(node),
                                         IdentifierType.SUPER)

        # ---- Literals ------------------------------------------------
        if ntype == "number_literal":
            return self._emit_const(add_node, self._text(node),
                                    self._lineno(node), ConstType.NUMBER)
        if ntype == "string_literal":
            str_pos = self._emit_const(add_node, self._text(node),
                                        self._lineno(node), ConstType.STRING)
            has_interp = any(c.type == "interpolation" for c in node.children)
            if has_interp:
                for child in node.children:
                    if child.type == "interpolation":
                        self._walk_interpolation(child, add_node, add_edge,
                                                 str_pos, ctx_stack,
                                                 file_path, depth)
            else:
                # Kotlin simple string interpolation: $identifier (without braces)
                # tree-sitter parses this as consecutive string_content nodes:
                #   string_content("$") + string_content("identifier")
                # We detect this pattern and create DFG edges for the referenced vars.
                import re
                children = list(node.children)
                for i, child in enumerate(children):
                    if child.type != "string_content":
                        continue
                    text = self._text(child)
                    if text == "$" and i + 1 < len(children):
                        next_child = children[i + 1]
                        if next_child.type == "string_content":
                            raw = self._text(next_child).strip()
                            # Extract leading identifier portion (may be followed
                            # by non-identifier chars like ')', '"', etc.)
                            var_name = re.match(r'^[a-zA-Z_]\w*', raw)
                            if var_name:
                                var_name = var_name.group(0)
                                var_pos = add_node({
                                    "label": NodeLabel.IDENTIFIER.value,
                                    "name": var_name,
                                    "lineno": self._lineno(node),
                                    "language": self.language,
                                    "attrs": {
                                        "type": IdentifierType.VARIABLE.value,
                                        "raw_type": "string_template_var",
                                    },
                                })
                                add_edge({
                                    "label": "dfg",
                                    "source": var_pos,
                                    "target": str_pos,
                                })
                                if ctx_stack:
                                    self._own_edge(add_edge, ctx_stack, var_pos, depth)
            return str_pos

        # ---- True / False (boolean) -----------------------------------
        if ntype in ("true", "false"):
            return self._emit_const(add_node, self._text(node),
                                    self._lineno(node), ConstType.BOOLEAN)

        # ---- null -----------------------------------------------------
        if ntype == "null":
            return self._emit_const(add_node, "null",
                                    self._lineno(node), ConstType.NULL)

        # ---- Identifiers ----------------------------------------------
        if ntype in _IDENTIFIER_TYPES:
            return self._walk_identifier(node, add_node, file_path)

        # ---- Parenthesized expression ---------------------------------
        if ntype == "parenthesized_expression":
            for child in node.children:
                if child.type in _SKIP_TYPES:
                    continue
                return self._walk_node(child, add_node, add_edge, ctx_stack,
                                        file_path, depth)

        # ---- Class body (container) -----------------------------------
        if ntype == "class_body":
            return self._walk_class_body(node, add_node, add_edge, ctx_stack,
                                         file_path, depth)

        # ---- Fallback -------------------------------------------------
        return self._walk_children(node, add_node, add_edge, ctx_stack,
                                    file_path, depth)

    # ===================================================================
    # Import (parent node — import_statement equivalent)
    # ===================================================================

    def _walk_import_direct(self, node, add_node, add_edge,
                            ctx_stack, file_path, depth) -> int:
        """Handle a top-level ``import`` parent node.

        In tree-sitter-kotlin the import statement is modelled as::

            import:                  # parent
                import: "import"    # keyword leaf
                qualified_identifier: "kotlin.io.IO"
                    identifier: "kotlin"
                    .
                    identifier: "io"
                    .
                    identifier: "IO"
        """
        lineno = self._lineno(node)
        text = self._text(node)

        # Extract path — everything after the "import" keyword
        path = text.replace("import", "", 1).strip().strip(";").strip()

        import_name = path or "<import>"

        pos = add_node({
            "label": NodeLabel.IMPORT.value,
            "name": import_name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": ImportType.IMPORT.value,
                "source": path,
                "raw_type": "ImportStatement",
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
    # Import (navigation_expression starting with 'import' keyword)
    # ===================================================================

    def _walk_maybe_import(self, node, add_node, add_edge,
                           ctx_stack, file_path, depth) -> int | None:
        """Check if a navigation_expression is an import statement."""
        # Check first child for 'import' keyword
        first = node.children[0] if node.children else None
        if first and first.type == "identifier" and self._text(first) == "import":
            lineno = self._lineno(node)
            path = self._text(node).strip().lstrip("import").strip().strip()

            import_name = path or "<import>"

            pos = add_node({
                "label": NodeLabel.IMPORT.value,
                "name": import_name,
                "lineno": lineno,
                "language": self.language,
                "attrs": {
                    "type": ImportType.IMPORT.value,
                    "source": path,
                    "raw_type": "ImportStatement",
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

        # Not an import — walk as children
        return self._walk_children(node, add_node, add_edge, ctx_stack,
                                  file_path, depth)

    # ===================================================================
    # Class declaration
    # ===================================================================

    def _walk_class(self, node, add_node, add_edge,
                    ctx_stack, file_path, depth) -> int:
        name_node = self._find_child_by_type(node, "identifier")
        name = self._text(name_node) if name_node else "<anonymous>"
        lineno = self._lineno(node)

        pos = add_node({
            "label": NodeLabel.CLASS.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "fullname": name,
                "type": ClassType.CLASS.value,
                "raw_type": "class_declaration",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk class body
        body = self._find_child_by_type(node, "class_body")
        if body:
            ctx_stack.append((pos, NodeLabel.CLASS.value))
            self._walk_class_body(body, add_node, add_edge, ctx_stack,
                                 file_path, 0)
            ctx_stack.pop()

        # Walk secondary constructors
        for child in node.children:
            if child.type == "secondary_constructor":
                self._walk_secondary_constructor(child, add_node, add_edge,
                                                 ctx_stack, file_path, 0)

        return pos

    # ===================================================================
    # Object declaration (Kotlin singleton)
    # ===================================================================

    def _walk_object(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        name_node = self._find_child_by_type(node, "identifier")
        name = self._text(name_node) if name_node else "<anonymous>"
        lineno = self._lineno(node)

        pos = add_node({
            "label": NodeLabel.CLASS.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "fullname": name,
                "type": ClassType.CLASS.value,
                "raw_type": "object_declaration",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        body = self._find_child_by_type(node, "class_body")
        if body:
            ctx_stack.append((pos, NodeLabel.CLASS.value))
            self._walk_class_body(body, add_node, add_edge, ctx_stack,
                                 file_path, 0)
            ctx_stack.pop()

        return pos

    # ===================================================================
    # Interface declaration
    # ===================================================================

    def _walk_interface(self, node, add_node, add_edge,
                        ctx_stack, file_path, depth) -> int:
        name_node = self._find_child_by_type(node, "identifier")
        name = self._text(name_node) if name_node else "<anonymous>"
        lineno = self._lineno(node)

        pos = add_node({
            "label": NodeLabel.CLASS.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "fullname": name,
                "type": ClassType.INTERFACE.value,
                "raw_type": "interface_declaration",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        body = self._find_child_by_type(node, "class_body")
        if body:
            ctx_stack.append((pos, NodeLabel.CLASS.value))
            self._walk_class_body(body, add_node, add_edge, ctx_stack,
                                 file_path, 0)
            ctx_stack.pop()

        return pos

    # ===================================================================
    # Enum declaration
    # ===================================================================

    def _walk_enum(self, node, add_node, add_edge,
                   ctx_stack, file_path, depth) -> int:
        name_node = self._find_child_by_type(node, "identifier")
        name = self._text(name_node) if name_node else "<anonymous>"
        lineno = self._lineno(node)

        pos = add_node({
            "label": NodeLabel.CLASS.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "fullname": name,
                "type": ClassType.ENUM.value,
                "raw_type": "enum_declaration",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        body = self._find_child_by_type(node, "class_body", "enum_class_body")
        if body:
            ctx_stack.append((pos, NodeLabel.CLASS.value))
            self._walk_class_body(body, add_node, add_edge, ctx_stack,
                                 file_path, 0)
            ctx_stack.pop()

        return pos

    # ===================================================================
    # Class body (container)
    # ===================================================================

    def _walk_class_body(self, node, add_node, add_edge,
                         ctx_stack, file_path, depth) -> int | None:
        for idx, child in enumerate(node.children):
            if child is None or not hasattr(child, 'type'):
                continue
            if self._is_skip(child):
                continue
            # companion_object — walk its body but don't create a separate node
            if child.type == "companion_object":
                comp_body = self._find_child_by_type(child, "class_body")
                if comp_body:
                    self._walk_class_body(comp_body, add_node, add_edge,
                                         ctx_stack, file_path, depth)
                continue
            self._walk_node(child, add_node, add_edge, ctx_stack,
                            file_path, depth + idx)
        return None

    # ===================================================================
    # Function / Method
    # ===================================================================

    def _walk_function(self, node, add_node, add_edge,
                       ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        end_lineno = self._end_lineno(node)

        name_node = self._find_child_by_type(node, "identifier")
        name = self._text(name_node) if name_node else "<anonymous>"

        # Determine function type: method if inside a class context
        in_class = any(ctx[1] == NodeLabel.CLASS.value for ctx in ctx_stack)
        if in_class:
            func_type = FunctionType.METHOD.value
        else:
            func_type = FunctionType.FUNCTION.value

        fullname = name

        # Parameters
        param_node = self._find_child_by_type(node, "function_value_parameters", "parameter")
        param_names = self._extract_param_names(param_node)

        param_strs = []
        for pname in param_names:
            param_strs.append(pname)

        # Return type
        ret_type = ""
        type_node = self._find_child_by_type(node, "user_type")
        if type_node:
            ret_type = self._text(type_node)

        signature = f"{ret_type} {name}({', '.join(param_strs)})" if ret_type else f"{name}({', '.join(param_strs)})"

        pos = add_node({
            "label": NodeLabel.FUNCTION.value,
            "name": name,
            "lineno": lineno,
            "end_lineno": end_lineno,
            "language": self.language,
            "attrs": {
                "fullname": fullname,
                "type": func_type,
                "signature": signature,
                "file_path": file_path,
                "raw_type": "function_declaration",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Push context
        ctx_stack.append((pos, NodeLabel.FUNCTION.value))

        outer_writes, add_node.writes = add_node.writes, {}
        # Parameters
        defaults = {}
        params = []
        if len(ctx_stack) == 2:
            add_node.functions.setdefault(name, []).append((pos, param_names, defaults))
        for idx, pname in enumerate(param_names):
            p_pos = add_node({
                "label": NodeLabel.PARAMETER.value,
                "name": pname,
                "lineno": lineno,
                "language": self.language,
                "attrs": {
                    "type": IdentifierType.VARIABLE.value,
                    "file_path": file_path,
                },
            })
            add_edge({
                "label": EdgeLabel.OWN.value,
                "source": pos,
                "target": p_pos,
                "attrs": {"index": idx},
            })

            params.append(p_pos)
        if param_node is not None:
            slot = -1
            pending = False
            for child in param_node.children:
                if child.type == "parameter":
                    slot += 1
                    pending = False
                elif child.type == "=":
                    pending = True
                elif pending and child.is_named and not child.type.endswith("comment"):
                    pending = False
                    value = self._walk_node(child, add_node, add_edge, ctx_stack, file_path, slot)
                    if value is not None and 0 <= slot < len(params):
                        defaults[slot] = value
                        self._ast_edge(add_edge, params[slot], value, "default")

        # Body: could be block or function_body (= expr)
        block = self._find_child_by_type(node, "block")
        if block is not None:
            self._walk_block(block, add_node, add_edge, ctx_stack, file_path, 0)
        else:
            # Expression body (function_body = expr)
            func_body = self._find_child_by_type(node, "function_body")
            if func_body:
                for child in func_body.children:
                    if child.type in _SKIP_TYPES or child.type == "=":
                        continue
                    if child.type.endswith("comment"):
                        continue
                    if child.type == "block":
                        self._walk_block(child, add_node, add_edge, ctx_stack, file_path, 0)
                    else:
                        ret = add_node({"label": NodeLabel.RETURN.value, "name": "return",
                                        "language": self.language, "lineno": self._lineno(child),
                                        "attrs": {"raw_type": "expression_body"}})
                        self._own_edge(add_edge, ctx_stack, ret, len(param_names))
                        val = self._walk_node(child, add_node, add_edge, ctx_stack, file_path, 0)
                        if val is not None:
                            self._ast_edge(add_edge, ret, val, "value")
                    break

        add_node.writes = outer_writes
        ctx_stack.pop()
        return pos

    def _extract_param_names(self, param_node) -> list[str]:
        """Extract parameter names from a parameter node."""
        names = []
        if param_node is None:
            return names
        for child in param_node.children:
            if child.type == "parameter":
                for sub in child.children:
                    if sub.type == "simple_identifier":
                        names.append(self._text(sub))
                        break
                    elif sub.type == "identifier":
                        names.append(self._text(sub))
                        break
        return names

    # ===================================================================
    # Secondary constructor
    # ===================================================================

    def _walk_secondary_constructor(self, node, add_node, add_edge,
                                     ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        end_lineno = self._end_lineno(node)

        param_node = self._find_child_by_type(node, "parameter")
        param_names = self._extract_param_names(param_node)
        param_strs = ", ".join(param_names)

        pos = add_node({
            "label": NodeLabel.FUNCTION.value,
            "name": "<constructor>",
            "lineno": lineno,
            "end_lineno": end_lineno,
            "language": self.language,
            "attrs": {
                "fullname": "<constructor>",
                "type": FunctionType.CONSTRUCTOR.value,
                "signature": f"constructor({param_strs})",
                "file_path": file_path,
                "raw_type": "secondary_constructor",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        ctx_stack.append((pos, NodeLabel.FUNCTION.value))

        outer_writes, add_node.writes = add_node.writes, {}
        # Parameters
        for idx, pname in enumerate(param_names):
            p_pos = add_node({
                "label": NodeLabel.PARAMETER.value,
                "name": pname,
                "lineno": lineno,
                "language": self.language,
                "attrs": {
                    "type": IdentifierType.VARIABLE.value,
                    "file_path": file_path,
                },
            })
            add_edge({
                "label": EdgeLabel.OWN.value,
                "source": pos,
                "target": p_pos,
                "attrs": {"index": idx},
            })

        # Body
        block = self._find_child_by_type(node, "block")
        if block:
            self._walk_block(block, add_node, add_edge, ctx_stack, file_path, 0)

        add_node.writes = outer_writes
        ctx_stack.pop()
        return pos

    # ===================================================================
    # Lambda / Anonymous function
    # ===================================================================

    def _walk_lambda(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        pos = add_node({
            "label": NodeLabel.FUNCTION.value,
            "name": "<lambda>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "fullname": "<lambda>",
                "type": FunctionType.LAMBDA.value,
                "raw_type": node.type,
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk lambda body
        for child in node.children:
            if self._is_skip(child):
                continue
            outer_writes, add_node.writes = add_node.writes, {}
            ctx_stack.append((pos, NodeLabel.FUNCTION.value))
            self._walk_node(child, add_node, add_edge, ctx_stack,
                            file_path, 0)
            add_node.writes = outer_writes
            ctx_stack.pop()
            break  # Only walk first non-skip child as body

        return pos

    # ===================================================================
    # Branch: If expression
    # ===================================================================

    def _walk_if(self, node, add_node, add_edge,
                 ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        cond = node.child_by_field_name("condition")
        pos = add_node({
            "label": NodeLabel.BRANCH.value, "name": "if", "lineno": lineno,
            "language": self.language,
            "attrs": {"type": BranchType.IF.value, "raw_type": "IfExpression"},
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)
        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        if cond is not None:
            test = self._walk_node(cond, add_node, add_edge, ctx_stack, file_path, 0)
            if test is not None:
                self._ast_edge(add_edge, pos, test, "condition")
        role = "iftrue"
        start = add_node.writes.copy()
        paths = []
        for child in node.children:
            if child.type == "else":
                role = "iffalse"
            elif child.is_named and child != cond and not child.type.endswith("comment"):
                add_node.writes = start.copy()
                if self._arm(child, pos, role, add_node, add_edge, ctx_stack, file_path):
                    paths.append((0 if role == "iftrue" else 1, add_node.writes))
        if role == "iftrue":
            paths.append((1, start))
        self._merge_writes(pos, start, paths, add_node, add_edge)
        ctx_stack.pop()
        return pos

    def _merge_writes(self, branch, start, paths, add_node, add_edge):
        """出口编号对应 if 的真假或 when 的段序。相同写点只建一条数据边。"""
        add_node.writes = {}
        for name, initial in start.items():
            incoming = [(index, state.get(name, initial)) for index, state in paths]
            sources = dict.fromkeys(source for _, source in incoming)
            if not sources:
                continue
            if len(sources) == 1:
                add_node.writes[name] = next(iter(sources))
                continue
            merge = add_node({
                "label": NodeLabel.OPERATOR.value, "name": "phi",
                "lineno": add_node.nodes[branch]["lineno"], "language": self.language,
                "attrs": {"type": "update_merge"},
            })
            self._ast_edge(add_edge, merge, branch, "selector")
            for index, source in incoming:
                self._ast_edge(add_edge, merge, source, "incoming", {"index": index})
            for source in sources:
                add_edge({"label": "dfg", "source": source, "target": merge,
                          "attrs": {"type": "forward_slice"}})
            add_node.writes[name] = merge

    def _arm(self, node, owner, role, add_node, add_edge, ctx_stack, file_path):
        # 显式返回终止当前路径，普通块只交付末项。
        items = node.named_children if node.type == "block" else [node]
        value = None
        shadowed = {}
        reachable = True
        for i, item in enumerate(items):
            if item.type.endswith("comment"):
                continue
            if item.type == "property_declaration":
                value = self._walk_property(item, add_node, add_edge, ctx_stack,
                                            file_path, i, shadowed=shadowed)
            else:
                value = self._walk_node(item, add_node, add_edge, ctx_stack, file_path, i)
            if item.type in ("return_expression", "throw_expression"):
                reachable = False
                break
        add_node.writes.update(shadowed)
        if value is not None:
            self._ast_edge(add_edge, owner, value, role)
        return reachable

    def _walk_when(self, node, add_node, add_edge,
                   ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        subject = self._find_child_by_type(node, "when_subject")
        pos = add_node({
            "label": NodeLabel.BRANCH.value, "name": "when", "lineno": lineno,
            "language": self.language,
            "attrs": {"type": BranchType.SWITCH.value, "raw_type": "WhenExpression"},
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)
        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        if subject is not None:
            self._arm(subject, pos, "condition", add_node, add_edge, ctx_stack, file_path)
        start = add_node.writes.copy()
        paths = []
        entries = self._find_children_by_type(node, "when_entry")
        for i, entry in enumerate(entries):
            hit = self._walk_when_entry(entry, add_node, add_edge, ctx_stack, file_path, i, pos)
            if hit is not None:
                paths.append((i, hit))
        if not any(c.type == "else" for entry in entries for c in entry.children):
            paths.append((len(entries), add_node.writes))
        self._merge_writes(pos, start, paths, add_node, add_edge)
        ctx_stack.pop()
        return pos

    def _walk_when_entry(self, node, add_node, add_edge, ctx_stack, file_path, idx, parent_pos):
        """返回命中且可达的段尾状态。未命中路径保留所有已测条件的写入。"""
        default = any(c.type == "else" for c in node.children)
        entry = add_node({
            "label": NodeLabel.BRANCH.value, "name": "else" if default else "case",
            "lineno": self._lineno(node), "language": self.language,
            "attrs": {"type": BranchType.DEFAULT.value if default else BranchType.CASE.value,
                      "raw_type": "WhenEntry"},
        })
        self._ast_edge(add_edge, parent_pos, entry, "entry", {"index": idx})
        ctx_stack.append((entry, NodeLabel.BRANCH.value))
        start = add_node.writes.copy()
        matches = []
        hit = None
        result = False
        index = 0
        for child in node.children:
            if child.type == "->":
                result = True
            elif child.is_named and not child.type.endswith("comment"):
                if result:
                    # 命中任一标签即进入公共体，不再执行后续测试。
                    missed = add_node.writes
                    if len(matches) > 1:
                        self._merge_writes(entry, start, matches, add_node, add_edge)
                    else:
                        add_node.writes = missed.copy()
                    if self._arm(child, entry, "value", add_node, add_edge, ctx_stack, file_path):
                        hit = add_node.writes
                    add_node.writes = missed
                    break
                label = self._walk_node(child, add_node, add_edge, ctx_stack, file_path, index)
                if label is not None:
                    self._ast_edge(add_edge, entry, label, "condition", {"index": index})
                matches.append((index, add_node.writes.copy()))
                index += 1
        ctx_stack.pop()
        return hit

    def _walk_for(self, node, add_node, add_edge,
                  ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        # Kotlin for: for (x in iterable) { body }
        iterable = None
        iter_text = "<for>"
        for child in node.children:
            if child.type in ("for", "block", "(", ")"):
                continue
            if child.type in ("variable_declaration", "identifier", "_"):
                continue
            iterable = child
            break

        if iterable:
            iter_text = self._text(iterable)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": iter_text,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.FOREACH.value,
                "condition": iter_text,
                "raw_type": "ForStatement",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        if iterable is not None:
            iter_pos = self._walk_node(iterable, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if iter_pos is not None:
                self._ast_edge(add_edge, pos, iter_pos, AstRole.CONDITION.value)

        block = self._find_child_by_type(node, "block")
        if block:
            ctx_stack.append((pos, NodeLabel.BRANCH.value))
            self._walk_block(block, add_node, add_edge, ctx_stack, file_path, 0)
            ctx_stack.pop()

        return pos

    # ===================================================================
    # Branch: While / Do-While statement
    # ===================================================================

    def _walk_while(self, node, add_node, add_edge,
                    ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        cond_node = None
        cond_text = "<while>"
        for child in node.children:
            if child.type in ("while", "do", "block"):
                continue
            cond_node = child
            break

        if cond_node:
            cond_text = self._text(cond_node)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": cond_text,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.WHILE.value,
                "condition": cond_text,
                "raw_type": node.type,
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        if cond_node is not None:
            cond_pos = self._walk_node(cond_node, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if cond_pos is not None:
                self._ast_edge(add_edge, pos, cond_pos, AstRole.CONDITION.value)

        block = self._find_child_by_type(node, "block")
        if block:
            ctx_stack.append((pos, NodeLabel.BRANCH.value))
            self._walk_block(block, add_node, add_edge, ctx_stack, file_path, 0)
            ctx_stack.pop()

        return pos

    # ===================================================================
    # Branch: Try expression
    # ===================================================================

    def _walk_try(self, node, add_node, add_edge,
                 ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": "<try>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.TRY.value,
                "condition": "",
                "raw_type": "TryExpression",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        ctx_stack.append((pos, NodeLabel.BRANCH.value))

        # Try block
        try_block = self._find_child_by_type(node, "block")
        if try_block:
            self._walk_block(try_block, add_node, add_edge, ctx_stack,
                             file_path, 0)

        # Catch blocks
        for child in node.children:
            if child.type == "catch_block":
                catch_lineno = self._lineno(child)
                catch_pos = add_node({
                    "label": NodeLabel.BRANCH.value,
                    "name": "<catch>",
                    "lineno": catch_lineno,
                    "language": self.language,
                    "attrs": {
                        "type": BranchType.CATCH.value,
                        "condition": "",
                        "raw_type": "CatchBlock",
                    },
                })
                add_edge({
                    "label": EdgeLabel.AST.value,
                    "source": pos,
                    "target": catch_pos,
                    "attrs": {"role": AstRole.IFFALSE.value},
                })
                catch_block = self._find_child_by_type(child, "block")
                if catch_block:
                    ctx_stack.pop()
                    ctx_stack.append((catch_pos, NodeLabel.BRANCH.value))
                    self._walk_block(catch_block, add_node, add_edge,
                                     ctx_stack, file_path, 0)

            if child.type == "finally_block":
                finally_lineno = self._lineno(child)
                finally_pos = add_node({
                    "label": NodeLabel.BRANCH.value,
                    "name": "<finally>",
                    "lineno": finally_lineno,
                    "language": self.language,
                    "attrs": {
                        "type": BranchType.FINALLY.value,
                        "condition": "",
                        "raw_type": "FinallyBlock",
                    },
                })
                add_edge({
                    "label": EdgeLabel.AST.value,
                    "source": pos,
                    "target": finally_pos,
                    "attrs": {"role": AstRole.IFFALSE.value},
                })
                finally_block = self._find_child_by_type(child, "block")
                if finally_block:
                    ctx_stack.pop()
                    ctx_stack.append((finally_pos, NodeLabel.BRANCH.value))
                    self._walk_block(finally_block, add_node, add_edge,
                                     ctx_stack, file_path, 0)

        ctx_stack.pop()
        return pos

    # ===================================================================
    # Call expression
    # ===================================================================

    def _emit_call(self, node, callee, callee_pos, start, add_node, add_edge, ctx_stack, file_path, depth):
        lineno = self._lineno(node)
        # 以原生接收者起点截取完整调用名，保留括号及内部表达式。
        callee_name = callee.text[start - callee.start_byte:].decode("utf-8", errors="ignore")

        # Determine call type: method call when callee is a navigation/postfix
        # expression (obj.method()), otherwise direct call
        if callee is not None and callee.type in (
            "navigation_expression", "postfix_expression",
            "callable_reference", "safe_navigation_expression",
        ):
            call_type = OperatorType.METHOD_CALL.value
            cg_call_type = CgCallType.METHOD
        else:
            call_type = OperatorType.CALL.value
            cg_call_type = CgCallType.DIRECT

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": callee_name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": call_type,
                "raw_type": "call_expression",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        if callee_pos is not None:
            self._ast_edge(add_edge, pos, callee_pos, AstRole.CALLEE.value)

        # Walk arguments
        arg_list = self._find_child_by_type(node, "value_arguments")
        arguments = []
        if arg_list:
            for idx, arg in enumerate(self._find_children_by_type(arg_list, "value_argument")):
                parts = [c for c in arg.named_children if not c.type.endswith("comment")]
                named = any(c.type == "=" for c in arg.children)
                name = self._text(parts[0]) if named and parts else ""
                value = self._walk_node(parts[-1], add_node, add_edge, ctx_stack,
                                        file_path, idx) if parts else None
                attrs = None
                if value is not None:
                    attrs = {"role": "arg", "index": idx, "arg_index": idx, "arg_name": name}
                    add_edge({"label": "ast", "source": pos, "target": value, "attrs": attrs})
                arguments.append((attrs, name))
        if callee.type == "identifier" and arg_list is not None:
            add_node.calls.append((pos, arguments))

        return pos

    # ===================================================================
    # Binary expression
    # ===================================================================

    def _walk_binary(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        op_node = None
        for child in node.children:
            if child.type in ("==", "!=", ">=", "<=", ">", "<",
                              "&&", "||", "+", "-", "*", "/", "%",
                              "===","!==", "plus", "minus", "times", "div",
                              "mod", "rangeTo", "and", "or", "xor",
                              "shl", "shr", "ushr"):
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

        # Walk left and right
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
    # Prefix expression (unary)
    # ===================================================================

    def _walk_suffixes(self, node, add_node, add_edge, ctx_stack, file_path, depth):
        # 解析器把前缀挂在调用名或下标容器上。只沿后缀的首项展开，括号和实参独立处理。
        suffixes, prefixes = [], []
        while node.type in ("index_expression", "call_expression", "navigation_expression"):
            if node.type == "navigation_expression" and self._text(node.children[0]) == "import":
                break
            base, *args = [c for c in node.named_children if c.type not in _SKIP_TYPES
                           and not c.type.endswith("comment")]
            suffixes.append((node, args))
            node = base
        while node.type == "unary_expression":
            arg = node.child_by_field_name("argument")
            if arg is None or node.children[0] == arg:
                break
            prefixes.append(node)
            node = arg
        start = node.start_byte
        value = self._walk_node(node, add_node, add_edge, ctx_stack, file_path, depth)
        for access, args in reversed(suffixes):
            callee, node = node, access
            if access.type == "navigation_expression":
                for member in args:
                    selected = self._walk_node(member, add_node, add_edge, ctx_stack, file_path, depth)
                    if selected is not None:
                        value = selected
                continue
            if access.type == "call_expression":
                value = self._emit_call(access, callee, value, start, add_node, add_edge,
                                        ctx_stack, file_path, depth)
                continue
            pos = add_node({
                "label": NodeLabel.OPERATOR.value, "name": "[]",
                "lineno": self._lineno(access), "language": self.language,
                "attrs": {"type": OperatorType.BINARY_OP.value, "operator": "[]",
                          "raw_type": access.type},
            })
            self._own_edge(add_edge, ctx_stack, pos, depth)
            if value is not None:
                self._ast_edge(add_edge, pos, value, "base")
            for i, arg in enumerate(args):
                index = self._walk_node(arg, add_node, add_edge, ctx_stack, file_path, i)
                if index is not None:
                    self._ast_edge(add_edge, pos, index, "index", {"index": i})
            value = pos
        for prefix in reversed(prefixes):
            value = self._emit_unary(prefix, value, add_node, add_edge, ctx_stack, depth)
        return value

    def _walk_prefix(self, node, add_node, add_edge, ctx_stack, file_path, depth):
        arg = node.child_by_field_name("argument") or next(
            (c for c in node.named_children if c.type not in _SKIP_TYPES), None)
        operand = self._walk_node(arg, add_node, add_edge, ctx_stack, file_path, 0)
        return self._emit_unary(node, operand, add_node, add_edge, ctx_stack, depth)

    def _emit_unary(self, node, operand, add_node, add_edge, ctx_stack, depth):
        op = next((self._text(c) for c in node.children
                   if c.type in ("-", "!", "++", "--", "+", "~", "!!")), "<unary>")
        pos = add_node({
            "label": NodeLabel.OPERATOR.value, "name": op,
            "lineno": self._lineno(node), "language": self.language,
            "attrs": {"type": OperatorType.UNARY_OP.value, "operator": op,
                      "raw_type": node.type},
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)
        if operand is not None:
            self._ast_edge(add_edge, pos, operand, AstRole.OPERAND.value)
            if op in ("++", "--"):
                token = next(c for c in node.children if c.type == op)
                arg = node.child_by_field_name("argument") or node.named_children[0]
                prefix = token.start_byte < arg.start_byte
                write = add_node({
                    "label": NodeLabel.OPERATOR.value, "name": op,
                    "lineno": self._lineno(node), "language": self.language,
                    "attrs": {"type": "update_write", "operator": op},
                })
                result = write if prefix else operand
                self._ast_edge(add_edge, pos, write, "writeback")
                self._ast_edge(add_edge, pos, result, "result")
                for src, dst in ((operand, write), (result, pos)):
                    add_edge({"label": "dfg", "source": src, "target": dst,
                              "attrs": {"type": "forward_slice"}})
                add_node.nodes[pos]["attrs"]["delivery"] = "new" if prefix else "old"
                if arg.type == "identifier":
                    add_node.writes[self._text(arg)] = write
        return pos

    # ===================================================================
    # Assignment
    # ===================================================================

    def _walk_assignment(self, node, add_node, add_edge,
                         ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        left_node = None
        right_node = None
        found_op = False
        for child in node.children:
            if child.type == "=":
                found_op = True
                continue
            if not found_op and left_node is None:
                left_node = child
            elif found_op and right_node is None:
                right_node = child

        text = self._text(node)
        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": text if len(text) < 80 else "assign",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.ASSIGN.value,
                "raw_type": "assignment",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        if left_node is not None:
            if left_node.type == "identifier":
                lhs_pos = self._emit_identifier(add_node, self._text(left_node),
                                                self._lineno(left_node), IdentifierType.VARIABLE)
            else:
                lhs_pos = self._walk_node(left_node, add_node, add_edge, ctx_stack, file_path, 0)
            if lhs_pos is not None:
                self._ast_edge(add_edge, pos, lhs_pos, AstRole.LHS.value)

        if right_node is not None:
            rhs_pos = self._walk_node(right_node, add_node, add_edge,
                                       ctx_stack, file_path, 0)
            if rhs_pos is not None:
                self._ast_edge(add_edge, pos, rhs_pos, AstRole.RHS.value)

        if left_node is not None and left_node.type == "identifier":
            if lhs_pos is not None and self._text(left_node) in add_node.writes:
                add_node.writes[self._text(left_node)] = lhs_pos
        return pos

    # ===================================================================
    # Throw expression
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
                "raw_type": "throw_expression",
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
            break

        return pos

    # ===================================================================
    # Return expression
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
                "raw_type": "return_expression",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk return value expression
        for child in node.children:
            if child.type == "return":
                continue
            ret_pos = self._walk_node(child, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if ret_pos is not None:
                self._ast_edge(add_edge, pos, ret_pos, AstRole.VALUE.value)
            break

        return pos

    # ===================================================================
    # Break / Continue
    # ===================================================================

    def _walk_control(self, node, add_node, add_edge,
                      ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        ctrl_type = OperatorType.BREAK.value if node.type == "break_expression" else OperatorType.CONTINUE.value
        name = "break" if node.type == "break_expression" else "continue"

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
        return pos

    # ===================================================================
    # Property declaration
    # ===================================================================

    def _walk_property(self, node, add_node, add_edge,
                       ctx_stack, file_path, depth, *, shadowed=None) -> int:
        lineno = self._lineno(node)

        # Kotlin property: val/var name: Type = expr
        # Name might be in variable_declaration > identifier
        name = ""
        var_decl = self._find_child_by_type(node, "variable_declaration")
        if var_decl:
            name_node = self._find_child_by_type(var_decl, "identifier")
            name = self._text(name_node) if name_node else "<property>"
        else:
            name_node = self._find_child_by_type(node, "identifier")
            name = self._text(name_node) if name_node else "<property>"

        pos = add_node({
            "label": NodeLabel.IDENTIFIER.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": IdentifierType.PROPERTY.value,
                "raw_type": "property_declaration",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk initializer expression — create assignment operator for DFG
        found_init = False
        for child in node.children:
            if child.type in _SKIP_TYPES:
                continue
            if child.type in ("val", "var", ":", "=", "type_identifier",
                              "variable_declaration"):
                continue
            init_pos = self._walk_node(child, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if init_pos is not None:
                eq_pos = add_node({
                    "label": NodeLabel.OPERATOR.value,
                    "name": "=",
                    "lineno": lineno,
                    "language": self.language,
                    "attrs": {
                        "type": OperatorType.ASSIGN.value,
                        "raw_type": "property_declaration",
                    },
                })
                self._own_edge(add_edge, ctx_stack, eq_pos, depth + 1)
                self._ast_edge(add_edge, eq_pos, pos, AstRole.LHS.value)
                self._ast_edge(add_edge, eq_pos, init_pos, AstRole.RHS.value)
                found_init = True
            break

        if var_decl and name_node and any(label == NodeLabel.FUNCTION.value for _, label in ctx_stack):
            # 初始化仍能更新同名外层变量。引入新声明前再保存它的最新写点。
            if shadowed is not None and name in add_node.writes:
                shadowed.setdefault(name, add_node.writes[name])
            add_node.writes[name] = pos
        return pos

    # ===================================================================
    # Block (walk children)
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
    # Kotlin string interpolation DFG
    # ===================================================================

    def _walk_interpolation(self, node, add_node, add_edge, str_pos,
                            ctx_stack, file_path, depth):
        """Walk ${expr} interpolation nodes and create DFG edges."""
        if not node.children:
            return
        for child in node.children:
            ctype = child.type
            if ctype in ("${", "}", "string_content"):
                continue
            expr_pos = self._walk_node(child, add_node, add_edge,
                                       ctx_stack, file_path, depth)
            if expr_pos is not None:
                add_edge({
                    "label": "dfg",
                    "source": expr_pos,
                    "target": str_pos,
                })
                if ctx_stack:
                    self._own_edge(add_edge, ctx_stack, expr_pos, depth)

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
    # Identifier
    # ===================================================================

    def _walk_identifier(self, node, add_node, file_path) -> int:
        name = self._text(node)
        lineno = self._lineno(node)
        pos = self._emit_identifier(add_node, name, lineno, IdentifierType.VARIABLE)
        if name in add_node.writes and node.parent.type != "navigation_expression":
            add_node.nodes[pos]["attrs"]["updated_read"] = True
            add_node.edges.append({"label": "dfg", "source": add_node.writes[name],
                                   "target": pos, "attrs": {"type": "same"}})
        return pos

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
