"""C++ AST Normalizer — maps tree-sitter C++ AST to UnifiedNode / UnifiedEdge.

Converts C++ source parsed by ``tree-sitter-cpp`` (via ``tree_sitter.Parser``)
into the unified intermediate representation used by the AST graph engine.

Extends C Normalizer with C++-specific constructs:
  - class_specifier (with constructors, destructors, virtual methods)
  - template_declaration / template_parameter_list
  - namespace_definition
  - lambda_expression
  - range_based_for, try/catch
  - new/delete, throw, nullptr

tree-sitter C++ node model (same as C):
  - ``node.type`` -> str
  - ``node.text`` -> bytes
  - ``node.children`` -> list of child nodes
  - ``node.start_point`` -> (row, col), row is 0-indexed
"""

from __future__ import annotations

import hashlib
import os
from typing import Any

from core.graph.c import declarator_name, visible_bindings
from ..c.normalizer import Normalizer as CNormalizer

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
    FrgType,
)

__all__ = ["Normalizer"]

# ---------------------------------------------------------------------------
# tree-sitter C node type classification
# ---------------------------------------------------------------------------

_SKIP_TYPES = frozenset({
    "(", ")", "{", "}", "[", "]", ";", ":", ",", ".",
    "==", "!=", ">=", "<=", ">", "<", "&&", "||",
    "+", "-", "*", "/", "%", "=", "!", "~",
    "->", "?", ":", "::",
    "...", "#", "<", ">",
    "if", "else", "for", "while", "do", "switch", "case", "default",
    "break", "continue", "return", "goto",
    "typedef", "struct", "union", "enum",
    "const", "volatile", "static", "extern", "inline",
    "void", "char", "short", "int", "long", "float", "double",
    "signed", "unsigned", "auto", "register",
    "NULL",  # C NULL is a child of null node
    "\"", "\n",
})

_LITERAL_TYPES = frozenset({
    "number_literal", "string_literal",
    "char_literal", "true", "false",
})

_IDENTIFIER_TYPES = frozenset({
    "identifier", "type_identifier", "field_identifier",
})

# ---------------------------------------------------------------------------
# Normalizer
# ---------------------------------------------------------------------------

class Normalizer:
    """Converts tree-sitter C AST output into UnifiedNode / UnifiedEdge lists.

    Usage::

        from tree_sitter import Language, Parser
        import tree_sitter_c as tsc

        lang = Language(tsc.language())
        parser = Parser(lang)
        ts_tree = parser.parse(source.encode())

        norm = Normalizer()
        file_node, nodes, edges = norm.normalize(
            ast_nodes=ts_tree,
            file_path="/path/to/main.c",
            source_content=source,
        )
    """

    language = "cpp"

    def normalize(
        self,
        ast_nodes: Any,
        file_path: str,
        source_content: str | None = None,
    ) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
        content_hash = ""
        if source_content:
            content_hash = hashlib.md5(
                (source_content.encode("utf-8", errors="ignore") if isinstance(source_content, str) else source_content)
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

        file_pos = _add_node(file_node)
        ctx_stack: list[tuple[int, str]] = [(file_pos, NodeLabel.FILE.value)]

        root = getattr(ast_nodes, "root_node", ast_nodes)
        _add_node.macros, _add_node.type_refs, _add_node.ordinary = visible_bindings(root)
        _add_node.functions = {}
        _add_node.block_functions = {}
        _add_node.grouped_names = {}
        _add_node.capture_sources = {}
        _add_node.local_closures = {}
        _add_node.lambda_slots = {}
        _add_node.namespace = ()
        _add_node.nodes = nodes
        _add_node.aliases = {}
        _add_node.definitions = {}
        _add_node.identifiers = {}
        if root is not None:
            for idx, child in enumerate(root.children):
                if child.type in _SKIP_TYPES:
                    continue
                self._walk_node(child, _add_node, _add_edge, ctx_stack,
                               file_path, idx)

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
        if node is None:
            return None
        for c in node.children:
            if c.type in types:
                return c
        return None

    def _find_children_by_type(self, node, *types):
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

        if ntype in ("preproc_def", "preproc_function_def", "preproc_call") or node in add_node.macros:
            result = self._walk_macro(node, add_node, add_edge, ctx_stack, depth)
            if result is not None:
                return result

        if ntype == "namespace_definition":
            outer = add_node.namespace
            add_node.namespace = (*outer, self._text(node.child_by_field_name("name")))
            self._walk_node(node.child_by_field_name("body"), add_node, add_edge, ctx_stack, file_path, depth)
            add_node.namespace = outer
            return None

        # ---- Include ---------------------------------------------------
        if ntype == "preproc_include":
            return self._walk_include(node, add_node, add_edge, ctx_stack,
                                       file_path, depth)

        # ---- Type definition / struct ---------------------------------
        if ntype == "type_definition":
            return self._walk_type_def(node, add_node, add_edge, ctx_stack,
                                        file_path, depth)

        # ---- Struct/union/enum specifier (standalone) -------------------
        if ntype == "class_specifier":
            return self._walk_class(node, add_node, add_edge, ctx_stack,
                                    file_path, depth)
        if ntype in ("struct_specifier", "union_specifier", "enum_specifier"):
            return self._walk_struct(node, add_node, add_edge, ctx_stack,
                                      file_path, depth)

        # ---- Lambda expression (C++11) ---------------------------------
        if ntype == "lambda_expression":
            return self._walk_lambda(node, add_node, add_edge, ctx_stack,
                                      file_path, depth)

        # ---- Range-based for (C++11) -----------------------------------
        if ntype == "for_range_loop":
            return self._walk_range_for(node, add_node, add_edge, ctx_stack,
                                         file_path, depth)

        # ---- Try / Catch (C++) ----------------------------------------
        if ntype == "try_statement":
            return self._walk_try(node, add_node, add_edge, ctx_stack,
                                   file_path, depth)
        if ntype == "catch_clause":
            return self._walk_catch(node, add_node, add_edge, ctx_stack,
                                     file_path, depth)

        # ---- New / Delete expression ------------------------------------
        if ntype == "new_expression":
            return self._walk_new(node, add_node, add_edge, ctx_stack,
                                   file_path, depth)
        if ntype == "delete_expression":
            return self._walk_delete(node, add_node, add_edge, ctx_stack,
                                      file_path, depth)

        # ---- Throw statement --------------------------------------------
        if ntype == "throw_statement":
            return self._walk_throw(node, add_node, add_edge, ctx_stack,
                                      file_path, depth)

        # ---- Using declaration -----------------------------------------
        if ntype == "using_declaration":
            return self._walk_using(node, add_node, add_edge, ctx_stack,
                                     file_path, depth)

        # ---- Function definition ---------------------------------------
        if ntype == "function_definition":
            return self._walk_function_def(node, add_node, add_edge, ctx_stack,
                                            file_path, depth)

        # ---- Function declaration (forward decl / typedef) -------------
        if ntype == "declaration" and self._find_child_by_type(
                node, "function_declarator"):
            return self._walk_function_decl(node, add_node, add_edge, ctx_stack,
                                             file_path, depth)

        # ---- Declaration (variable/typedef) ----------------------------
        if ntype == "declaration":
            return self._walk_declaration(node, add_node, add_edge, ctx_stack,
                                           file_path, depth)

        # ---- If statement ----------------------------------------------
        if ntype == "if_statement":
            return self._walk_if(node, add_node, add_edge, ctx_stack,
                                  file_path, depth)

        # ---- For statement ---------------------------------------------
        if ntype == "for_statement":
            return self._walk_for(node, add_node, add_edge, ctx_stack,
                                   file_path, depth)

        # ---- While / Do-while -----------------------------------------
        if ntype == "while_statement":
            return self._walk_while(node, add_node, add_edge, ctx_stack,
                                     file_path, depth)

        if ntype == "do_statement":
            return self._walk_do(node, add_node, add_edge, ctx_stack,
                                   file_path, depth)

        # ---- Switch ----------------------------------------------------
        if ntype == "switch_statement":
            return self._walk_switch(node, add_node, add_edge, ctx_stack,
                                      file_path, depth)

        # ---- Return ---------------------------------------------------
        if ntype == "return_statement":
            return self._walk_return(node, add_node, add_edge, ctx_stack,
                                      file_path, depth)

        # ---- Break / Continue / Goto ----------------------------------
        if ntype in ("break_statement", "continue_statement", "goto_statement"):
            return self._walk_control(node, add_node, add_edge, ctx_stack,
                                       file_path, depth)

        # ---- Expression statement --------------------------------------
        if ntype == "expression_statement":
            inner = self._find_child_by_type(node, "call_expression",
                                              "assignment_expression",
                                              "update_expression",
                                              "binary_expression",
                                              "unary_expression")
            name = self._grouped_declaration(inner)
            if name is not None:
                pos = self._walk_identifier(name, add_node, file_path)
                add_node.nodes[pos]["attrs"]["cpp_binding"] = "declaration"
                add_node.grouped_names[node] = name
                self._own_edge(add_edge, ctx_stack, pos, depth)
                self._initialized(pos, inner.child_by_field_name("right"), add_node, add_edge,
                                  ctx_stack, file_path)
                return pos
            if inner:
                return self._walk_node(inner, add_node, add_edge, ctx_stack,
                                        file_path, depth)
            return self._walk_children(node, add_node, add_edge, ctx_stack,
                                        file_path, depth)

        # ---- Qualified identifier (std::getenv, ns::func) ---------------
        if ntype == "qualified_identifier":
            return self._walk_qualified_id(node, add_node, add_edge, ctx_stack,
                                           file_path, depth)

        # ---- Call expression -------------------------------------------
        if ntype == "call_expression":
            return self._walk_call(node, add_node, add_edge, ctx_stack,
                                    file_path, depth)

        # ---- Assignment expression ------------------------------------
        if ntype == "assignment_expression":
            return self._walk_assignment(node, add_node, add_edge, ctx_stack,
                                          file_path, depth)

        # ---- Binary / Unary expression ---------------------------------
        if ntype == "binary_expression":
            return self._walk_binary(node, add_node, add_edge, ctx_stack,
                                      file_path, depth)

        if ntype == "unary_expression":
            return self._walk_unary(node, add_node, add_edge, ctx_stack,
                                     file_path, depth)

        if ntype == "update_expression":
            return self._walk_update(node, add_node, add_edge, ctx_stack,
                                       file_path, depth)

        # ---- Conditional expression (ternary) --------------------------
        if ntype == "conditional_expression":
            return self._walk_ternary(node, add_node, add_edge, ctx_stack,
                                       file_path, depth)

        # ---- Subscript expression (a[i]) -----------------------------
        if ntype == "subscript_expression":
            return self._walk_subscript(node, add_node, add_edge, ctx_stack,
                                         file_path, depth)

        # ---- Member access (a->b or a.b) -----------------------------
        if ntype in ("member_expression", "field_expression"):
            return self._walk_member(node, add_node, add_edge, ctx_stack,
                                      file_path, depth)

        # ---- Cast expression ------------------------------------------
        if ntype == "cast_expression":
            return self._walk_cast(node, add_node, add_edge, ctx_stack,
                                    file_path, depth)

        # ---- Sizeof ---------------------------------------------------
        if ntype == "sizeof_expression":
            return self._walk_sizeof(node, add_node, add_edge, ctx_stack,
                                      file_path, depth)

        # ---- Pointer dereference / address-of -------------------------
        if ntype == "pointer_expression":
            return self._walk_unary(node, add_node, add_edge, ctx_stack,
                                     file_path, depth)

        # ---- Compound literal -----------------------------------------
        if ntype == "compound_literal":
            return self._walk_children(node, add_node, add_edge, ctx_stack,
                                        file_path, depth)

        # ---- Compound statement ----------------------------------------
        if ntype == "compound_statement":
            return self._walk_children(node, add_node, add_edge, ctx_stack,
                                        file_path, depth)

        # ---- Null (NULL constant) --------------------------------------
        if ntype == "null":
            return self._emit_const(add_node, "NULL",
                                    self._lineno(node), ConstType.NULL)

        # ---- Literals -------------------------------------------------
        if ntype in _LITERAL_TYPES:
            return self._walk_literal(node, add_node, file_path)

        # ---- Identifiers ----------------------------------------------
        if ntype in _IDENTIFIER_TYPES:
            return self._walk_identifier(node, add_node, file_path)

        # ---- Parenthesized expression ----------------------------------
        if ntype == "parenthesized_expression":
            inner = self._find_child_by_type(node, *[t for t in (
                "binary_expression", "unary_expression", "call_expression",
                "assignment_expression", "conditional_expression",
                "cast_expression", "identifier", "member_expression")])
            if inner:
                return self._walk_node(inner, add_node, add_edge, ctx_stack,
                                        file_path, depth)

        # ---- Fallback -------------------------------------------------
        return self._walk_children(node, add_node, add_edge, ctx_stack,
                                    file_path, depth)

    # ===================================================================
    # Include (#include)
    # ===================================================================

    _walk_macro = CNormalizer._walk_macro

    def _walk_include(self, node, add_node, add_edge,
                      ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        # tree-sitter C: preproc_include > system_lib_string | string_literal
        sys_str = self._find_child_by_type(node, "system_lib_string")
        lit_str = self._find_child_by_type(node, "string_literal")

        if sys_str:
            path = self._text(sys_str).strip("<>").strip('"')
        elif lit_str:
            path = self._text(lit_str).strip('"')
        else:
            path = ""

        import_name = path or "<include>"
        pos = add_node({
            "label": NodeLabel.IMPORT.value,
            "name": import_name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": ImportType.INCLUDE.value,
                "source": path,
                "raw_type": "PreprocInclude",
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
                "attrs": {"type": FrgType.INCLUDE.value},
            })

        return pos

    # ===================================================================
    # Type Definition (typedef)
    # ===================================================================

    _walk_type_def = CNormalizer._walk_type_def

    # ===================================================================
    # Struct specifier (standalone, not in typedef)
    # ===================================================================

    def _walk_struct(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        type_id = self._find_child_by_type(node, "type_identifier")
        name = self._text(type_id) if type_id else "<anonymous_struct>"

        cls_type = ClassType.STRUCT.value
        pos = add_node({
            "label": NodeLabel.CLASS.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "fullname": name,
                "type": cls_type,
                "raw_type": node.type,
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        fields = self._find_children_by_type(node, "field_declaration")
        for f_idx, field in enumerate(fields):
            fname = self._find_child_by_type(field, "field_identifier",
                                              "identifier")
            if fname:
                f_pos = add_node({
                    "label": NodeLabel.IDENTIFIER.value,
                    "name": self._text(fname),
                    "lineno": self._lineno(field),
                    "language": self.language,
                    "attrs": {
                        "type": IdentifierType.FIELD.value,
                        "raw_type": "FieldDeclaration",
                    },
                })
                add_edge({
                    "label": EdgeLabel.OWN.value,
                    "source": pos,
                    "target": f_pos,
                    "attrs": {"index": f_idx},
                })

        return pos

    # ===================================================================
    # Function definition
    # ===================================================================

    def _walk_function_def(self, node, add_node, add_edge,
                           ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        end_lineno = self._end_lineno(node)

        # function_definition: type function_declarator compound_statement
        func_decl = self._find_child_by_type(node, "function_declarator")
        if not func_decl:
            # 嵌套在 pointer_declarator 中（如 char *func()）
            ptr_decl = self._find_child_by_type(node, "pointer_declarator")
            if ptr_decl:
                func_decl = self._find_child_by_type(ptr_decl, "function_declarator")
        body = self._find_child_by_type(node, "compound_statement")

        # Name
        name = "<func>"
        if func_decl:
            name_node = self._find_child_by_type(func_decl, "identifier",
                                                    "field_identifier",
                                                    "destructor_name",
                                                    "operator_name")
            name = self._text(name_node) if name_node else "<func>"

        # Return type: first child before function_declarator
        ret_type = ""
        for child in node.children:
            if child == func_decl:
                break
            if child.type in ("primitive_type", "type_identifier"):
                ret_type = self._text(child)
                break

        # Parameters
        params = []
        if func_decl:
            param_list = self._find_child_by_type(func_decl, "parameter_list")
            if param_list:
                params = self._find_children_by_type(param_list,
                                                      "parameter_declaration", "optional_parameter_declaration")

        from ..c_declarator import parameter_shape

        params = [parameter_shape(p, self._text) for p in params]
        param_strs = [f"{kind} {name or '?'}".strip() for _, name, kind in params]

        signature = (f"{ret_type} {name}({', '.join(param_strs)})"
                     if ret_type else f"{name}({', '.join(param_strs)})")

        # Determine function type based on context and name
        func_type = FunctionType.FUNCTION.value
        if func_decl:
            has_destructor = self._find_child_by_type(func_decl, "destructor_name")
            if has_destructor:
                func_type = FunctionType.DESTRUCTOR.value
            elif ctx_stack:
                parent_pos, parent_label = ctx_stack[-1]
                if parent_label == NodeLabel.CLASS.value:
                    if ret_type == "" or ret_type == name.lstrip("~"):
                        # No return type → constructor
                        func_type = FunctionType.CONSTRUCTOR.value
                    else:
                        func_type = FunctionType.METHOD.value

        pos = add_node({
            "label": NodeLabel.FUNCTION.value,
            "name": name,
            "lineno": lineno,
            "end_lineno": end_lineno,
            "language": self.language,
            "attrs": {
                "fullname": "::".join((*add_node.namespace, name)),
                "type": func_type,
                "signature": signature,
                "file_path": file_path,
                "raw_type": "FunctionDefinition",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Push context
        ctx_stack.append((pos, NodeLabel.FUNCTION.value))

        # Parameters
        self._register(node, name, pos, params, add_node, add_edge, ctx_stack, file_path)

        # Body
        if body is not None:
            body_offset = len(params)
            for child_idx, child in enumerate(body.children):
                if child.type in _SKIP_TYPES:
                    continue
                self._walk_node(child, add_node, add_edge, ctx_stack,
                               file_path, body_offset + child_idx)

        ctx_stack.pop()
        return pos

    # ===================================================================
    # Function declaration (forward decl)
    # ===================================================================

    def _walk_function_decl(self, node, add_node, add_edge,
                            ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        func_decl = self._find_child_by_type(node, "function_declarator")
        if not func_decl:
            # 嵌套在 pointer_declarator 中（如 char *func();）
            ptr_decl = self._find_child_by_type(node, "pointer_declarator")
            if ptr_decl:
                func_decl = self._find_child_by_type(ptr_decl, "function_declarator")
        name = "<func>"
        if func_decl:
            name_node = self._find_child_by_type(func_decl, "identifier")
            name = self._text(name_node) if name_node else "<func>"

        ret_type = ""
        for child in node.children:
            if child.type in ("primitive_type", "type_identifier"):
                ret_type = self._text(child)
                break

        pos = add_node({
            "label": NodeLabel.FUNCTION.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "fullname": name,
                "type": FunctionType.FUNCTION.value,
                "signature": f"{ret_type} {name}(...)" if ret_type else f"{name}(...)",
                "file_path": file_path,
                "raw_type": "FunctionDeclaration",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)
        from ..c_declarator import parameter_shape
        args = func_decl.child_by_field_name("parameters") if func_decl else None
        params = [parameter_shape(p, self._text) for p in args.named_children
                  if p.type in ("parameter_declaration", "optional_parameter_declaration")] if args else []
        ctx_stack.append((pos, NodeLabel.FUNCTION.value))
        self._register(node, name, pos, params, add_node, add_edge, ctx_stack, file_path)
        ctx_stack.pop()
        return pos

    # ===================================================================
    # Variable declaration
    # ===================================================================

    @staticmethod
    def _unparen(expr):
        while expr is not None and expr.type == "parenthesized_expression":
            parts = [x for x in expr.named_children if x.type != "comment"]
            if len(parts) != 1:
                break
            expr = parts[0]
        return expr

    def _grouped_declaration(self, expr):
        # 仅处理独立语句中被解析为原生类型调用的单名声明。
        if expr is None or expr.type != "assignment_expression":
            return None
        left = expr.child_by_field_name("left")
        op = expr.child_by_field_name("operator")
        if not left or left.type != "call_expression" or not op or op.type != "=":
            return None
        kind = left.child_by_field_name("function")
        args = left.child_by_field_name("arguments")
        if not kind or kind.type != "primitive_type" or not args:
            return None
        names = [x for x in args.named_children if x.type != "comment"]
        if len(names) == 1:
            name = self._unparen(names[0])
            if name.type == "identifier":
                return name

    def _initialized(self, ident, expr, add_node, add_edge, ctx_stack, file_path):
        value = self._unparen(expr)
        val_pos = self._walk_node(value, add_node, add_edge, ctx_stack, file_path, 0)
        if val_pos is not None:
            if value.type == "lambda_expression":
                add_node.local_closures[ident] = val_pos
            add_edge({"label": "dfg", "source": val_pos, "target": ident,
                      "attrs": {"type": "forward_slice"}})
            self._ast_edge(add_edge, ident, val_pos, AstRole.VALUE.value)

    def _walk_declaration(self, node, add_node, add_edge,
                          ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        # declaration: type init_declarator [, init_declarator ...] ;
        # init_declarator: identifier [= expr]
        declarators = self._find_children_by_type(node, "init_declarator",
                                                    "pointer_declarator")
        init_decls = self._find_children_by_type(node, "init_declarator")

        if not init_decls:
            # Might be just: type identifier ;
            idents = self._find_children_by_type(node, "identifier",
                                                  "array_declarator")
            type_node = self._find_child_by_type(node, "primitive_type",
                                                    "type_identifier")
            last_pos = None
            for id_node in idents:
                id_pos = self._walk_identifier(id_node, add_node, file_path)
                if id_pos is not None:
                    add_node.nodes[id_pos]["attrs"]["cpp_binding"] = "declaration"
                    self._own_edge(add_edge, ctx_stack, id_pos, depth)
                    last_pos = id_pos
            return last_pos

        last_pos = None
        for decl in init_decls:
            # init_declarator > identifier [= expr]
            name_node = self._find_child_by_type(decl, "identifier")
            # Might be pointer_declarator > identifier
            if not name_node:
                ptr = self._find_child_by_type(decl, "pointer_declarator",
                                                 "array_declarator")
                if ptr:
                    name_node = self._find_child_by_type(ptr, "identifier")

            if name_node:
                id_pos = self._walk_identifier(name_node, add_node, file_path)
                if id_pos is not None:
                    add_node.nodes[id_pos]["attrs"]["cpp_binding"] = "declaration"
                    self._own_edge(add_edge, ctx_stack, id_pos, depth)
                    last_pos = id_pos

            value = decl.child_by_field_name("value")
            if value is not None and name_node is not None:
                self._initialized(id_pos, value, add_node, add_edge, ctx_stack, file_path)

        return last_pos

    # ===================================================================
    # Branch: If
    # ===================================================================

    def _walk_if(self, node, add_node, add_edge,
                 ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        # if_statement: if parenthesized_expression compound_statement
        #                [else_clause]
        cond_node = self._find_child_by_type(node, "parenthesized_expression")
        then_block = self._find_child_by_type(node, "compound_statement")

        cond_text = ""
        if cond_node:
            # Get inner expression
            inner = self._find_child_by_type(
                cond_node, "binary_expression", "unary_expression",
                "call_expression", "identifier", "member_expression")
            if inner:
                cond_text = self._text(inner)
            else:
                cond_text = self._text(cond_node)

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

        # Walk condition
        if cond_node is not None:
            cond_pos = self._walk_node(cond_node, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if cond_pos is not None:
                self._ast_edge(add_edge, pos, cond_pos, AstRole.CONDITION.value)

        # then block
        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        if then_block:
            for idx, child in enumerate(then_block.children):
                if child.type in _SKIP_TYPES:
                    continue
                self._walk_node(child, add_node, add_edge, ctx_stack,
                               file_path, idx)

        # else
        else_clause = self._find_child_by_type(node, "else_clause")
        if else_clause:
            elif_if = self._find_child_by_type(else_clause, "if_statement")
            if elif_if:
                self._walk_if(elif_if, add_node, add_edge, ctx_stack,
                              file_path, depth + 1)
            else:
                else_block = self._find_child_by_type(else_clause,
                                                        "compound_statement")
                if else_block:
                    else_pos = add_node({
                        "label": NodeLabel.BRANCH.value,
                        "name": "<else>",
                        "lineno": self._lineno(else_clause),
                        "language": self.language,
                        "attrs": {
                            "type": BranchType.ELSE.value,
                            "condition": "",
                            "raw_type": "Else",
                        },
                    })
                    add_edge({
                        "label": EdgeLabel.AST.value,
                        "source": pos,
                        "target": else_pos,
                        "attrs": {"role": AstRole.IFFALSE.value},
                    })
                    ctx_stack.pop()
                    ctx_stack.append((else_pos, NodeLabel.BRANCH.value))
                    for idx, child in enumerate(else_block.children):
                        if child.type in _SKIP_TYPES:
                            continue
                        self._walk_node(child, add_node, add_edge,
                                       ctx_stack, file_path, idx)

        ctx_stack.pop()
        return pos

    # ===================================================================
    # Branch: For
    # ===================================================================

    def _walk_for(self, node, add_node, add_edge,
                  ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        # C for: for (init; cond; update) body
        cond_text = "<for>"
        cond_node = self._find_child_by_type(
            node, "binary_expression", "unary_expression",
            "identifier", "call_expression")
        if cond_node:
            cond_text = self._text(cond_node)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": cond_text,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.FOR.value,
                "condition": cond_text,
                "raw_type": "ForStatement",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk init, condition, update (skip parenthesized_expression wrapper)
        paren = self._find_child_by_type(node, "parenthesized_expression")
        if paren:
            # Walk children inside parens
            for child in paren.children:
                if child.type in _SKIP_TYPES:
                    continue
                child_pos = self._walk_node(child, add_node, add_edge,
                                              ctx_stack, file_path, 0)
                if child_pos is not None:
                    self._ast_edge(add_edge, pos, child_pos,
                                   AstRole.CONDITION.value)
        else:
            # Walk non-body children
            body = self._find_child_by_type(node, "compound_statement")
            for child in node.children:
                if child == body or child.type in _SKIP_TYPES:
                    continue
                child_pos = self._walk_node(child, add_node, add_edge,
                                              ctx_stack, file_path, 0)
                if child_pos is not None:
                    self._ast_edge(add_edge, pos, child_pos,
                                   AstRole.CONDITION.value)

        # Body
        body = self._find_child_by_type(node, "compound_statement")
        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        if body:
            for idx, child in enumerate(body.children):
                if child.type in _SKIP_TYPES:
                    continue
                self._walk_node(child, add_node, add_edge, ctx_stack,
                               file_path, idx)
        ctx_stack.pop()

        return pos

    # ===================================================================
    # Branch: While
    # ===================================================================

    def _walk_while(self, node, add_node, add_edge,
                    ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        cond_node = self._find_child_by_type(node, "parenthesized_expression")
        cond_text = ""
        if cond_node:
            inner = self._find_child_by_type(
                cond_node, "binary_expression", "unary_expression",
                "call_expression", "identifier")
            if inner:
                cond_text = self._text(inner)
            else:
                cond_text = self._text(cond_node)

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

        if cond_node:
            cond_pos = self._walk_node(cond_node, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if cond_pos is not None:
                self._ast_edge(add_edge, pos, cond_pos, AstRole.CONDITION.value)

        body = self._find_child_by_type(node, "compound_statement")
        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        if body:
            for idx, child in enumerate(body.children):
                if child.type in _SKIP_TYPES:
                    continue
                self._walk_node(child, add_node, add_edge, ctx_stack,
                               file_path, idx)
        ctx_stack.pop()

        return pos

    # ===================================================================
    # Branch: Do-while
    # ===================================================================

    def _walk_do(self, node, add_node, add_edge,
                 ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": "<do>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.WHILE.value,
                "condition": "",
                "raw_type": "DoStatement",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        body = self._find_child_by_type(node, "compound_statement")
        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        if body:
            for idx, child in enumerate(body.children):
                if child.type in _SKIP_TYPES:
                    continue
                self._walk_node(child, add_node, add_edge, ctx_stack,
                               file_path, idx)
        ctx_stack.pop()

        # While condition (after body)
        while_cond = self._find_child_by_type(node, "parenthesized_expression")
        if while_cond:
            cond_pos = self._walk_node(while_cond, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if cond_pos is not None:
                self._ast_edge(add_edge, pos, cond_pos, AstRole.CONDITION.value)

        return pos

    # ===================================================================
    # Branch: Switch
    # ===================================================================

    def _walk_switch(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        # switch_statement: switch parenthesized_expression { case_clause... }
        cond_node = self._find_child_by_type(node, "parenthesized_expression")
        subject_text = ""
        if cond_node:
            inner = self._find_child_by_type(
                cond_node, "identifier", "call_expression",
                "binary_expression", "member_expression")
            if inner:
                subject_text = self._text(inner)
            else:
                subject_text = self._text(cond_node)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": f"switch {subject_text}" if subject_text else "<switch>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.SWITCH.value,
                "condition": subject_text,
                "raw_type": "SwitchStatement",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        if cond_node:
            subj_pos = self._walk_node(cond_node, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if subj_pos is not None:
                self._ast_edge(add_edge, pos, subj_pos, AstRole.CONDITION.value)

        # case clauses
        c_idx = 0
        body = self._find_child_by_type(node, "compound_statement")
        if body:
            for child in body.children:
                if child.type == "case_statement":
                    case_text = "<case>"
                    # case: [case value :] statement*
                    case_val = self._find_child_by_type(
                        child, "number_literal", "string_literal",
                        "char_literal", "identifier", "unary_expression")
                    if case_val:
                        case_text = self._text(case_val)

                    is_default = False
                    for c in child.children:
                        if c.type == "default":
                            is_default = True
                            break

                    case_pos = add_node({
                        "label": NodeLabel.BRANCH.value,
                        "name": "<default>" if is_default else case_text,
                        "lineno": self._lineno(child),
                        "language": self.language,
                        "attrs": {
                            "type": BranchType.DEFAULT.value if is_default else BranchType.CASE.value,
                            "condition": "" if is_default else case_text,
                            "raw_type": "CaseClause",
                        },
                    })
                    add_edge({
                        "label": EdgeLabel.OWN.value,
                        "source": pos,
                        "target": case_pos,
                        "attrs": {"index": c_idx},
                    })

                    if case_val and not is_default:
                        cv_pos = self._walk_node(case_val, add_node, add_edge,
                                                   ctx_stack, file_path, 0)
                        if cv_pos is not None:
                            self._ast_edge(add_edge, case_pos, cv_pos,
                                           AstRole.CONDITION.value)

                    # Walk case body
                    ctx_stack.append((case_pos, NodeLabel.BRANCH.value))
                    for idx, stmt in enumerate(child.children):
                        if stmt.type in _SKIP_TYPES or stmt.type in (
                                "case", "default", ":", "number_literal",
                                "string_literal", "char_literal",
                                "identifier"):
                            continue
                        if stmt.type not in ("case_statement",):
                            self._walk_node(stmt, add_node, add_edge,
                                           ctx_stack, file_path, idx)
                    ctx_stack.pop()

                    c_idx += 1

                elif child.type == "labeled_statement":
                    # Might contain case inside label
                    inner_case = self._find_child_by_type(child, "case_statement")
                    if inner_case:
                        # Walk the case inside
                        pass

        return pos

    # ===================================================================
    # Return
    # ===================================================================

    def _walk_return(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        pos = add_node({
            "label": NodeLabel.RETURN.value,
            "name": "<return>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {"raw_type": "ReturnStatement"},
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Return value(s)
        for idx, child in enumerate(node.children):
            if child.type in _SKIP_TYPES:
                continue
            expr_pos = self._walk_node(child, add_node, add_edge,
                                        ctx_stack, file_path, idx)
            if expr_pos is not None:
                self._ast_edge(add_edge, pos, expr_pos, AstRole.VALUE.value)

        return pos

    # ===================================================================
    # Control: break / continue / goto
    # ===================================================================

    def _walk_control(self, node, add_node, add_edge,
                      ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        label_node = self._find_child_by_type(node, "identifier")
        label_text = self._text(label_node) if label_node else ""
        name = f"<{node.type.replace('_statement', '')}>{label_text}"

        op_type = OperatorType.BREAK.value
        if "continue" in node.type:
            op_type = OperatorType.CONTINUE.value
        elif "goto" in node.type:
            op_type = OperatorType.GOTO.value

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {"type": op_type, "raw_type": node.type},
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)
        return pos

    # ===================================================================
    # Call expression
    # ===================================================================

    def _parameters(self, params, pos, add_node, add_edge, ctx_stack, file_path):
        defaults = {}
        for idx, param in enumerate(params):
            p_pos = self._walk_parameter(param, add_node, file_path)
            if p_pos is None:
                continue
            ident = declarator_name(param[0].child_by_field_name("declarator"))
            if ident is not None:
                add_node.identifiers[ident] = p_pos
            self._own_edge(add_edge, ctx_stack, p_pos, idx)
            default = param[0].child_by_field_name("default_value")
            if default is not None:
                value = self._walk_node(default, add_node, add_edge, ctx_stack, file_path, len(params) + idx)
                if value is not None:
                    self._ast_edge(add_edge, p_pos, value, "default")
                    defaults[idx] = value
        return defaults

    def _register(self, node, name, pos, params, add_node, add_edge, ctx_stack, file_path):
        defaults = self._parameters(params, pos, add_node, add_edge, ctx_stack, file_path)
        key = (*add_node.namespace, name)
        kinds = tuple(kind for _, _, kind in params)
        if node.parent.type == "compound_statement":
            # 块声明继承同签名的函数体，但默认槽只在本块内累积。
            signatures = add_node.block_functions.setdefault((node.parent, name), {})
            target, _ = add_node.functions.get(key, {}).get(kinds, (pos, {}))
            _, prior = signatures.get(kinds, (target, {}))
            signatures[kinds] = target, {**prior, **defaults}
            return
        if node.parent.type not in ("translation_unit", "declaration_list"):
            return
        signatures = add_node.functions.setdefault(key, {})
        target, prior = signatures.get(kinds, (pos, {}))
        if node.type == "function_definition":
            target = pos
        signatures[kinds] = target, {**prior, **defaults}

    def _direct_call(self, func, count, pos, add_node, add_edge):
        if func is None or func.type not in ("identifier", "qualified_identifier"):
            return
        candidates = None
        if func.type == "identifier":
            origin, owner = self._visible_value(func, func.text, add_node)
            candidates = add_node.block_functions.get((owner, self._text(func)))
            if origin is not None:
                closure = add_node.local_closures.get(origin)
                if closure is not None:
                    ref = add_node.identifiers[func]
                    add_node.nodes[ref]["attrs"]["cpp_binding"] = "callable"
                    add_edge({"label": "dfg", "source": origin, "target": ref, "attrs": {"type": "same"}})
                    self._bind_target(pos, closure, count, add_node, add_edge)
                else:
                    add_node.nodes[pos]["attrs"]["cpp_target"] = "unresolved"
                return
        scope = add_node.namespace
        names = []
        while func is not None and func.type == "qualified_identifier":
            qualifier = func.child_by_field_name("scope")
            if qualifier is None:
                scope = ()
            else:
                names.append(self._text(qualifier))
            func = func.child_by_field_name("name")
        names.append(self._text(func))
        for depth in range(len(scope), -1, -1):
            if candidates:
                break
            candidates = add_node.functions.get((*scope[:depth], *names))
        if not candidates:
            return
        # 无类型依据时只按实参数量排除不可能的声明，歧义不交给短名回退。
        choices = [(target, defaults, len(types)) for types, (target, defaults) in candidates.items()
                   if count <= len(types) and all(i in defaults for i in range(count, len(types)))]
        if len(choices) != 1:
            add_node.nodes[pos]["attrs"]["cpp_target"] = "unresolved"
            return
        # 已解析为函数的末段名字不能再从退出块或被限定名绕过的对象取值。
        if func in add_node.identifiers:
            add_node.nodes[add_node.identifiers[func]]["attrs"]["cpp_binding"] = "function"
        target, defaults, size = choices[0]
        self._bind_target(pos, target, count, add_node, add_edge, (size, defaults))

    def _bind_target(self, pos, target, count, add_node, add_edge, slots=None):
        size, defaults = slots if slots is not None else add_node.lambda_slots[target]
        if count > size or any(i not in defaults for i in range(count, size)):
            add_node.nodes[pos]["attrs"]["cpp_target"] = "unresolved"
            return
        for i in range(count, size):
            self._ast_edge(add_edge, pos, defaults[i], "default_argument", {"arg_index": i})
        add_node.nodes[pos]["attrs"]["cpp_target"] = "direct"
        add_edge({"source": pos, "target": target, "label": "use",
                  "attrs": {"call_type": "direct", "lineno": add_node.nodes[pos]["lineno"]}})

    def _walk_call(self, node, add_node, add_edge,
                   ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        func_node = node.child_by_field_name("function")
        func_node = self._unparen(func_node)
        immediate = func_node is not None and func_node.type == "lambda_expression"
        arg_list = self._find_child_by_type(node, "argument_list")

        callee_text = "<lambda>" if immediate else self._text(func_node) if func_node else "<call>"
        callee_text = callee_text.split("(")[0].strip() if "(" in callee_text else callee_text

        if func_node and func_node.type in ("field_expression",
                                              "member_expression"):
            call_type = OperatorType.METHOD_CALL.value
        else:
            call_type = OperatorType.CALL.value

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": callee_text,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": call_type,
                "raw_type": "CallExpression",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        if func_node:
            callee_pos = self._walk_node(func_node, add_node, add_edge,
                                          ctx_stack, file_path, 0)
            if callee_pos is not None:
                self._ast_edge(add_edge, pos, callee_pos, AstRole.CALLEE.value)

        arg_idx = 0
        if arg_list:
            for child in arg_list.children:
                if child.type in _SKIP_TYPES:
                    continue
                arg_pos = self._walk_node(child, add_node, add_edge,
                                            ctx_stack, file_path, arg_idx)
                if arg_pos is not None:
                    self._ast_edge(add_edge, pos, arg_pos, AstRole.ARG.value,
                                   extra={"arg_index": arg_idx})
                arg_idx += 1

        if func_node and func_node.type in ("call_expression", "comma_expression", "conditional_expression"):
            add_node.nodes[pos]["attrs"]["cpp_target"] = "unresolved"
        elif immediate:
            self._bind_target(pos, callee_pos, arg_idx, add_node, add_edge)
        else:
            self._direct_call(func_node, arg_idx, pos, add_node, add_edge)
        return pos

    # ===================================================================
    # Assignment expression
    # ===================================================================

    def _walk_assignment(self, node, add_node, add_edge,
                         ctx_stack, file_path, depth) -> int:
        left = node.child_by_field_name("left")
        if left and left.type == "identifier":
            origin, _ = self._visible_value(left, left.text, add_node)
            add_node.local_closures.pop(origin, None)
        lineno = self._lineno(node)

        # assignment_expression: left = right
        children = [c for c in node.children if c.type not in _SKIP_TYPES]
        op_text = "="
        for c in node.children:
            if c.type in ("=", "+=", "-=", "*=", "/=", "%=",
                          "&=", "|=", "^=", "<<=", ">>="):
                op_text = self._text(c)
                break

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": op_text,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.ASSIGN.value,
                "operator": op_text,
                "raw_type": "AssignmentExpression",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        if len(children) >= 2:
            left_pos = self._walk_node(children[0], add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if left_pos is not None:
                self._ast_edge(add_edge, pos, left_pos, AstRole.LHS.value)
            right_pos = self._walk_node(children[-1], add_node, add_edge,
                                          ctx_stack, file_path, 0)
            if right_pos is not None:
                self._ast_edge(add_edge, pos, right_pos, AstRole.RHS.value)

        return pos

    # ===================================================================
    # Binary expression
    # ===================================================================

    def _walk_binary(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        children = [c for c in node.children if c.type not in _SKIP_TYPES]

        op_text = ""
        for c in node.children:
            if c.type not in ("binary_expression", "unary_expression",
                              "call_expression", "identifier",
                              "number_literal", "string_literal",
                              "char_literal", "null",
                              "member_expression", "field_expression",
                              "subscript_expression", "cast_expression",
                              "parenthesized_expression",
                              "conditional_expression",
                              "pointer_expression"):
                op_text = self._text(c)
                break

        if not op_text and len(children) >= 3:
            op_text = self._text(node.children[len(node.children) // 2])

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": op_text,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.BINARY_OP.value,
                "operator": op_text,
                "raw_type": "BinaryExpression",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        if len(children) >= 2:
            left_pos = self._walk_node(children[0], add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if left_pos is not None:
                self._ast_edge(add_edge, pos, left_pos, AstRole.LEFT.value)
            right_pos = self._walk_node(children[-1], add_node, add_edge,
                                          ctx_stack, file_path, 0)
            if right_pos is not None:
                self._ast_edge(add_edge, pos, right_pos, AstRole.RIGHT.value)

        return pos

    # ===================================================================
    # Unary expression
    # ===================================================================

    def _walk_unary(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        children = [c for c in node.children if c.type not in _SKIP_TYPES]
        op_text = "!"
        for c in node.children:
            if c.type in ("!", "-", "+", "*", "&", "~"):
                op_text = self._text(c)
                break

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": f"{op_text}<expr>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.UNARY_OP.value,
                "operator": op_text,
                "raw_type": "UnaryExpression",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        for child in children:
            child_pos = self._walk_node(child, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if child_pos is not None:
                self._ast_edge(add_edge, pos, child_pos, AstRole.VALUE.value)

        return pos

    # ===================================================================
    # Update expression (i++, i--)
    # ===================================================================

    def _walk_update(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        children = [c for c in node.children if c.type not in _SKIP_TYPES]
        name = self._text(children[0]) if children else "?"
        op_text = "++"
        for c in node.children:
            if c.type in ("++", "--"):
                op_text = self._text(c)
                break

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": f"{name}{op_text}",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.UNARY_OP.value,
                "operator": op_text,
                "raw_type": "UpdateExpression",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        if children:
            self._walk_node(children[0], add_node, add_edge, ctx_stack,
                           file_path, 0)

        return pos

    # ===================================================================
    # Ternary expression (cond ? then : else)
    # ===================================================================

    def _walk_ternary(self, node, add_node, add_edge,
                      ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        children = [c for c in node.children if c.type not in _SKIP_TYPES]

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": "<ternary>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.TERNARY.value,
                "condition": "",
                "raw_type": "ConditionalExpression",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        if len(children) >= 3:
            cond_pos = self._walk_node(children[0], add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if cond_pos is not None:
                self._ast_edge(add_edge, pos, cond_pos, AstRole.CONDITION.value)
            then_pos = self._walk_node(children[1], add_node, add_edge,
                                         ctx_stack, file_path, 0)
            if then_pos is not None:
                self._ast_edge(add_edge, pos, then_pos, AstRole.IFTRUE.value)
            else_pos = self._walk_node(children[2], add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if else_pos is not None:
                self._ast_edge(add_edge, pos, else_pos, AstRole.IFFALSE.value)

        return pos

    # ===================================================================
    # Subscript expression (a[i])
    # ===================================================================

    def _walk_subscript(self, node, add_node, add_edge,
                        ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        children = [c for c in node.children if c.type not in _SKIP_TYPES]
        name = self._text(children[0]) if children else "<index>"

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": f"{name}[...]",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.BINARY_OP.value,
                "raw_type": "SubscriptExpression",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        if len(children) >= 2:
            obj_pos = self._walk_node(children[0], add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if obj_pos is not None:
                self._ast_edge(add_edge, pos, obj_pos, AstRole.LEFT.value)
            idx_pos = self._walk_node(children[1], add_node, add_edge,
                                       ctx_stack, file_path, 0)
            if idx_pos is not None:
                self._ast_edge(add_edge, pos, idx_pos, AstRole.RIGHT.value)

        return pos

    # ===================================================================
    # Member access (a.b / a->b)
    # ===================================================================

    def _walk_member(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        # field_expression: expression . identifier
        # member_expression: expression -> identifier
        children = [c for c in node.children if c.type not in _SKIP_TYPES]
        obj_text = self._text(children[0]) if children else ""
        field_text = self._text(children[-1]) if len(children) >= 2 else ""

        op = "." if "->" not in self._text(node) else "->"
        full_name = f"{obj_text}{op}{field_text}" if obj_text and field_text else field_text

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": full_name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.METHOD_CALL.value,
                "raw_type": "MemberExpression",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        if len(children) >= 2:
            obj_pos = self._walk_node(children[0], add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if obj_pos is not None:
                add_edge({
                    "label": EdgeLabel.MEMBER.value,
                    "source": obj_pos,
                    "target": pos,
                    "attrs": {"access_type": MemberAccessType.PROPERTY.value},
                })

            field_pos = add_node({
                "label": NodeLabel.IDENTIFIER.value,
                "name": field_text,
                "lineno": self._lineno(children[-1]),
                "language": self.language,
                "attrs": {
                    "type": IdentifierType.FIELD.value,
                    "raw_type": "FieldIdentifier",
                },
            })
            self._ast_edge(add_edge, pos, field_pos, AstRole.RIGHT.value)

        return pos

    # ===================================================================
    # Cast expression
    # ===================================================================

    _walk_cast = CNormalizer._walk_cast

    # ===================================================================
    # Sizeof expression
    # ===================================================================

    def _walk_sizeof(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": "sizeof",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.UNARY_OP.value,
                "raw_type": "SizeofExpression",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        children = [c for c in node.children
                    if c.type not in _SKIP_TYPES]
        for child in children:
            child_pos = self._walk_node(child, add_node, add_edge,
                                          ctx_stack, file_path, 0)
            if child_pos is not None:
                self._ast_edge(add_edge, pos, child_pos, AstRole.ARG.value)

        return pos

    # ===================================================================
    # Parameter
    # ===================================================================

    def _walk_parameter(self, param_node, add_node, file_path) -> int | None:
        declaration, name, c_type = param_node
        lineno = self._lineno(declaration)

        pos = add_node({
            "label": NodeLabel.PARAMETER.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": IdentifierType.VARIABLE.value,
                "c_type": c_type,
                "file_path": file_path,
            },
        })
        return pos

    # ===================================================================
    # Identifier
    # ===================================================================

    def _walk_identifier(self, node, add_node, file_path) -> int:
        name = self._text(node)
        lineno = self._lineno(node)

        id_type = IdentifierType.VARIABLE.value
        if node.type == "type_identifier":
            id_type = IdentifierType.STATIC.value
        elif node.type == "field_identifier":
            id_type = IdentifierType.FIELD.value

        pos = add_node({
            "label": NodeLabel.IDENTIFIER.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": id_type,
                "raw_type": node.type,
            },
        })
        add_node.identifiers[node] = pos
        return pos

    # ===================================================================
    # Literal
    # ===================================================================

    def _walk_literal(self, node, add_node, file_path) -> int:
        name = self._text(node)
        lineno = self._lineno(node)

        ntype = node.type
        if ntype == "number_literal":
            const_type = ConstType.NUMBER
        elif ntype == "string_literal":
            const_type = ConstType.STRING
        elif ntype == "char_literal":
            const_type = ConstType.STRING
        elif ntype in ("true", "false"):
            const_type = ConstType.BOOLEAN
        else:
            const_type = ConstType.CONSTANT

        return self._emit_const(add_node, name, lineno, const_type)

    def _emit_const(self, add_node, name: str, lineno: int,
                     const_type: ConstType) -> int:
        return add_node({
            "label": NodeLabel.CONST.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {"type": const_type.value},
        })

    # ===================================================================
    # Fallback: walk children
    # ===================================================================

    def _walk_children(self, node, add_node, add_edge,
                       ctx_stack, file_path, depth) -> int | None:
        if node is None:
            return None
        last_pos = None
        child_depth = 0
        for child in node.children:
            if self._is_skip(child):
                continue
            pos = self._walk_node(child, add_node, add_edge, ctx_stack,
                                 file_path, child_depth)
            if pos is not None:
                last_pos = pos
            child_depth += 1
        return last_pos

    # ===================================================================
    # C++-specific: class_specifier
    # ===================================================================

    def _walk_class(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        type_id = self._find_child_by_type(node, "type_identifier")
        name = self._text(type_id) if type_id else "<anonymous_class>"

        # Check for base class (inheritance)
        base_class = ""
        for child in node.children:
            if child.type == "base_class_clause":
                base_class = child.text.decode(errors="replace").strip()

        pos = add_node({
            "label": NodeLabel.CLASS.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "fullname": name,
                "type": ClassType.CLASS.value,
                "raw_type": node.type,
                "base_class": base_class,
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Fields
        fields = self._find_children_by_type(node, "field_declaration")
        for f_idx, field in enumerate(fields):
            fname = self._find_child_by_type(field, "field_identifier",
                                              "identifier")
            if fname:
                f_pos = add_node({
                    "label": NodeLabel.IDENTIFIER.value,
                    "name": self._text(fname),
                    "lineno": self._lineno(field),
                    "language": self.language,
                    "attrs": {
                        "type": IdentifierType.FIELD.value,
                        "raw_type": "FieldDeclaration",
                    },
                })
                add_edge({
                    "label": EdgeLabel.OWN.value,
                    "source": pos,
                    "target": f_pos,
                    "attrs": {"index": f_idx},
                })

        # Traverse child nodes (methods, constructors, destructors) with class context
        ctx_stack.append((pos, NodeLabel.CLASS.value))
        child_depth = 0
        for child in node.children:
            if self._is_skip(child):
                continue
            if child.type in ("field_declaration", "access_specifier",
                              "{", "}", "class", ";", ":",
                              "type_identifier", "base_class_clause"):
                continue
            self._walk_node(child, add_node, add_edge, ctx_stack,
                           file_path, child_depth)
            child_depth += 1
        ctx_stack.pop()

        return pos

    # ===================================================================
    # C++-specific: lambda expression
    # ===================================================================

    def _walk_lambda(self, node, add_node, add_edge, ctx_stack, file_path, depth):
        from ..c_declarator import parameter_shape

        pos = add_node({
            "label": NodeLabel.FUNCTION.value, "name": "<lambda>",
            "lineno": self._lineno(node), "end_lineno": self._end_lineno(node),
            "language": self.language,
            "attrs": {"fullname": "<lambda>", "type": FunctionType.LAMBDA.value,
                      "signature": "<lambda>", "file_path": file_path, "raw_type": "LambdaExpression"},
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)
        ctx_stack.append((pos, NodeLabel.FUNCTION.value))
        decl = node.child_by_field_name("declarator")
        args = decl.child_by_field_name("parameters") if decl else None
        params = [parameter_shape(p, self._text) for p in args.named_children
                  if p.type in ("parameter_declaration", "optional_parameter_declaration")] if args else []
        defaults = self._parameters(params, pos, add_node, add_edge, ctx_stack, file_path)
        add_node.lambda_slots[pos] = len(params), defaults
        body = node.child_by_field_name("body")
        if body:
            for idx, child in enumerate(body.named_children, len(params)):
                self._walk_node(child, add_node, add_edge, ctx_stack, file_path, idx)
            self._link_captures(node, body, pos, add_node, add_edge)
        ctx_stack.pop()
        return pos

    def _link_captures(self, node, body, pos, add_node, add_edge):
        spec = node.child_by_field_name("captures")
        default = None
        explicit = {}
        reference = False
        for part in spec.children if spec else ():
            if part.type == "lambda_default_capture":
                default = "reference" if part.text == b"&" else "value"
            elif part.type == "&":
                reference = True
            elif part.type == "identifier":
                explicit[part.text] = "reference" if reference else "value"
                reference = False

        linked = add_node.capture_sources[node] = {}

        def capture(name, origin, owner):
            if owner == node or (body.start_byte <= owner.start_byte and owner.end_byte <= body.end_byte):
                return True
            mode = explicit.get(name, default)
            if mode and origin not in linked:
                self._ast_edge(add_edge, pos, origin, "capture", {"mode": mode})
                linked[origin] = (name, owner)
            return mode

        for name in explicit:
            origin, owner = self._visible_value(node, name, add_node)
            if origin is not None:
                capture(name, origin, owner)

        def visit(part):
            if part.type == "lambda_expression":
                # 内层已完成绑定，只传递它实际捕获的声明，不重访内层读点。
                for origin, (name, owner) in add_node.capture_sources.get(part, {}).items():
                    capture(name, origin, owner)
                return
            if part.type == "identifier" and part in add_node.identifiers:
                target = add_node.identifiers[part]
                # 仅跳过声明符的名字，初始化值仍由父节点逐项遍历。
                binding = add_node.nodes[target]["attrs"].get("cpp_binding")
                if binding in ("declaration", "function") or part.parent.type == "qualified_identifier":
                    return
                origin, owner = self._visible_value(part, part.text, add_node)
                if origin is not None and origin != target:
                    if capture(part.text, origin, owner) and binding != "callable":
                        add_node.nodes[target]["attrs"]["cpp_binding"] = "read"
                        add_edge({"label": "dfg", "source": origin, "target": target, "attrs": {"type": "same"}})
            for child in part.named_children:
                visit(child)
        visit(body)

    @staticmethod
    def _visible_value(node, name, add_node):
        """从读点向外查找所在块之前的声明和最近函数形参。"""
        scope = node.parent
        while scope:
            if scope.type == "compound_statement":
                for stmt in reversed(scope.named_children):
                    grouped = add_node.grouped_names.get(stmt)
                    if grouped and grouped.text == name and grouped.start_byte < node.start_byte:
                        return add_node.identifiers[grouped], scope
                    if stmt.type != "declaration" or stmt.start_byte >= node.start_byte:
                        continue
                    for item in reversed(stmt.children_by_field_name("declarator")):
                        ident = declarator_name(item)
                        if ident and ident.text == name and ident.start_byte < node.start_byte:
                            return add_node.identifiers.get(ident), scope
            if scope.type in ("function_definition", "lambda_expression"):
                fn = scope.child_by_field_name("declarator")
                args = fn.child_by_field_name("parameters") if fn else None
                for param in args.named_children if args else ():
                    ident = declarator_name(param.child_by_field_name("declarator"))
                    if ident and ident.text == name:
                        return add_node.identifiers.get(ident), scope
                if scope.type == "function_definition":
                    break
            scope = scope.parent
        return None, None

    # ===================================================================
    # C++-specific: range-based for
    # ===================================================================

    def _walk_range_for(self, node, add_node, add_edge,
                         ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": "foreach",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.FOREACH.value,
                "raw_type": node.type,
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Iterate body
        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        body = self._find_child_by_type(node, "compound_statement")
        if body:
            for child_idx, child in enumerate(body.children):
                if self._is_skip(child):
                    continue
                self._walk_node(child, add_node, add_edge, ctx_stack,
                               file_path, child_idx)
        ctx_stack.pop()
        return pos

    # ===================================================================
    # C++-specific: try / catch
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
                "raw_type": node.type,
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        body = self._find_child_by_type(node, "compound_statement")
        if body:
            for child_idx, child in enumerate(body.children):
                if self._is_skip(child):
                    continue
                self._walk_node(child, add_node, add_edge, ctx_stack,
                               file_path, child_idx)

        # Catch clauses
        catches = self._find_children_by_type(node, "catch_clause")
        for c_idx, catch in enumerate(catches):
            c_pos = self._walk_catch(catch, add_node, add_edge, ctx_stack,
                                      file_path, c_idx)
            if c_pos is not None:
                add_edge({
                    "label": EdgeLabel.AST.value,
                    "source": pos,
                    "target": c_pos,
                    "attrs": {"role": AstRole.IFFALSE.value, "index": c_idx},
                })
        ctx_stack.pop()
        return pos

    def _walk_catch(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": "catch",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.CATCH.value,
                "raw_type": node.type,
            },
        })

        # Body
        body = self._find_child_by_type(node, "compound_statement")
        if body:
            for child_idx, child in enumerate(body.children):
                if self._is_skip(child):
                    continue
                self._walk_node(child, add_node, add_edge, ctx_stack,
                               file_path, child_idx)
        return pos

    # ===================================================================
    # C++-specific: new / delete
    # ===================================================================

    def _walk_new(self, node, add_node, add_edge,
                   ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        callee = node.text.decode(errors="replace").strip()
        callee = callee[:60]

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": "new",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.NEW.value,
                "callee": callee,
                "raw_type": node.type,
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)
        return pos

    def _walk_delete(self, node, add_node, add_edge,
                      ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": "delete",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.CALL.value,
                "callee": "delete",
                "raw_type": node.type,
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)
        return pos

    # ===================================================================
    # C++-specific: throw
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
                "raw_type": node.type,
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)
        return pos

    # ===================================================================
    # C++-specific: using declaration
    # ===================================================================

    def _walk_using(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        # Get the qualified name
        qual_id = self._find_child_by_type(node, "qualified_identifier")
        name = self._text(qual_id) if qual_id else "using"
        # Or scope_resolution expression
        if not qual_id:
            name = node.text.decode(errors="replace").strip().rstrip(";").strip()

        pos = add_node({
            "label": NodeLabel.IMPORT.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": ImportType.IMPORT.value,
                "raw_type": node.type,
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)
        return pos

    def _walk_qualified_id(self, node, add_node, add_edge,
                           ctx_stack, file_path, depth) -> int:
        """Handle qualified_identifier (e.g., std::getenv) by extracting
        the full qualified name as an identifier node, with member edges
        for each segment."""
        lineno = self._lineno(node)
        # Extract full text: "std::getenv"
        full_text = self._text(node)
        # Extract the final identifier (getenv) as a separate node
        # for member chain tracking
        final_id = self._find_child_by_type(node, "identifier")

        pos = add_node({
            "label": NodeLabel.IDENTIFIER.value,
            "name": full_text,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": IdentifierType.VARIABLE.value,
                "raw_type": node.type,
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Create member edges for each non-skip child (namespace_identifier, identifier)
        prev_pos = pos
        for child in node.children:
            if self._is_skip(child):
                continue
            child_type = child.type
            if child_type in ("namespace_identifier", "identifier", "type_identifier"):
                child_pos = self._walk_identifier(child, add_node, file_path)
                if child_pos is not None:
                    self._ast_edge(add_edge, pos, child_pos, "segment")
        return pos

