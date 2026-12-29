"""Ruby AST Normalizer — maps tree-sitter Ruby AST to UnifiedNode / UnifiedEdge.

Converts Ruby source parsed by ``tree-sitter-ruby`` (via ``tree_sitter.Parser``)
into the unified intermediate representation used by the AST graph engine.

tree-sitter node model:
  - ``node.type`` → str (e.g. ``"method"``)
  - ``node.text`` → bytes (UTF-8 source text)
  - ``node.children`` → list of child nodes
  - ``node.start_point`` → (row, col), row is 0-indexed
  - ``node.end_point`` → (row, col)
  - Keywords/punctuation are leaf nodes (e.g. ``"if"``, ``"end"``)
"""

from __future__ import annotations

import hashlib
import os
from collections import Counter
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
# tree-sitter Ruby node type classification
# ---------------------------------------------------------------------------

_SKIP_TYPES = frozenset({
    "(", ")", "{", "}", "[", "]", ";", ":", ",",
    "==", "!=", ">=", "<=", ">", "<", "&&", "||", "and", "or", "not",
    "+", "-", "*", "/", "%", "=", "!", "~", "&", "|", "^",
    "->", "::", ".", "..", "...",
    "=>",
    "<", ">",
    "then", "end",
    "do",
    "attr_accessor", "attr_reader", "attr_writer",
    "elsif",
    "when",
    "rescue",
    "ensure",
    "in",
    "super",
    "redo",
    "proc",
})

_LITERAL_TYPES = frozenset({
    "integer", "float",
    "string", "string_content", "heredoc",
    "character",
    "simple_symbol", "complex_symbol", "hash_key_symbol", "symbol",
})

_IMPORT_CALLS = frozenset({
    "require", "require_relative", "load",
})

_MIXIN_CALLS = frozenset({
    "include", "extend", "prepend",
})


# ---------------------------------------------------------------------------
# Normalizer
# ---------------------------------------------------------------------------

class _MethodScope(list):
    """保留原包含栈，并将名字限制在本次方法遍历内。"""

    def __init__(self, stack, methods):
        super().__init__(stack)
        self.methods = methods
        self.locals = {}
        self.merged = set()
        self.in_block = False


class Normalizer:
    """Converts tree-sitter Ruby AST output into UnifiedNode / UnifiedEdge lists.

    Usage::

        from tree_sitter import Language, Parser
        import tree_sitter_ruby as tsruby

        lang = Language(tsruby.language())
        parser = Parser(lang)
        ts_tree = parser.parse(source.encode())

        norm = Normalizer()
        file_node, nodes, edges = norm.normalize(
            ast_nodes=ts_tree,
            file_path="/path/to/main.rb",
            source_content=source,
        )
    """

    language = "ruby"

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

        file_pos = _add_node(file_node)
        ctx_stack: list[tuple[int, str]] = [(file_pos, NodeLabel.FILE.value)]

        root = getattr(ast_nodes, "root_node", ast_nodes)
        if root is not None:
            # 同一文件只统计一次，允许调用在定义之前。
            counts = Counter(self._text(c.child_by_field_name("name"))
                             for c in root.named_children if c.type == "method")
            ctx_stack = _MethodScope(ctx_stack, {k for k, count in counts.items() if count == 1})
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
        return node.type in _SKIP_TYPES or (node.type == "begin" and not node.is_named)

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

        # ---- Class / Module ------------------------------------------
        if ntype in ("class", "module"):
            return self._walk_class(node, add_node, add_edge, ctx_stack,
                                     file_path, depth)

        # ---- Singleton class ------------------------------------------
        if ntype == "singleton_class":
            return self._walk_children(node, add_node, add_edge, ctx_stack,
                                        file_path, depth)

        # ---- Method (def) ----------------------------------------------
        if ntype == "method":
            return self._walk_method(node, add_node, add_edge, ctx_stack,
                                     file_path, depth)

        # ---- Alias ----------------------------------------------------
        if ntype == "alias":
            return self._walk_children(node, add_node, add_edge, ctx_stack,
                                        file_path, depth)

        # ---- Block / do...end / lambda ---------------------------------
        # Fix 31a: tree-sitter-ruby emits "do_block" for do...end blocks
        # (only brace blocks are "block").  Without this the block body was
        # walked by the fallback and block parameters never became lambda
        # parameters - |img| in X.each { |img| } lost its container.
        if ntype in ("block", "lambda", "do_block"):
            return self._walk_block_func(node, add_node, add_edge, ctx_stack,
                                         file_path, depth)

        # ---- If / Unless -----------------------------------------------
        if ntype in ("if", "unless"):
            return self._walk_if(node, add_node, add_edge, ctx_stack,
                                 file_path, depth)

        # ---- Case / When -----------------------------------------------
        if ntype in ("case", "case_match"):
            return self._walk_case(node, add_node, add_edge, ctx_stack,
                                   file_path, depth)

        # ---- While / Until ---------------------------------------------
        if ntype in ("while", "until"):
            return self._walk_while(node, add_node, add_edge, ctx_stack,
                                    file_path, depth)

        # ---- For -------------------------------------------------------
        if ntype == "for":
            return self._walk_for(node, add_node, add_edge, ctx_stack,
                                  file_path, depth)

        # ---- Begin / Rescue / Ensure -----------------------------------
        if ntype == "begin":
            return self._walk_begin(node, add_node, add_edge, ctx_stack,
                                    file_path, depth)

        # ---- Return ----------------------------------------------------
        if ntype == "return":
            return self._walk_return(node, add_node, add_edge, ctx_stack,
                                     file_path, depth)

        # ---- Call expression -------------------------------------------
        if ntype == "call":
            return self._walk_call(node, add_node, add_edge, ctx_stack,
                                   file_path, depth)

        # ---- Assignment -----------------------------------------------
        if ntype == "assignment":
            return self._walk_assignment(node, add_node, add_edge, ctx_stack,
                                         file_path, depth)

        # ---- Binary expression -----------------------------------------
        if ntype == "unary":
            op = self._text(node.child_by_field_name("operator") or node.children[0])
            pos = add_node({
                "label": NodeLabel.OPERATOR.value, "name": op,
                "lineno": self._lineno(node), "language": self.language,
                "attrs": {"raw_type": ntype, "operator": op, "type": OperatorType.UNARY_OP.value},
            })
            self._own_edge(add_edge, ctx_stack, pos, depth)
            operand = self._walk_node(node.child_by_field_name("operand"), add_node,
                                      add_edge, ctx_stack, file_path, 0)
            if operand is not None:
                self._ast_edge(add_edge, pos, operand, AstRole.OPERAND.value)
            return pos

        if ntype == "binary":
            return self._walk_binary(node, add_node, add_edge, ctx_stack,
                                     file_path, depth)

        # ---- Yield -----------------------------------------------------
        if ntype == "yield":
            return self._emit_operator(add_node, "yield", self._lineno(node),
                                       OperatorType.YIELD)

        # ---- Raise -----------------------------------------------------
        if ntype == "raise":
            return self._emit_operator(add_node, "raise", self._lineno(node),
                                       OperatorType.THROW)

        # ---- Break / Next / Redo ---------------------------------------
        if ntype in ("break", "next", "redo"):
            op_type = (OperatorType.CONTINUE if ntype == "next"
                       else OperatorType.BREAK)
            return self._emit_operator(add_node, ntype, self._lineno(node),
                                       op_type)

        # ---- Identifier ------------------------------------------------
        if ntype == "identifier":
            value = self._bare_value(node, add_node, add_edge, ctx_stack, file_path, depth)
            if value is not None:
                return value
            return self._walk_identifier(node, add_node, file_path)

        # ---- Element Reference (hash/array access) ----------------------
        if ntype == "element_reference":
            return self._walk_element_reference(node, add_node, add_edge,
                                                 ctx_stack, file_path, depth)

        # ---- Constant --------------------------------------------------
        if ntype == "constant":
            return self._emit_identifier(add_node, self._text(node),
                                        self._lineno(node),
                                        IdentifierType.STATIC)

        # ---- Instance variable (@var) ----------------------------------
        if ntype == "instance_variable":
            return self._emit_identifier(add_node, self._text(node),
                                        self._lineno(node),
                                        IdentifierType.FIELD)

        # ---- Global variable ($var) ------------------------------------
        if ntype == "global_variable":
            return self._emit_identifier(add_node, self._text(node),
                                        self._lineno(node),
                                        IdentifierType.GLOBAL)

        # ---- Class variable (@@var) ------------------------------------
        if ntype == "class_variable":
            return self._emit_identifier(add_node, self._text(node),
                                        self._lineno(node),
                                        IdentifierType.STATIC)

        # ---- self keyword ----------------------------------------------
        if ntype == "self":
            return self._emit_identifier(add_node, "self", self._lineno(node),
                                         IdentifierType.THIS)

        # ---- Literals -------------------------------------------------
        if ntype in ("integer", "float"):
            return self._emit_const(add_node, self._text(node),
                                    self._lineno(node), ConstType.NUMBER)

        if ntype in ("string", "string_content", "heredoc"):
            str_pos = self._emit_const(add_node, self._text(node),
                                       self._lineno(node), ConstType.STRING)
            # Ruby string interpolation: create DFG edges from string const
            # to interpolated variables so taint tracking can trace through
            # e.g. "User: #{userInput}" → dfg(string_const → userInput)
            if ntype == "string" and node.children:
                for child in node.children:
                    if child.type == "interpolation":
                        self._walk_interpolation(child, add_node, add_edge,
                                                str_pos, ctx_stack, file_path, depth)
            return str_pos

        if ntype == "character":
            return self._emit_const(add_node, self._text(node),
                                    self._lineno(node), ConstType.STRING)

        if ntype in ("simple_symbol", "complex_symbol",
                     "hash_key_symbol", "symbol"):
            return self._emit_const(add_node, self._text(node),
                                    self._lineno(node), ConstType.CONSTANT)

        if ntype in ("true", "false"):
            return self._emit_const(add_node, self._text(node),
                                    self._lineno(node), ConstType.BOOLEAN)

        if ntype == "nil":
            return self._emit_const(add_node, "nil",
                                    self._lineno(node), ConstType.NULL)

        # ---- Array / Hash / Pair --------------------------------------
        if ntype in ("array", "hash", "pair", "hash_pattern", "array_pattern"):
            return self._walk_children(node, add_node, add_edge, ctx_stack,
                                        file_path, depth)

        # ---- Parenthesized expression ----------------------------------
        if ntype == "parenthesized_statements":
            return self._walk_children(node, add_node, add_edge, ctx_stack,
                                        file_path, depth)

        if ntype == "range":
            operator = next(c.type for c in node.children if c.type in ("..", "..."))
            span = add_node({
                "label": NodeLabel.OPERATOR.value, "name": operator,
                "lineno": self._lineno(node), "language": self.language,
                "attrs": {"raw_type": "range", "type": "range", "operator": operator},
            })
            for role, field in (("left", "begin"), ("right", "end")):
                part = node.child_by_field_name(field)
                if part is not None:
                    value = self._walk_node(part, add_node, add_edge, ctx_stack, file_path, depth)
                    if value is not None:
                        self._ast_edge(add_edge, span, value, role)
                        add_edge({"label": EdgeLabel.DFG.value, "source": value,
                                  "target": span, "attrs": {"type": role}})
            return span

        # ---- Splat / Arguments / etc. ----------------------------------
        if ntype in ("argument_list", "arguments",
                     "method_parameters", "parameter",
                     "block_parameter", "hash_splat",
                     "splat", "scope",
                     "else", "then", "end",
                     "do_block", "body_statement",
                     "elsif", "when", "rescue",
                     "ensure", "begin", "match_pattern",
                     "in_pattern", "pattern", "destructured_parameter",
                     "if_guard", "unless_guard",
                     "operator", "field", "call_operator"):
            return self._walk_children(node, add_node, add_edge, ctx_stack,
                                        file_path, depth)

        # ---- Fallback -------------------------------------------------
        return self._walk_children(node, add_node, add_edge, ctx_stack,
                                    file_path, depth)

    # ===================================================================
    # Class / Module
    # ===================================================================

    def _walk_class(self, node, add_node, add_edge,
                    ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        # In tree-sitter-ruby, class/module has:
        # class: "class" constant superclass? body_statement "end"
        # module: "module" constant body_statement "end"
        name_node = self._find_child_by_type(node, "constant")
        name = self._text(name_node) if name_node else "<anonymous>"
        class_type = ClassType.CLASS if node.type == "class" else ClassType.MODULE

        # Superclass
        superclass = ""
        sc_node = self._find_child_by_type(node, "superclass")
        if sc_node:
            superclass = self._text(sc_node)

        pos = add_node({
            "label": NodeLabel.CLASS.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "fullname": name,
                "type": class_type.value,
                "superclass": superclass,
                "raw_type": node.type,
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Push context and walk body
        ctx_stack.append((pos, NodeLabel.CLASS.value))

        body = self._find_child_by_type(node, "body_statement")
        if body is None:
            body = self._find_child_by_type(node, "method")
        if body:
            for idx, child in enumerate(body.children):
                if child.type in _SKIP_TYPES:
                    continue
                self._walk_node(child, add_node, add_edge, ctx_stack,
                                file_path, idx)

        ctx_stack.pop()
        return pos

    # ===================================================================
    # Method (def)
    # ===================================================================

    def _method_statements(self, body):
        """仅展开方法直线部分，遇到分支和异常处理仍交给原容器。"""
        for child in body.children:
            if child.type == "parenthesized_statements" or (
                child.type == "begin" and child.is_named
                and not any(c.type in ("rescue", "else", "ensure") for c in child.named_children)
            ):
                if any(not c.is_extra for c in child.named_children):
                    yield from self._method_statements(child)
                else:
                    # 空组仍交付自身位置的 nil，不能继承前一语句。
                    yield child, True
            else:
                yield child, False

    def _walk_method(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        end_lineno = self._end_lineno(node)

        # tree-sitter-ruby method node:
        # method: "def" [receiver "."] identifier "(" parameters? ")" body_statement "end"
        name_node = self._find_child_by_type(node, "identifier")
        name = self._text(name_node) if name_node else "<anonymous>"

        # Determine function type
        if name == "initialize":
            func_type = FunctionType.CONSTRUCTOR
        elif self._find_child_by_type(node, "receiver"):
            func_type = FunctionType.METHOD
        else:
            func_type = FunctionType.FUNCTION

        # Parameters
        params_node = self._find_child_by_type(node, "method_parameters")
        params = []
        param_strs = []
        if params_node:
            for param in params_node.named_children:
                if param.is_extra:
                    continue
                key = param if param.type == "identifier" else param.child_by_field_name("name")
                pname = self._text(key)
                params.append((param, pname))
                if pname:
                    param_strs.append(pname)

        # Build fullname (receiver.method)
        receiver = self._find_child_by_type(node, "receiver")
        fullname = name
        if receiver:
            recv_text = self._text(receiver)
            fullname = f"{recv_text}.{name}"

        signature = f"def {name}({', '.join(param_strs)})"

        pos = add_node({
            "label": NodeLabel.FUNCTION.value,
            "name": name,
            "lineno": lineno,
            "end_lineno": end_lineno,
            "language": self.language,
            "attrs": {
                "fullname": fullname,
                "type": func_type.value,
                "signature": signature,
                "file_path": file_path,
                "raw_type": "method",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        methods = ctx_stack.methods if node.parent.type == "program" else set()
        ctx_stack = _MethodScope(ctx_stack, methods)
        ctx_stack.append((pos, NodeLabel.FUNCTION.value))

        # 默认表达式属于声明，是否取用由每次调用决定。
        for index, (param, pname) in enumerate(params):
            keyword = param.type == "keyword_parameter"
            default = param.child_by_field_name("value")
            kind = "keyword" if keyword else "positional"
            if param.type not in ("identifier", "parameter", "optional_parameter", "keyword_parameter"):
                kind = "unknown"
            target = add_node({
                "label": NodeLabel.PARAMETER.value, "name": pname,
                "lineno": self._lineno(param), "language": self.language,
                "attrs": {"type": IdentifierType.VARIABLE.value, "file_path": file_path,
                          "raw_type": param.type, "parameter_kind": kind,
                          "supply": "optional" if default is not None else "required"},
            })
            add_edge({"label": EdgeLabel.OWN.value, "source": pos, "target": target,
                      "attrs": {"index": index}})
            ctx_stack.locals[pname] = target
            if default is not None:
                value = self._walk_node(default, add_node, add_edge, ctx_stack, file_path, index)
                if value is not None:
                    self._ast_edge(add_edge, target, value, "default")

        # Body
        body = self._find_child_by_type(node, "body_statement")
        if body is None:
            body = self._find_child_by_type(node, "begin")
        if body:
            # 找到最后一个有意义的子节点（跳过 end/rescue/ensure 等）
            last_expr = None
            last_expr_pos = None
            for idx, (child, empty_group) in enumerate(self._method_statements(body)):
                if self._is_skip(child) or child.type == "else":
                    continue
                if empty_group:
                    ret = self._emit_const(add_node, "nil", self._lineno(child), ConstType.NULL)
                else:
                    ret = self._walk_node(child, add_node, add_edge, ctx_stack, file_path, idx)
                if child.type == "return":
                    last_expr = None
                    break
                if ret is not None:
                    last_expr = child
                    last_expr_pos = ret

            # Ruby 隐式返回：函数体最后一个表达式（非 return）自动成为返回值
            if last_expr is not None and last_expr.type != "return":
                ret_pos = add_node({
                    "label": NodeLabel.RETURN.value,
                    "name": "return",
                    "lineno": self._lineno(last_expr),
                    "language": self.language,
                    "attrs": {
                        "type": "return",
                        "raw_type": "implicit_return",
                        "file_path": file_path,
                    },
                })
                self._own_edge(add_edge, ctx_stack, ret_pos, depth)
                if last_expr_pos is not None:
                    self._ast_edge(add_edge, ret_pos, last_expr_pos,
                                   AstRole.VALUE.value)

        ctx_stack.pop()
        return pos

    def _walk_param(self, param_node, add_node, file_path) -> int | None:
        if param_node is None:
            return None

        name = ""
        for c in param_node.children:
            if c.type in ("identifier", "instance_variable", "global_variable"):
                name = self._text(c)
                break
        if not name:
            return None

        lineno = self._lineno(param_node)
        return add_node({
            "label": NodeLabel.PARAMETER.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": IdentifierType.VARIABLE.value,
                "file_path": file_path,
            },
        })

    # ===================================================================
    # Block / Lambda
    # ===================================================================

    def _walk_block_func(self, node, add_node, add_edge,
                         ctx_stack, file_path, depth,
                         receiver_pos=None) -> int:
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

        outer = ctx_stack
        ctx_stack = _MethodScope(outer, set())
        ctx_stack.in_block = True
        if isinstance(outer, _MethodScope):
            ctx_stack.locals.update(outer.locals)
        ctx_stack.append((pos, NodeLabel.FUNCTION.value))

        # Walk block parameters
        block_params = self._find_child_by_type(node, "block_parameters")
        if block_params:
            param_idx = 0
            for c in block_params.children:
                if c.type == "parameter":
                    p_pos = self._walk_param(c, add_node, file_path)
                    if p_pos is not None:
                        add_edge({
                            "label": EdgeLabel.OWN.value,
                            "source": pos,
                            "target": p_pos,
                            "attrs": {"index": param_idx},
                        })
                        param_idx += 1

                        # Fix 31b: iterator data flow -- in X.each { |i| }
                        # the block parameter receives elements of X, so
                        # the receiver flows into every block parameter
                        # (same semantics as PHP foreach fe_fetch, Fix 21c).
                        if receiver_pos is not None:
                            add_edge({
                                "label": EdgeLabel.DFG.value,
                                "source": receiver_pos,
                                "target": p_pos,
                                "attrs": {},
                            })
                elif c.type == "identifier":
                    # Simple block params: tree-sitter-ruby uses bare identifier
                    pname = self._text(c)
                    if pname:
                        p_pos = add_node({
                            "label": NodeLabel.PARAMETER.value,
                            "name": pname,
                            "lineno": self._lineno(c),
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
                            "attrs": {"index": param_idx},
                        })
                        ctx_stack.locals[pname] = p_pos
                        # Fix 31b: iterator data flow (identifier form,
                        # tree-sitter-ruby bare block params)
                        if receiver_pos is not None:
                            add_edge({
                                "label": EdgeLabel.DFG.value,
                                "source": receiver_pos,
                                "target": p_pos,
                                "attrs": {},
                            })
                        param_idx += 1

        body = self._find_child_by_type(node, "block_body", "body_statement")
        if body:
            tail = None
            for idx, child in enumerate(body.named_children):
                if not child.is_extra:
                    tail = self._walk_node(child, add_node, add_edge, ctx_stack, file_path, idx)
            if tail is not None:
                self._ast_edge(add_edge, pos, tail, "value")
                add_edge({"label": EdgeLabel.DFG.value, "source": tail,
                          "target": pos, "attrs": {"type": "block_result"}})
        return pos

    # ===================================================================
    # If / Unless
    # ===================================================================

    def _walk_if(self, node, add_node, add_edge,
                 ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        ntype = node.type

        # Ruby if: "if" condition body elsif* else? "end"
        # Ruby unless: "unless" condition body else? "end"
        cond_node = None
        cond_text = "<if>"
        for child in node.children:
            if child.type in ("if", "unless", "then", "end"):
                continue
            if child.type == "body_statement" and cond_node is None:
                continue
            if child.type in ("elsif", "else"):
                continue
            cond_node = child
            break

        if cond_node:
            cond_text = self._text(cond_node)

        branch_type = BranchType.IF if ntype == "if" else BranchType.IF

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": cond_text,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": branch_type.value,
                "condition": cond_text,
                "raw_type": ntype,
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk condition
        if cond_node is not None:
            cond_pos = self._walk_node(cond_node, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if cond_pos is not None:
                self._ast_edge(add_edge, pos, cond_pos, AstRole.CONDITION.value)

        # Then body
        # tree-sitter Ruby generates "body_statement" for multi-line if bodies
        # (when no explicit "then" keyword is used), and "then" node when the
        # "then" keyword is present (or as implicit then in some cases).
        # Fallback: if body_statement is absent, look for a "then" child.
        then_body = self._find_child_by_type(node, "body_statement")
        if then_body is None:
            then_body = self._find_child_by_type(node, "then")
        if then_body:
            ctx_stack.append((pos, NodeLabel.BRANCH.value))
            for idx, child in enumerate(then_body.children):
                if child.type in _SKIP_TYPES:
                    continue
                self._walk_node(child, add_node, add_edge, ctx_stack,
                                file_path, idx)
            ctx_stack.pop()

        # Elsif / else
        for child in node.children:
            if child.type == "elsif":
                self._walk_elsif(child, add_node, add_edge, ctx_stack,
                                  file_path, pos, depth)
            elif child.type == "else":
                self._walk_else(child, add_node, add_edge, ctx_stack,
                                file_path, pos)

        return pos

    def _walk_elsif(self, node, add_node, add_edge,
                    ctx_stack, file_path, parent_pos, depth) -> None:
        lineno = self._lineno(node)

        # elsif: "elsif" condition body_statement
        cond_node = None
        cond_text = "<elsif>"
        for child in node.children:
            if child.type in ("elsif", "then"):
                continue
            if child.type == "body_statement":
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
                "type": BranchType.ELIF.value,
                "condition": cond_text,
                "raw_type": "elsif",
            },
        })
        self._ast_edge(add_edge, parent_pos, pos, AstRole.IFFALSE.value)

        # Walk condition
        if cond_node is not None:
            cond_pos = self._walk_node(cond_node, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if cond_pos is not None:
                self._ast_edge(add_edge, pos, cond_pos, AstRole.CONDITION.value)

        # Walk body
        body = self._find_child_by_type(node, "body_statement")
        if body:
            ctx_stack.append((pos, NodeLabel.BRANCH.value))
            for idx, child in enumerate(body.children):
                if child.type in _SKIP_TYPES:
                    continue
                self._walk_node(child, add_node, add_edge, ctx_stack,
                                file_path, idx)
            ctx_stack.pop()

    def _walk_else(self, node, add_node, add_edge,
                   ctx_stack, file_path, parent_pos) -> None:
        lineno = self._lineno(node)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": "<else>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.ELSE.value,
                "condition": "",
                "raw_type": "else",
            },
        })
        self._ast_edge(add_edge, parent_pos, pos, AstRole.IFFALSE.value)

        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        for idx, child in enumerate(node.children):
            if child.type in _SKIP_TYPES:
                continue
            self._walk_node(child, add_node, add_edge, ctx_stack,
                            file_path, idx)
        ctx_stack.pop()

    # ===================================================================
    # Case / When
    # ===================================================================

    def _walk_case(self, node, add_node, add_edge,
                   ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        # case: "case" value? case_body "end"
        value_node = None
        value_text = "<case>"
        for child in node.children:
            if child.type in ("case", "end", "when", "in"):
                continue
            if child.type == "case_body":
                continue
            if child.type == "case_match":
                continue
            value_node = child
            break

        if value_node:
            value_text = self._text(value_node)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": value_text,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.SWITCH.value,
                "condition": value_text,
                "raw_type": "case",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk value
        if value_node is not None:
            val_pos = self._walk_node(value_node, add_node, add_edge,
                                      ctx_stack, file_path, 0)
            if val_pos is not None:
                self._ast_edge(add_edge, pos, val_pos, AstRole.CONDITION.value)

        # Walk when clauses
        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        for idx, child in enumerate(node.children):
            if child.type == "when":
                self._walk_when(child, add_node, add_edge, ctx_stack,
                                file_path, pos)
            elif child.type == "else":
                self._walk_else(child, add_node, add_edge, ctx_stack,
                                file_path, pos)
        ctx_stack.pop()

        return pos

    def _walk_when(self, node, add_node, add_edge,
                   ctx_stack, file_path, parent_pos) -> None:
        lineno = self._lineno(node)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": "<case>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.CASE.value,
                "condition": "",
                "raw_type": "when",
            },
        })
        self._ast_edge(add_edge, parent_pos, pos, "case")

        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        for idx, child in enumerate(node.children):
            if child.type in ("when", "then", "end"):
                continue
            if child.type in _SKIP_TYPES:
                continue
            self._walk_node(child, add_node, add_edge, ctx_stack,
                            file_path, idx)
        ctx_stack.pop()

    # ===================================================================
    # While / Until
    # ===================================================================

    def _walk_while(self, node, add_node, add_edge,
                    ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        cond_node = None
        cond_text = "<while>"
        for child in node.children:
            if child.type in ("while", "until", "do", "end"):
                continue
            if child.type == "body_statement":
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

        # Walk condition
        if cond_node is not None:
            cond_pos = self._walk_node(cond_node, add_node, add_edge,
                                        ctx_stack, file_path, 0)
            if cond_pos is not None:
                self._ast_edge(add_edge, pos, cond_pos, AstRole.CONDITION.value)

        # Body
        body = self._find_child_by_type(node, "body_statement")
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
    # For
    # ===================================================================

    def _walk_for(self, node, add_node, add_edge,
                  ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": "<for>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.FOREACH.value,
                "condition": "",
                "raw_type": "for",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk iterator and body
        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        for idx, child in enumerate(node.children):
            if child.type in ("for", "in", "do", "end"):
                continue
            if child.type in _SKIP_TYPES:
                continue
            self._walk_node(child, add_node, add_edge, ctx_stack,
                            file_path, idx)
        ctx_stack.pop()

        return pos

    # ===================================================================
    # Begin / Rescue / Ensure (exception handling)
    # ===================================================================

    def _walk_begin(self, node, add_node, add_edge,
                    ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": "<begin>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.TRY.value,
                "condition": "",
                "raw_type": "begin",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        ctx_stack.append((pos, NodeLabel.BRANCH.value))

        has_rescue = False
        has_ensure = False

        for idx, child in enumerate(node.children):
            if not child.is_named and child.type in ("begin", "end"):
                continue
            if child.type == "rescue":
                has_rescue = True
                self._walk_rescue(child, add_node, add_edge, ctx_stack,
                                  file_path, pos)
                continue
            if child.type == "ensure":
                has_ensure = True
                self._walk_ensure(child, add_node, add_edge, ctx_stack,
                                  file_path, pos)
                continue
            if child.type in _SKIP_TYPES:
                continue
            self._walk_node(child, add_node, add_edge, ctx_stack,
                            file_path, idx)

        ctx_stack.pop()
        return pos

    def _walk_rescue(self, node, add_node, add_edge,
                     ctx_stack, file_path, parent_pos) -> None:
        lineno = self._lineno(node)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": "<rescue>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.CATCH.value,
                "condition": "",
                "raw_type": "rescue",
            },
        })
        self._ast_edge(add_edge, parent_pos, pos, AstRole.IFTRUE.value)

        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        for idx, child in enumerate(node.children):
            if child.type in ("rescue", "then"):
                continue
            if child.type in _SKIP_TYPES:
                continue
            self._walk_node(child, add_node, add_edge, ctx_stack,
                            file_path, idx)
        ctx_stack.pop()

    def _walk_ensure(self, node, add_node, add_edge,
                     ctx_stack, file_path, parent_pos) -> None:
        lineno = self._lineno(node)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": "<ensure>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.FINALLY.value,
                "condition": "",
                "raw_type": "ensure",
            },
        })
        self._ast_edge(add_edge, parent_pos, pos, "finally")

        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        for idx, child in enumerate(node.children):
            if child.type in ("ensure", "end"):
                continue
            if child.type in _SKIP_TYPES:
                continue
            self._walk_node(child, add_node, add_edge, ctx_stack,
                            file_path, idx)
        ctx_stack.pop()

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
                "type": "return",
                "raw_type": "return",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk return value
        for child in node.children:
            if child.type in ("return", ";"):
                continue
            if child.type in _SKIP_TYPES:
                continue
            val_pos = self._walk_node(child, add_node, add_edge,
                                      ctx_stack, file_path, 0)
            if val_pos is not None:
                self._ast_edge(add_edge, pos, val_pos, AstRole.VALUE.value)
            break

        return pos

    # ===================================================================
    # Call expression (function call / method call)
    # ===================================================================

    def _bare_value(self, node, add_node, add_edge, ctx_stack, file_path, depth):
        """裸读和关键字简写使用相同的局部优先规则。"""
        if not isinstance(ctx_stack, _MethodScope):
            return None
        name = self._text(node)
        source = ctx_stack.locals.get(name)
        if source is not None and (ctx_stack.in_block or name in ctx_stack.merged):
            read = add_node({
                "label": NodeLabel.IDENTIFIER.value, "name": name,
                "lineno": self._lineno(node), "language": self.language,
                "attrs": {"type": IdentifierType.VARIABLE.value, "ruby_binding": True},
            })
            add_edge({"label": EdgeLabel.DFG.value, "source": source,
                      "target": read, "attrs": {"type": "same"}})
            return read
        if len(ctx_stack) != 2:
            return None
        if name in ctx_stack.locals:
            return self._walk_identifier(node, add_node, file_path)
        if name in ctx_stack.methods:
            return self._walk_call(node, add_node, add_edge, ctx_stack, file_path, depth)
        return None

    def _walk_call(self, node, add_node, add_edge,
                   ctx_stack, file_path, depth) -> int | None:
        lineno = self._lineno(node)
        text = self._text(node).strip()

        receiver = node.child_by_field_name("receiver")
        has_dot = receiver is not None
        safe = has_dot and any(c.type == "&." for c in node.children)
        method_node = node.child_by_field_name("method") if node.type == "call" else node
        member = self._text(method_node) if method_node else ""
        method_name = member
        if receiver and receiver.type in ("constant", "identifier", "call"):
            method_name = f"{self._text(receiver)}.{member}"

        # Check for import/mixin calls
        if not receiver and method_name in _IMPORT_CALLS:
            return self._walk_import_call(node, add_node, add_edge,
                                           ctx_stack, file_path, depth)
        if not receiver and method_name in _MIXIN_CALLS:
            return self._walk_mixin_call(node, add_node, add_edge,
                                         ctx_stack, file_path, depth)

        is_method_call = has_dot
        op_type = (OperatorType.METHOD_CALL if is_method_call
                   else OperatorType.CALL)

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": method_name or "<call>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": op_type.value,
                "text": text,
                "raw_type": "call",
                **({"ruby_member": member, "ruby_dispatch": "safe" if safe else "member"}
                   if has_dot else {}),
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk receiver
        recv_pos = None
        recv_node = receiver
        while recv_node and recv_node.type == "parenthesized_statements":
            parts = [c for c in recv_node.named_children if not c.is_extra]
            if len(parts) != 1:
                break
            recv_node = parts[0]
        if recv_node and recv_node.type == "array":
            recv_pos = add_node({
                "label": NodeLabel.OPERATOR.value, "name": "[]",
                "lineno": self._lineno(recv_node), "language": self.language,
                "attrs": {"type": "array", "raw_type": "array"},
            })
            self._ast_edge(add_edge, pos, recv_pos, AstRole.OPERAND.value)
            items = (c for c in recv_node.named_children if not c.is_extra)
            for index, item in enumerate(items):
                child = self._walk_node(item, add_node, add_edge, ctx_stack, file_path, index)
                if child is not None:
                    self._ast_edge(add_edge, recv_pos, child, "item", {"index": index})
        elif recv_node:
            recv_pos = self._walk_node(recv_node, add_node, add_edge,
                                       ctx_stack, file_path, 0)
            if recv_pos is not None:
                self._ast_edge(add_edge, pos, recv_pos, AstRole.OPERAND.value)

        # 先求接收者。空导航跳过整个实参列表，保留两条路径各自的写点。
        before = None
        if safe and recv_pos is not None and isinstance(ctx_stack, _MethodScope):
            before = ctx_stack.locals.copy()
        # Walk arguments
        args = self._find_child_by_type(node, "argument_list", "arguments")
        if args:
            actuals = (a for a in args.named_children if not a.is_extra)
            for arg_idx, arg in enumerate(actuals):
                attrs = {"arg_index": str(arg_idx), "argument_kind": "positional"}
                value = arg
                if arg.type == "pair":
                    key = arg.child_by_field_name("key")
                    value = arg.child_by_field_name("value")
                    keyword = self._text(key) if key and key.type == "hash_key_symbol" else None
                    if keyword and value is None:
                        read = self._bare_value(key, add_node, add_edge, ctx_stack, file_path, arg_idx)
                        if read is not None:
                            attrs.update(argument_kind="keyword", keyword=keyword)
                            self._ast_edge(add_edge, pos, read, AstRole.ARG.value, extra=attrs)
                            continue
                    if keyword and value is not None:
                        attrs.update(argument_kind="keyword", keyword=keyword)
                    else:
                        attrs.update(argument_kind="unknown")
                        value = arg
                elif arg.type in ("splat_argument", "hash_splat_argument", "block_argument"):
                    attrs.update(argument_kind=arg.type)
                a_pos = self._walk_node(value, add_node, add_edge, ctx_stack, file_path, arg_idx)
                if a_pos is not None:
                    self._ast_edge(add_edge, pos, a_pos, AstRole.ARG.value, extra=attrs)

        # 以实参求值后的名字为准。同名多次赋值只保留最后的写点。
        for name, written in ctx_stack.locals.items() if before is not None else ():
            prior = before.get(name)
            if written is None or written == prior:
                continue
            if prior is None:
                # 即使短路，实参首次声明的局部名在后续仍可见，值为 nil。
                prior = self._emit_const(add_node, "nil", lineno, ConstType.NULL)
            merge = add_node({
                "label": NodeLabel.OPERATOR.value, "name": name,
                "lineno": lineno, "language": self.language,
                "attrs": {"type": "conditional", "raw_type": "safe_merge"},
            })
            self._ast_edge(add_edge, pos, merge, "effect")
            self._ast_edge(add_edge, merge, recv_pos, "condition")
            for role, source in (("ifnil", prior), ("ifpresent", written)):
                self._ast_edge(add_edge, merge, source, role)
                add_edge({"label": EdgeLabel.DFG.value, "source": source,
                          "target": merge, "attrs": {"type": role}})
            ctx_stack.locals[name] = merge
            ctx_stack.merged.add(name)

        block = self._find_child_by_type(node, "block", "do_block")
        if block:
            func = self._walk_block_func(block, add_node, add_edge, ctx_stack,
                                         file_path, depth, receiver_pos=recv_pos)
            self._ast_edge(add_edge, pos, func, "block")
            add_edge({"label": EdgeLabel.DFG.value, "source": func,
                      "target": pos, "attrs": {"type": "block_result"}})

        # NOTE: use edge generation moved to UseEdgeBuilder (phase 2).

        return pos

    # ===================================================================
    # Import (require/load)
    # ===================================================================

    def _walk_import_call(self, node, add_node, add_edge,
                         ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        text = self._text(node).strip()

        # Extract the import path (first string argument)
        import_path = ""
        args = self._find_child_by_type(node, "argument_list", "arguments")
        if args:
            for child in args.children:
                if child.type in ("string", "string_content", "heredoc"):
                    import_path = self._text(child).strip('"').strip("'")
                    break
                if child.type in ("simple_symbol", "complex_symbol", "symbol"):
                    import_path = self._text(child)
                    break

        method_node = self._find_child_by_type(node, "identifier")
        method_name = self._text(method_node) if method_node else "require"

        pos = add_node({
            "label": NodeLabel.IMPORT.value,
            "name": import_path or method_name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": ImportType.REQUIRE.value,
                "source": import_path,
                "raw_type": "require",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        if import_path:
            dep_pos = add_node({
                "label": NodeLabel.DEPENDENCY.value,
                "name": import_path,
                "lineno": lineno,
                "language": self.language,
                "attrs": {"source": import_path},
            })
            add_edge({
                "label": EdgeLabel.FRG.value,
                "source": pos,
                "target": dep_pos,
                "attrs": {"type": FrgType.USE.value},
            })

        return pos

    # ===================================================================
    # Mixin (include/extend/prepend)
    # ===================================================================

    def _walk_mixin_call(self, node, add_node, add_edge,
                         ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        text = self._text(node).strip()

        method_node = self._find_child_by_type(node, "identifier")
        method_name = self._text(method_node) if method_node else "include"

        # Extract the module name
        mixin_name = ""
        args = self._find_child_by_type(node, "argument_list", "arguments")
        if args:
            for child in args.children:
                if child.type in ("constant", "identifier"):
                    mixin_name = self._text(child)
                    break

        pos = add_node({
            "label": NodeLabel.IMPORT.value,
            "name": mixin_name or method_name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": ImportType.INCLUDE.value,
                "source": mixin_name,
                "raw_type": "mixin",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        return pos

    # ===================================================================
    # Element Reference (hash/array access: obj[key])
    # ===================================================================

    def _walk_element_reference(self, node, add_node, add_edge,
                                 ctx_stack, file_path, depth) -> int:
        """将 element_reference（如 params[:cmd]、hash["key"]）作为整体 identifier。

        这样赋值 ``user_input = params[:cmd]`` 会生成 dfg(params[:cmd] → user_input)，
        source_discovery 的 is_source_member 能匹配 params[:cmd]（startswith "params["）。
        """
        text = self._text(node).strip()
        lineno = self._lineno(node)

        pos = add_node({
            "label": NodeLabel.IDENTIFIER.value,
            "name": text,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": IdentifierType.VARIABLE.value,
                "raw_type": "element_reference",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)
        return pos

    # ===================================================================
    # Assignment
    # ===================================================================

    def _walk_assignment(self, node, add_node, add_edge,
                         ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)

        # tree-sitter-ruby assignment: left "=" right
        # left can be: identifier, instance_variable, etc.
        left = None
        right = None
        for child in node.children:
            if child.type == "=":
                continue
            if left is None:
                left = child
            elif right is None:
                right = child
                break

        left_text = self._text(left) if left else ""
        text = f"{left_text} = ..."

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": "=",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.ASSIGN.value,
                "text": text,
                "raw_type": "assignment",
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # 左端从赋值开始就是局部名，不能解释成无参调用。
        local = isinstance(ctx_stack, _MethodScope) and left and left.type == "identifier"
        if local:
            ctx_stack.locals.setdefault(left_text, None)
        if left:
            left_pos = (self._walk_identifier(left, add_node, file_path) if local else
                        self._walk_node(left, add_node, add_edge, ctx_stack, file_path, 0))
            if left_pos is not None:
                self._ast_edge(add_edge, pos, left_pos, AstRole.LHS.value)
        if right:
            right_pos = self._walk_node(right, add_node, add_edge,
                                         ctx_stack, file_path, 0)
            if right_pos is not None:
                self._ast_edge(add_edge, pos, right_pos, AstRole.RHS.value)

        if local:
            ctx_stack.locals[left_text] = left_pos
            ctx_stack.merged.discard(left_text)
        return pos

    # ===================================================================
    # Binary expression
    # ===================================================================

    def _walk_binary(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno = self._lineno(node)
        text = self._text(node).strip()

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": text,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.BINARY_OP.value,
                "text": text,
                "raw_type": "binary",
                "operator": self._text(node.child_by_field_name("operator")),
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk operands (skip operator nodes)
        operand_positions = []
        for idx, child in enumerate(node.children):
            if child.type in _SKIP_TYPES:
                continue
            child_pos = self._walk_node(child, add_node, add_edge,
                                          ctx_stack, file_path, idx)
            if child_pos is not None:
                self._ast_edge(add_edge, pos, child_pos, AstRole.OPERAND.value,
                               {"index": len(operand_positions)})
                operand_positions.append(child_pos)

        # Fix 31g: Ruby "recv << arg" is the idiomatic in-place append
        # (array push / string concat).  The binary walk only emitted ast
        # operand edges, so the accumulated receiver never carried the
        # appended data: paths << tainted left `paths` clean in the DFG
        # and every downstream block/sink saw an untainted variable.
        # Emit dfg arg -> receiver so the appended value flows into the
        # mutated operand (the data flow PHP gets from .= / array_push).
        op_text = text.strip()
        if ("<<" in op_text.split()
                and len(operand_positions) >= 2
                and operand_positions[0] != operand_positions[1]):
            add_edge({
                "label": EdgeLabel.DFG.value,
                "source": operand_positions[1],
                "target": operand_positions[0],
                "attrs": {"role": "append"},
            })

        return pos

    # ===================================================================
    # Identifier
    # ===================================================================

    def _walk_identifier(self, node, add_node, file_path) -> int:
        name = self._text(node)
        lineno = self._lineno(node)
        return self._emit_identifier(add_node, name, lineno,
                                     IdentifierType.VARIABLE)

    # ===================================================================
    # Generic emit helpers
    # ===================================================================

    def _emit_const(self, add_node, name, lineno, const_type) -> int:
        return add_node({
            "label": NodeLabel.CONST.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": const_type.value,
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
            },
        })

    def _emit_operator(self, add_node, name, lineno, op_type) -> int:
        return add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": op_type.value,
            },
        })

    # ===================================================================
    # Ruby string interpolation DFG
    # ===================================================================

    def _walk_interpolation(self, node, add_node, add_edge, str_pos,
                            ctx_stack, file_path, depth):
        """Walk #{expr} interpolation nodes and create DFG edges.

        For each identifier/call/expression inside #{...}, walk it as a
        normal AST node, then add a DFG edge from the expression node
        to the string const (str_pos).  This allows parameters_back()
        to trace taint from string arguments through interpolated variables.

        Also adds an own edge to the scope parent so that same-variable
        linking in the DFG builder can match interpolation identifiers
        with their assignment targets.

        Handles: #{var}, #{obj.method}, #{a + b}, #{hash[:key]}
        """
        if not node.children:
            return
        # Skip the literal #{ and } tokens
        for child in node.children:
            ctype = child.type
            if ctype in ("#{", "}", "string_content"):
                continue
            # Walk the expression (identifier, call, binary, etc.)
            expr_pos = self._walk_node(child, add_node, add_edge,
                                       ctx_stack, file_path, depth)
            if expr_pos is not None:
                # DFG edge: interpolated expression → string_const
                # (data flows from variable into the string)
                add_edge({
                    "label": "dfg",
                    "source": expr_pos,
                    "target": str_pos,
                })
                # Own edge to scope parent so same-variable linking works
                if ctx_stack:
                    self._own_edge(add_edge, ctx_stack, expr_pos, depth)

    # ===================================================================
    # Walk children (generic fallback)
    # ===================================================================

    def _walk_children(self, node, add_node, add_edge,
                       ctx_stack, file_path, depth) -> int | None:
        any_pos = None
        for idx, child in enumerate(node.children):
            if child.type in _SKIP_TYPES:
                continue
            pos = self._walk_node(child, add_node, add_edge, ctx_stack,
                                  file_path, idx)
            if pos is not None:
                any_pos = pos
        return any_pos
