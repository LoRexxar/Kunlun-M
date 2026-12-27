"""Python AST Normalizer — maps stdlib ``ast`` module output to UnifiedNode / UnifiedEdge.

Converts Python source parsed by ``ast.parse()`` into the unified intermediate
representation used by the AST graph engine.  Each Python file produces:
  - 1 file node
  - N class/function/import/dependency nodes (top-level declarations)
  - M operator/branch/return/identifier/const nodes (statement/expression level)
  - edges: own, ast, use, member, crg, frg
"""

from __future__ import annotations

import ast
import builtins
import hashlib
import json
import os
import re
from typing import Any

from .declarations import declarations, display, mapping_key_kind, receiver_kinds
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


def _span(node):
    coords = tuple(getattr(node, field, None) for field in
                   ("lineno", "col_offset", "end_lineno", "end_col_offset"))
    return coords if None not in coords else None


def _encode_span(span):
    return ",".join(map(str, span)) if span else ""


# ---------------------------------------------------------------------------
# ast node type → classification
# ---------------------------------------------------------------------------

_CLASS_NODES = (ast.ClassDef,)

_FUNCTION_NODES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)

_BRANCH_NODES = (ast.If, ast.While, ast.For, ast.AsyncFor, ast.Try,
                 ast.ExceptHandler, ast.Match, ast.IfExp)


# ---------------------------------------------------------------------------
# Operator symbol mappings
# ---------------------------------------------------------------------------

_BINOP_SYMBOLS = {
    ast.Add: "+", ast.Sub: "-", ast.Mult: "*", ast.Div: "/",
    ast.FloorDiv: "//", ast.Mod: "%", ast.Pow: "**", ast.LShift: "<<",
    ast.RShift: ">>", ast.BitOr: "|", ast.BitXor: "^", ast.BitAnd: "&",
    ast.MatMult: "@",
}

_UNARYOP_SYMBOLS = {
    ast.UAdd: "+", ast.USub: "-", ast.Not: "not", ast.Invert: "~",
}

_AUGASSIGN_SYMBOLS = {
    ast.Add: "+=", ast.Sub: "-=", ast.Mult: "*=", ast.Div: "/=",
    ast.FloorDiv: "//=", ast.Mod: "%=", ast.Pow: "**=", ast.LShift: "<<=",
    ast.RShift: ">>=", ast.BitOr: "|=", ast.BitXor: "^=", ast.BitAnd: "&=",
    ast.MatMult: "@=",
}

_COMPARE_SYMBOLS = {
    ast.Eq: "==", ast.NotEq: "!=",
    ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">=",
    ast.Is: "is", ast.IsNot: "is not",
    ast.In: "in", ast.NotIn: "not in",
}


def _comparison_span(lines, left, right, op):
    """cmpop 没有原生位置。只在相邻操作数间定位已由 AST 确认的符号。"""
    if not lines or not left or not right or right[0] > len(lines):
        return None
    tokens = []
    for line in range(left[2], right[0] + 1):
        start = left[3] if line == left[2] else 0
        end = right[1] if line == right[0] else None
        gap = lines[line - 1][start:end].partition(b'#')[0]
        for match in re.finditer(rb'[^()\s\\]+', gap):
            tokens.append((match.group(), line, start + match.start(), start + match.end()))
    if [t[0] for t in tokens] != _COMPARE_SYMBOLS[type(op)].encode().split():
        return None
    return tokens[0][1], tokens[0][2], tokens[-1][1], tokens[-1][3]


def _operand_data(expr):
    """标识符与字面值独立于展示名称，复合表达式由目标节点保留结构。"""
    value = None
    if isinstance(expr, ast.Name):
        value = expr.id
    elif isinstance(expr, ast.Constant):
        value = expr.value
        if isinstance(value, bytes):
            value = {'bytes': value.hex()}
        elif isinstance(value, complex):
            value = {'complex': [value.real, value.imag]}
        elif value is Ellipsis:
            value = {'ellipsis': True}
    return json.dumps([type(expr).__name__, value], ensure_ascii=False)


# ---------------------------------------------------------------------------
# Normalizer
# ---------------------------------------------------------------------------

def _python_bindings(node):
    """列出可能遮蔽导入或局部变量的名称。"""
    if isinstance(node, ast.alias):
        return (node.asname or node.name.split('.')[0],)
    if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
        return (node.id,)
    if isinstance(node, ast.arg):
        return (node.arg,)
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef,
                         ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
        return (node.name,)
    if isinstance(node, ast.MatchMapping):
        return (node.rest,)
    if isinstance(node, (ast.Global, ast.Nonlocal)):
        return node.names
    return ()


def _simple_fields(template, keywords):
    fields = re.findall(r'\{(\w+)\}', template)
    return (bool(fields) and len(fields) == template.count('{') == template.count('}')
            and set(fields) == {k.arg for k in keywords})


def _closed_query_calls(scope, literals):
    """只接受没有逃逸的局部函数，且每个调用点都传入已证明的固定模板。"""
    nodes = list(ast.walk(scope))
    nested = [n for n in nodes if n is not scope and isinstance(n, (
        ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
    if len(nested) != 1 or not isinstance(nested[0], ast.FunctionDef):
        return
    bindings = {}
    strings = set()
    for node in nodes:
        for name in _python_bindings(node):
            bindings.setdefault(name, []).append(node)
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)):
            strings.add(node.targets[0])
    fn = nested[0]
    if (fn.decorator_list
            or len(fn.body) != 2 or len(fn.args.args) != 1 or fn.args.posonlyargs
            or fn.args.kwonlyargs or fn.args.vararg or fn.args.kwarg or fn.args.defaults
            or bindings.get(fn.name) != [fn]):
        return
    assign, stmt = fn.body
    if (not isinstance(assign, ast.Assign) or len(assign.targets) != 1
            or not isinstance(assign.targets[0], ast.Name) or not isinstance(stmt, ast.Expr)):
        return
    param = fn.args.args[0].arg
    fmt, call = assign.value, stmt.value
    if (not isinstance(call, ast.Call) or not isinstance(call.func, ast.Attribute)
            or call.func.attr != 'execute' or len(call.args) != 2 or call.keywords
            or isinstance(call.args[1], ast.Starred)
            or not isinstance(call.args[0], ast.Name) or call.args[0].id != assign.targets[0].id
            or not isinstance(fmt, ast.Call) or not isinstance(fmt.func, ast.Attribute)
            or fmt.func.attr != 'format' or not isinstance(fmt.func.value, ast.Name)
            or fmt.func.value.id != param or fmt.args or not fmt.keywords):
        return
    # 分支可以选择不同常量，但任何非字面赋值、遮蔽或未知调用都中止证明。
    if any(not isinstance(k.value, ast.Name) or not bindings.get(k.value.id)
           or not set(bindings[k.value.id]) <= strings for k in fmt.keywords):
        return
    refs = {v for v in nodes if isinstance(v, ast.Name) and v.id == fn.name}
    if any(refs.intersection(ast.walk(n)) for n in nodes
           if isinstance(n, (ast.Lambda, ast.GeneratorExp, ast.ListComp, ast.SetComp, ast.DictComp))):
        return
    uses = [v for v in nodes if isinstance(v, ast.Call) and v.func in refs]
    if not uses or {v.func for v in uses} != refs:
        return
    if all(len(v.args) == 1 and not v.keywords and isinstance(v.args[0], ast.Name)
           and v.args[0].id in literals and literals[v.args[0].id].lineno < v.lineno
           and _simple_fields(literals[v.args[0].id].value.value, fmt.keywords)
           for v in uses):
        yield call


def _fixed_format_calls(module):
    """仅接受函数体直接赋值的固定模板和全部为字符串常量的格式化片段。"""
    result = set()
    scopes = [s for s in module.body if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))]
    for cls in module.body:
        if isinstance(cls, ast.ClassDef):
            scopes.extend(s for s in cls.body if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)))
    for scope in scopes:
        literals = {
            stmt.targets[0].id: stmt for stmt in scope.body
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name) and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        }
        if not literals:
            continue
        for node in ast.walk(scope):
            for name in _python_bindings(node):
                if name in literals and node is not literals[name].targets[0]:
                    literals.pop(name)
        if not literals:
            continue
        result.update(_closed_query_calls(scope, literals))
        for stmt in scope.body:
            if any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef,
                                  ast.Lambda, ast.GeneratorExp, ast.ListComp, ast.SetComp,
                                  ast.DictComp)) for n in ast.walk(stmt)):
                continue
            for call in ast.walk(stmt):
                if (not isinstance(call, ast.Call) or not isinstance(call.func, ast.Attribute)
                        or call.func.attr != 'execute' or len(call.args) != 2 or call.keywords
                        or not isinstance(call.args[1], (ast.List, ast.Tuple))):
                    continue
                fmt = call.args[0]
                if (isinstance(fmt, ast.Call) and isinstance(fmt.func, ast.Attribute)
                        and fmt.func.attr == 'format' and isinstance(fmt.func.value, ast.Name)
                        and fmt.func.value.id in literals
                        and literals[fmt.func.value.id].lineno < stmt.lineno
                        and not fmt.args and fmt.keywords
                        and all(k.arg and isinstance(k.value, ast.Constant)
                                and isinstance(k.value.value, str) for k in fmt.keywords)):
                    template = literals[fmt.func.value.id].value.value
                    if _simple_fields(template, fmt.keywords):
                        result.add(call)
    return result


def _direct_imports(module, names, method):
    """文件顶层的直接导入。发现同名绑定、通配导入或方法覆盖就放弃。"""
    imports = {}
    for stmt in module.body:
        if isinstance(stmt, ast.Import):
            prefix = ''
        elif isinstance(stmt, ast.ImportFrom) and not stmt.level and stmt.module:
            prefix = stmt.module + '.'
        else:
            continue
        for alias in stmt.names:
            if prefix + alias.name in names:
                if any(entry[2] == prefix + alias.name for entry in imports.values()):
                    return {}
                imports[alias.asname or alias.name] = (alias, stmt.lineno, prefix + alias.name)
    if not imports:
        return {}
    receivers = ({n.value for n in ast.walk(module) if isinstance(n, ast.Attribute)}
                 if method else {n.func for n in ast.walk(module) if isinstance(n, ast.Call)})
    for node in ast.walk(module):
        # 导入对象被转交给别名、动态改写函数等，无法再证明方法身份。
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node not in receivers:
            imports.pop(node.id, None)
        if not method and isinstance(node, ast.Attribute) and not isinstance(node.ctx, ast.Load):
            if any(entry[2].rsplit('.', 1)[-1] == node.attr for entry in imports.values()):
                return {}
        for name in _python_bindings(node):
            if name == '*':
                return {}
            if name in imports and imports[name][0] is not node:
                imports.pop(name)
        if (isinstance(node, ast.Attribute) and node.attr == method
                and isinstance(node.value, ast.Name) and not isinstance(node.ctx, ast.Load)):
            imports.pop(node.value.id, None)
    return imports


def _ambiguous_execute_calls(module):
    """在参数展开前识别不符合双参数绑定契约的调用及本文件的自定义接收者。"""
    nodes = list(ast.walk(module))
    classes = {n.name for n in nodes if isinstance(n, ast.ClassDef)}
    parents = {child: n for n in nodes for child in ast.iter_child_nodes(n)}
    scopes = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.Module)

    def owner(node):
        while not isinstance(node, scopes):
            node = parents[node]
        return node

    bindings = {}
    for node in nodes:
        if not isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr, ast.arg,
                                 ast.Global, ast.Nonlocal)):
            continue
        custom = bindings.setdefault(owner(node), set())
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if (isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name)
                    and node.value.func.id in classes):
                custom.update(t.id for t in targets if isinstance(t, ast.Name))
        annotation = getattr(node, 'annotation', None)
        if ((isinstance(annotation, ast.Name) and annotation.id in classes)
                or (isinstance(annotation, ast.Constant) and annotation.value in classes)):
            if isinstance(node, ast.arg):
                custom.add(node.arg)
            elif isinstance(node.target, ast.Name):
                custom.add(node.target.id)
        if isinstance(node, (ast.Global, ast.Nonlocal)):
            custom.update(node.names)
    for call in nodes:
        if (not isinstance(call, ast.Call) or not isinstance(call.func, ast.Attribute)
                or call.func.attr != 'execute'):
            continue
        receiver = call.func.value
        scope = owner(call)
        custom = set(bindings.get(scope, ()))
        while scope is not module:
            scope = owner(parents[scope])
            custom.update(bindings.get(scope, ()))
        if (not isinstance(receiver, ast.Name) or receiver.id in custom
                or len(call.args) + len(call.keywords) != 2 or not call.args
                or any(k.arg not in ('params', 'parameters') for k in call.keywords)
                or any(isinstance(n, ast.Starred) or (isinstance(n, ast.Dict) and None in n.keys)
                       for arg in [*call.args, *call.keywords] for n in ast.walk(arg))
                or (isinstance(call.args[0], ast.Name) and call.args[0].id in custom)):
            yield call


def _bound_text_calls(module):
    """识别 SQLAlchemy 固定文本和独立的命名绑定，保留遮蔽及动态语句。"""
    imports = _direct_imports(module, {'sqlalchemy'}, 'text')
    if not imports:
        return set()

    result = set()
    for call in ast.walk(module):
        if (not isinstance(call, ast.Call) or not isinstance(call.func, ast.Attribute)
                or call.func.attr != 'execute' or len(call.args) != 2 or call.keywords):
            continue
        query, values = call.args
        if (not isinstance(query, ast.Call) or not isinstance(query.func, ast.Attribute)
                or query.func.attr != 'text' or not isinstance(query.func.value, ast.Name)
                or query.func.value.id not in imports
                or imports[query.func.value.id][1] >= call.lineno
                or len(query.args) != 1 or query.keywords
                or not isinstance(query.args[0], ast.Constant)
                or not isinstance(query.args[0].value, str)
                or not isinstance(values, ast.Dict) or not values.keys):
            continue
        keys = {k.value for k in values.keys if isinstance(k, ast.Constant)
                and isinstance(k.value, str) and k.value.isidentifier()}
        if len(keys) == len(values.keys) and keys == set(re.findall(
                r'(?<![:\w\\]):(\w+)\b', query.args[0].value)):
            result.add(call)
    return result


class Normalizer:
    """Converts stdlib ``ast`` module output into UnifiedNode / UnifiedEdge lists.

    Usage::

        norm = Normalizer()
        file_node, nodes, edges = norm.normalize(
            ast_nodes=ast.parse(code),
            file_path="/path/to/file.py",
            source_content="...",
        )
    """

    language = "python"

    def normalize(
        self,
        ast_nodes: ast.Module,
        file_path: str,
        source_content: str | None = None,
    ) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
        """Convert Python ast.Module to unified graph data.

        Args:
            ast_nodes: ``ast.Module`` from ``ast.parse()``.
            file_path: Absolute path to the Python file.
            source_content: Optional source text for content_hash.

        Returns:
            A 3-tuple:
            - file_node dict (label, name, lineno, language, attrs)
            - nodes list (non-file node dicts)
            - edges list (label, source, target, attrs)
        """
        self._exception_bindings = None
        self._try_names = {}
        self._subject_parts = None
        self._comparison_source = source_content or ""
        self._comparison_lines = None

        # File node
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

        from core.graph.semantic_contract import EXPRESSION_ROLES, expression_slot

        def _add_node(node_dict: dict[str, Any]) -> int:
            pos = len(nodes)
            attrs = node_dict.get('attrs', {})
            if attrs.get('raw_type') in EXPRESSION_ROLES:
                attrs['expression_position'] = pos
            nodes.append(node_dict)
            return pos

        def _add_edge(edge_dict: dict[str, Any]) -> None:
            if edge_dict['label'] == 'ast':
                parent = edge_dict['source']
                if nodes[parent].get('attrs', {}).get('raw_type') in EXPRESSION_ROLES:
                    attrs = edge_dict['attrs']
                    child = nodes[edge_dict['target']].setdefault('attrs', {})
                    child['expression_owner'] = expression_slot(parent, attrs['role'], attrs.get('index', ''))
            edges.append(edge_dict)

        # file_node at position 0
        file_pos = _add_node(file_node)

        # Context stack: (node_position, node_label)
        ctx_stack: list[tuple[int, str]] = [(file_pos, NodeLabel.FILE.value)]

        # 列表和参数展开前核对完整调用，按文件隔离导入信息。
        self._bound_text_calls = set()
        self._ambiguous_execute = set()
        self._key_types = {}
        self._module_imports = {}
        self._methods = {}
        self._receiver_targets = {}
        self._callable_bindings = {}
        self._receiver_kinds = receiver_kinds(ast_nodes, self._methods, self._receiver_targets, self._callable_bindings) if isinstance(ast_nodes, ast.Module) else {}
        if isinstance(ast_nodes, ast.Module):
            if any(isinstance(n, ast.Raise) for n in ast.walk(ast_nodes)):
                self._exception_bindings = {name for n in ast.walk(ast_nodes) for name in _python_bindings(n)}
            self._bound_text_calls = _bound_text_calls(ast_nodes)
            self._key_types = _direct_imports(ast_nodes, {'opaque_keys.edx.keys.CourseKey'}, 'from_string')
            self._module_imports = _direct_imports(ast_nodes, {'importlib.import_module'}, None)
        if isinstance(ast_nodes, ast.Module) and (
                not isinstance(source_content, str) or 'execute' in source_content):
            self._bound_text_calls.update(_fixed_format_calls(ast_nodes))
            self._ambiguous_execute.update(_ambiguous_execute_calls(ast_nodes))
            self._bound_text_calls.difference_update(self._ambiguous_execute)
        # Extract .body as top-level statements
        top_stmts = ast_nodes.body if hasattr(ast_nodes, "body") else []
        top_idx = 0
        for stmt in top_stmts:
            self._walk_node(
                ast_node=stmt,
                add_node=_add_node,
                add_edge=_add_edge,
                ctx_stack=ctx_stack,
                file_path=file_path,
                depth=top_idx,
            )
            top_idx += 1

        assert nodes[0] is file_node
        return file_node, nodes[1:], edges

    # ===================================================================
    # Walk dispatch
    # ===================================================================

    def _walk_node(
        self,
        ast_node: Any,
        add_node,
        add_edge,
        ctx_stack: list[tuple[int, str]],
        file_path: str,
        depth: int,
    ) -> int | None:
        """Main walker — dispatches to specialised handlers."""
        if ast_node is None:
            return None

        # ---- Attribute → member edge pattern (handled first) ----------
        if isinstance(ast_node, ast.Attribute):
            return self._walk_attribute(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )

        # ---- Subscript → 容器下标 ----------------
        if isinstance(ast_node, ast.Slice):
            slots = ('lower', 'upper', 'step')
            present = [key for key in slots if getattr(ast_node, key) is not None]
            pos = add_node({"label": "operator", "name": ":", "language": self.language,
                            "lineno": ast_node.lineno,
                            "attrs": {"type": "slice", "raw_type": "Slice", "slice_slots": ",".join(present)}})
            for key in present:
                child = self._expression_root(getattr(ast_node, key), add_node, add_edge,
                                              ctx_stack, file_path, depth)
                self._ast_edge(add_edge, pos, child, key, {"index": slots.index(key)})
            return pos
        if isinstance(ast_node, ast.Subscript):
            return self._walk_subscript(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )

        # ---- Class ----------------------------------------------------
        if isinstance(ast_node, ast.ClassDef):
            return self._walk_class(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )

        # ---- Function / AsyncFunction / Lambda ------------------------
        if isinstance(ast_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return self._walk_function(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )
        if isinstance(ast_node, ast.Lambda):
            return self._walk_lambda(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )

        # ---- Import / ImportFrom ---------------------------------------
        if isinstance(ast_node, (ast.Import, ast.ImportFrom)):
            return self._walk_import(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )

        # ---- Global / Nonlocal -----------------------------------------
        if isinstance(ast_node, (ast.Global, ast.Nonlocal)):
            return self._walk_global(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )

        # ---- Branch nodes ---------------------------------------------
        if isinstance(ast_node, ast.If):
            return self._walk_if(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )
        if isinstance(ast_node, ast.IfExp):
            return self._walk_ifexp(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )
        if isinstance(ast_node, ast.While):
            return self._walk_while(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )
        if isinstance(ast_node, (ast.For, ast.AsyncFor)):
            return self._walk_for(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )
        if isinstance(ast_node, (ast.Try, getattr(ast, "TryStar", ast.Try))):
            return self._walk_try(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )
        # Fix 192a (CVE-2026-40114): With / AsyncWith statement
        if isinstance(ast_node, (ast.With, ast.AsyncWith)):
            return self._walk_with(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )
        if isinstance(ast_node, ast.Match):
            return self._walk_match(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )
        # ---- Operators -------------------------------------------------
        if isinstance(ast_node, ast.Compare):
            return self._walk_compare(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )
        if isinstance(ast_node, ast.BoolOp):
            return self._walk_boolop(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )
        if isinstance(ast_node, ast.BinOp):
            return self._walk_binop(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )
        if isinstance(ast_node, ast.UnaryOp):
            return self._walk_unaryop(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )
        if isinstance(ast_node, ast.Delete):
            pos = add_node({"label": NodeLabel.OPERATOR.value, "name": "del",
                            "lineno": ast_node.lineno, "language": self.language,
                            "attrs": {"type": "delete", "raw_type": "Delete"}})
            self._own_edge(add_edge, ctx_stack, pos, depth)
            for index, target in enumerate(ast_node.targets):
                item = self._walk_node(target, add_node, add_edge, ctx_stack, file_path, index)
                if item is not None:
                    self._ast_edge(add_edge, pos, item, "target", {"index": index})
            return pos
        if isinstance(ast_node, (ast.Assign, ast.AnnAssign)):
            return self._walk_assign(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )
        if isinstance(ast_node, ast.AugAssign):
            return self._walk_augassign(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )
        if isinstance(ast_node, ast.Call):
            return self._walk_call(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )

        # ---- Control flow ---------------------------------------------
        if isinstance(ast_node, ast.Return):
            return self._walk_return(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )
        if isinstance(ast_node, ast.Raise):
            return self._walk_raise(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )
        if isinstance(ast_node, ast.Break):
            return self._walk_break(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )
        if isinstance(ast_node, ast.Continue):
            return self._walk_continue(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )
        if isinstance(ast_node, ast.Yield):
            return self._walk_yield(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )
        if isinstance(ast_node, ast.YieldFrom):
            return self._walk_yield_from(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )
        if isinstance(ast_node, ast.Await):
            return self._walk_await(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )

        # ---- Container literals & comprehensions (Fix 117b/117c) -----
        if isinstance(ast_node, (ast.Dict, ast.List, ast.Tuple, ast.Set)):
            return self._walk_container_literal(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )
        if isinstance(ast_node, (ast.ListComp, ast.SetComp, ast.DictComp,
                                 ast.GeneratorExp)):
            return self._walk_comprehension(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )

        # ---- F-string (JoinedStr) with interpolation DFG ---------------
        if isinstance(ast_node, ast.JoinedStr):
            return self._walk_joinedstr(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )

        # ---- Starred expression (Fix 194f, CVE-2026-5366 Prefect) ------
        # ``f(*argv)`` / ``["git", "fetch", *self._paths]``: the unpacked
        # operand carries the taint.  ast.Starred has no dedicated walker
        # and used to hit the generic fallback, which creates the operand
        # node but returns None — so the call never got an ast[arg] edge to
        # it and the operand stayed an edge-less orphan (the terminal
        # ``asyncio.create_subprocess_exec(*command, ...)`` sink of the
        # Prefect chain could never see the tainted argv; neither could
        # ``["git", "sparse-checkout", "set", *self._directories]``).
        # Unwrap to the operand.
        if isinstance(ast_node, ast.Starred):
            return self._walk_node(
                ast_node.value, add_node, add_edge, ctx_stack, file_path, depth,
            )

        # ---- Named expression / walrus (Fix 197a, CVE-2026-42858) -----
        # ``if url := request.data.get('url'):`` assigns AND is the test
        # expression.  ast.NamedExpr had no walker and hit the generic
        # fallback, which creates the target identifier and the value
        # call but returns None: the ``if`` got no ast[condition] edge
        # (its name degraded to "NamedExpr"), the target stayed an
        # edge-less orphan and every later use of the variable was
        # unreachable (the Open edX ``get_metadata_xml_from_url(url)`` sink
        # of enterprise_customer_sso_configuration.py parked at "unresolved
        # entry parameter" while the same ``request_data.get(...)`` on a
        # plain assignment resolved code=1 one line above).  Model it as an
        # assign operator so DFG builder #1 (RHS -> LHS) carries the value
        # into the target and the branch gets its condition edge.
        if isinstance(ast_node, ast.NamedExpr):
            return self._walk_namedexpr(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )

        # ---- Leaf nodes -----------------------------------------------
        if isinstance(ast_node, ast.Name):
            return self._walk_name(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )
        if isinstance(ast_node, ast.Constant):
            return self._walk_constant(
                ast_node, add_node, add_edge, ctx_stack, file_path, depth,
            )

        # ---- Fallback: walk child fields ------------------------------
        return self._walk_children(
            ast_node, add_node, add_edge, ctx_stack, file_path, depth,
        )

    # ===================================================================
    # Leaf helpers
    # ===================================================================

    def _emit_identifier(self, add_node, name: str, lineno: int,
                         id_type: IdentifierType, file_path: str, flow=None) -> int:
        pos = add_node({
            "label": NodeLabel.IDENTIFIER.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": id_type.value,
                **(flow or {}),
                "file_path": file_path,
            },
        })
        return pos

    def _emit_const(self, add_node, name: str, lineno: int,
                    const_type: ConstType) -> int:
        pos = add_node({
            "label": NodeLabel.CONST.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": const_type.value,
            },
        })
        return pos

    def _own_edge(self, add_edge, ctx_stack, pos, depth):
        ctx = ctx_stack[-1] if ctx_stack else None
        if ctx:
            add_edge({
                "label": EdgeLabel.OWN.value,
                "source": ctx[0],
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
    # Class
    # ===================================================================

    def _walk_class(self, node: ast.ClassDef, add_node, add_edge,
                    ctx_stack, file_path, depth) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0
        end_lineno = node.end_lineno if hasattr(node, "end_lineno") else 0

        pos = add_node({
            "label": NodeLabel.CLASS.value,
            "name": node.name,
            "lineno": lineno,
            "end_lineno": end_lineno,
            "language": self.language,
            "attrs": {
                "fullname": node.name,
                "type": ClassType.CLASS.value,
                "raw_type": "ClassDef",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # CRG edges for bases
        for base in node.bases:
            base_name = self._expr_text(base)
            if base_name:
                parent_pos = add_node({
                    "label": NodeLabel.CLASS.value,
                    "name": base_name,
                    "lineno": 0,
                    "language": self.language,
                    "attrs": {
                        "fullname": base_name,
                        "type": ClassType.CLASS.value,
                        "is_external": True,
                    },
                })
                add_edge({
                    "label": EdgeLabel.CRG.value,
                    "source": pos,
                    "target": parent_pos,
                    "attrs": {"type": CrgType.EXTENDS.value},
                })
            else:
                # Walk the base expression for side effects
                self._walk_node(
                    base, add_node, add_edge, ctx_stack, file_path, 0,
                )

        # Walk decorators → ANNOTATION nodes
        for dec_idx, dec in enumerate(node.decorator_list):
            ann_name = ""
            if isinstance(dec, ast.Call):
                if isinstance(dec.func, ast.Name):
                    ann_name = dec.func.id
                elif isinstance(dec.func, ast.Attribute):
                    ann_name = self._expr_text(dec.func)
                else:
                    ann_name = "<decorator>"
            elif isinstance(dec, ast.Name):
                ann_name = dec.id
            elif isinstance(dec, ast.Attribute):
                ann_name = self._expr_text(dec)
            else:
                ann_name = "<decorator>"
            ann_pos = add_node({
                "label": NodeLabel.ANNOTATION.value,
                "name": ann_name,
                "lineno": dec.lineno if hasattr(dec, "lineno") else 0,
                "language": self.language,
                "attrs": {"raw_type": "Decorator"},
            })
            add_edge({
                "label": EdgeLabel.OWN.value,
                "source": pos,
                "target": ann_pos,
                "attrs": {"index": dec_idx},
            })
            # Also walk the decorator expression for deeper analysis
            self._walk_node(dec, add_node, add_edge, ctx_stack, file_path, 0)

        # Push context, walk body
        ctx_stack.append((pos, NodeLabel.CLASS.value))
        for idx, child in enumerate(node.body):
            self._walk_node(child, add_node, add_edge, ctx_stack, file_path, idx)
        ctx_stack.pop()

        return pos

    # ===================================================================
    # Function / AsyncFunction
    # ===================================================================

    def _walk_function(self, node, add_node, add_edge,
                       ctx_stack, file_path, depth) -> int:
        name = node.name
        lineno = node.lineno if hasattr(node, "lineno") else 0
        end_lineno = node.end_lineno if hasattr(node, "end_lineno") else 0
        is_async = isinstance(node, ast.AsyncFunctionDef)

        # Build signature
        params = declarations(node.args)
        signature = f"{name}({display(params)})"
        if node.returns:
            ret_text = self._expr_text(node.returns)
            signature += f" -> {ret_text}"

        func_type = FunctionType.FUNCTION.value
        raw_type = "AsyncFunctionDef" if is_async else "FunctionDef"
        method_kind = ""
        if ctx_stack[-1][1] == NodeLabel.CLASS.value:
            method_kind = self._methods.get(node, "unknown" if node.decorator_list else "instance")

        pos = add_node({
            "label": NodeLabel.FUNCTION.value,
            "name": name,
            "lineno": lineno,
            "end_lineno": end_lineno,
            "language": self.language,
            "attrs": {
                "syntax_origin": f"{node.lineno}:{node.col_offset}",
                "fullname": name,
                "type": func_type,
                "signature": signature,
                "method_kind": method_kind,
                "file_path": file_path,
                "raw_type": raw_type,
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk decorators → ANNOTATION nodes
        for dec_idx, dec in enumerate(node.decorator_list):
            ann_name = ""
            if isinstance(dec, ast.Call):
                if isinstance(dec.func, ast.Name):
                    ann_name = dec.func.id
                elif isinstance(dec.func, ast.Attribute):
                    ann_name = self._expr_text(dec.func)
                else:
                    ann_name = "<decorator>"
            elif isinstance(dec, ast.Name):
                ann_name = dec.id
            elif isinstance(dec, ast.Attribute):
                ann_name = self._expr_text(dec)
            else:
                ann_name = "<decorator>"
            ann_sig = ""
            if (isinstance(dec, ast.Call) and dec.args
                    and isinstance(dec.args[0], ast.Constant)
                    and isinstance(dec.args[0].value, str)):
                # Fix 91 (CVE-2026-33078 roxy-wi): keep the decorator's first
                # string argument on the annotation node.  For framework
                # routers (@bp.route('/section/haproxy/<server_ip>/save')) this
                # is the URL rule whose <var> segments bind view-function
                # parameters — knowledge_bridge marks those as HTTP sources.
                ann_sig = dec.args[0].value
            ann_pos = add_node({
                "label": NodeLabel.ANNOTATION.value,
                "name": ann_name,
                "lineno": dec.lineno if hasattr(dec, "lineno") else 0,
                "language": self.language,
                "attrs": {"raw_type": "Decorator", "signature": ann_sig},
            })
            add_edge({
                "label": EdgeLabel.OWN.value,
                "source": pos,
                "target": ann_pos,
                "attrs": {"index": dec_idx},
            })
            # Also walk the decorator expression for deeper analysis
            self._walk_node(dec, add_node, add_edge, ctx_stack, file_path, 0)

        if any(isinstance(stmt, _TRY_TYPES + (ast.Match,)) for stmt in node.body):
            flow = _ExceptionFlow(self)
            flow.annotate(node.body, self._try_names)

        # Push context, walk parameters then body
        ctx_stack.append((pos, NodeLabel.FUNCTION.value))

        # Parameters
        self._walk_parameters(params, pos, add_node, add_edge, node)
        body_offset = len(params)
        for child_idx, child in enumerate(node.body):
            self._walk_node(
                child, add_node, add_edge, ctx_stack, file_path,
                body_offset + child_idx,
            )

        ctx_stack.pop()
        return pos

    # ===================================================================
    # Lambda
    # ===================================================================

    def _walk_lambda(self, node: ast.Lambda, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0

        params = declarations(node.args)
        name = f"<lambda>({display(params)})"

        pos = add_node({
            "label": NodeLabel.FUNCTION.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "syntax_origin": f"{node.lineno}:{node.col_offset}",
                "fullname": name,
                "type": FunctionType.LAMBDA.value,
                "signature": name,
                "file_path": file_path,
                "raw_type": "Lambda",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        ctx_stack.append((pos, NodeLabel.FUNCTION.value))

        self._walk_parameters(params, pos, add_node, add_edge, node)
        body_offset = len(params)
        self._walk_node(
            node.body, add_node, add_edge, ctx_stack, file_path, body_offset,
        )

        ctx_stack.pop()
        return pos

    # ===================================================================
    # Parameter
    # ===================================================================

    def _walk_parameters(self, params, owner, add_node, add_edge, declaration):
        for index, param in enumerate(params):
            arg, default = param.arg, param.default
            text = ast.unparse(default) if default is not None else ""
            origin = f"{arg.lineno}:{arg.col_offset}" if default is not None else ""
            expression = ast.dump(default) if default is not None else ""
            span = (f"{default.lineno}:{default.col_offset}:{default.end_lineno}:{default.end_col_offset}"
                    if default is not None else "")
            pos = add_node({
                "label": NodeLabel.PARAMETER.value,
                "name": arg.arg,
                "lineno": arg.lineno,
                "end_lineno": arg.end_lineno,
                "language": self.language,
                "attrs": {
                    "type_hint": self._expr_text(arg.annotation) if arg.annotation else "",
                    "syntax_slot": f"{declaration.lineno}:{declaration.col_offset}:{index}:{arg.lineno}:{arg.col_offset}",
                    "col_offset": arg.col_offset,
                    "default_ast": expression,
                    "default_span": span,
                    "parameter_kind": param.kind,
                    "default_state": param.default_state,
                    "default_origin": origin,
                    "default_value": text,
                },
            })
            add_edge({"label": EdgeLabel.OWN.value, "source": owner, "target": pos,
                      "attrs": {"index": index}})
            if default is None:
                continue
            # 默认项在定义处求值。保留原生表达式结构，不作为函数体或调用实参遍历。
            expr = add_node({
                "label": NodeLabel.DEFAULT_EXPRESSION.value,
                "name": text,
                "lineno": default.lineno,
                "end_lineno": default.end_lineno,
                "language": self.language,
                "attrs": {
                    "raw_type": type(default).__name__,
                    "expression_ast": expression,
                    "default_origin": origin,
                    "col_offset": default.col_offset,
                    "end_col_offset": default.end_col_offset,
                },
            })
            self._ast_edge(add_edge, pos, expr, AstRole.DEFAULT.value)

    # ===================================================================
    # Import / ImportFrom
    # ===================================================================

    def _walk_import(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0

        if isinstance(node, ast.ImportFrom):
            module = node.module or ""
            imp_type = ImportType.FROM_IMPORT
            frg_type = FrgType.FROM_IMPORT
            names_str = ", ".join(a.name for a in node.names)
            name = names_str
            if module:
                name = f"from {module} import {names_str}"
        else:
            module = ""
            imp_type = ImportType.IMPORT
            frg_type = FrgType.IMPORT
            names_str = ", ".join(a.name for a in node.names)
            name = names_str

        pos = add_node({
            "label": NodeLabel.IMPORT.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": imp_type.value,
                "fullname": module or name,
                "module": module,
                "names": [a.name for a in node.names],
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # DEPENDENCY node for file dependency tracking
        dep_modules = [a.name for a in node.names]
        if isinstance(node, ast.ImportFrom) and node.module:
            dep_modules = [node.module]
        for dep_name in dep_modules:
            dep_pos = add_node({
                "label": NodeLabel.DEPENDENCY.value,
                "name": dep_name,
                "lineno": lineno,
                "language": self.language,
                "attrs": {"source": dep_name},
            })
            add_edge({
                "label": EdgeLabel.FRG.value,
                "source": pos,
                "target": dep_pos,
                "attrs": {"type": frg_type.value},
            })

        # Walk individual import names for identifier nodes
        for alias in node.names:
            alias_name = alias.asname or alias.name
            id_pos = self._emit_identifier(
                add_node, name=alias_name, lineno=lineno,
                id_type=IdentifierType.VARIABLE, file_path=file_path,
            )
            add_edge({
                "label": EdgeLabel.AST.value,
                "source": pos,
                "target": id_pos,
                "attrs": {"role": "import_name"},
            })

        return pos

    # ===================================================================
    # Global / Nonlocal
    # ===================================================================

    def _walk_global(self, node, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0
        last_pos = None
        for idx, name in enumerate(node.names):
            pos = self._emit_identifier(
                add_node, name=name, lineno=lineno,
                id_type=IdentifierType.GLOBAL, file_path=file_path,
            )
            if pos is not None:
                self._own_edge(add_edge, ctx_stack, pos, depth)
                last_pos = pos
        return last_pos

    # ===================================================================
    # Branch: If / Elif / Else
    # ===================================================================

    def _walk_if(self, node: ast.If, add_node, add_edge,
                 ctx_stack, file_path, depth) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0
        end_lineno = node.end_lineno if hasattr(node, "end_lineno") else 0

        condition = self._expr_text(node.test)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": condition or "<if>",
            "lineno": lineno,
            "end_lineno": end_lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.IF.value,
                "condition": condition,
                "raw_type": "If",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk condition
        cond_pos = self._walk_node(
            node.test, add_node, add_edge, ctx_stack, file_path, 0,
        )
        if cond_pos is not None:
            self._ast_edge(add_edge, pos, cond_pos, AstRole.CONDITION.value)

        # Walk body (iftrue branch)
        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        for idx, child in enumerate(node.body):
            self._walk_node(child, add_node, add_edge, ctx_stack, file_path, idx)
        ctx_stack.pop()

        # Handle orelse: if it's a single If node → elif chain
        # If it's a list of statements → else
        if node.orelse:
            if len(node.orelse) == 1 and isinstance(node.orelse[0], ast.If):
                # elif chain
                self._walk_elif_chain(pos, node.orelse[0],
                                      add_node, add_edge, ctx_stack, file_path)
            else:
                # else branch — create branch node as ast[iffalse] child of if
                else_pos = add_node({
                    "label": NodeLabel.BRANCH.value,
                    "name": "<else>",
                    "lineno": lineno,
                    "language": self.language,
                    "attrs": {
                        "type": BranchType.ELSE.value,
                        "condition": "",
                        "raw_type": "Else",
                    },
                })
                # Connect else to if via ast[iffalse]
                self._ast_edge(add_edge, pos, else_pos, AstRole.IFFALSE.value)

                # Walk else body under else branch context
                ctx_stack.append((else_pos, NodeLabel.BRANCH.value))
                for idx, child in enumerate(node.orelse):
                    self._walk_node(
                        child, add_node, add_edge, ctx_stack, file_path, idx,
                    )
                ctx_stack.pop()

        return pos

    def _walk_elif_chain(self, parent_pos, elif_node, add_node, add_edge,
                         ctx_stack, file_path):
        """Handle Python elif chain (If node in orelse)."""
        elif_cond = self._expr_text(elif_node.test)
        elif_pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": elif_cond,
            "lineno": elif_node.lineno if hasattr(elif_node, "lineno") else 0,
            "language": self.language,
            "attrs": {
                "type": BranchType.ELIF.value,
                "condition": elif_cond,
                "raw_type": "Elif",
            },
        })
        self._ast_edge(add_edge, parent_pos, elif_pos, AstRole.IFFALSE.value)

        condition = self._walk_node(elif_node.test, add_node, add_edge, ctx_stack, file_path, 0)
        if condition is not None:
            self._ast_edge(add_edge, elif_pos, condition, AstRole.CONDITION.value)

        # Walk elif body
        ctx_stack.append((elif_pos, NodeLabel.BRANCH.value))
        for idx, child in enumerate(elif_node.body):
            self._walk_node(child, add_node, add_edge, ctx_stack, file_path, idx)
        ctx_stack.pop()

        # Handle next elif or else
        if elif_node.orelse:
            if len(elif_node.orelse) == 1 and isinstance(elif_node.orelse[0], ast.If):
                self._walk_elif_chain(elif_pos, elif_node.orelse[0],
                                       add_node, add_edge, ctx_stack, file_path)
            else:
                # else block
                else_pos = add_node({
                    "label": NodeLabel.BRANCH.value,
                    "name": "<else>",
                    "lineno": elif_node.lineno if hasattr(elif_node, "lineno") else 0,
                    "language": self.language,
                    "attrs": {
                        "type": BranchType.ELSE.value,
                        "condition": "",
                        "raw_type": "Else",
                    },
                })
                self._ast_edge(add_edge, elif_pos, else_pos, AstRole.IFFALSE.value)
                ctx_stack.append((else_pos, NodeLabel.BRANCH.value))
                for idx, child in enumerate(elif_node.orelse):
                    self._walk_node(child, add_node, add_edge, ctx_stack, file_path, idx)
                ctx_stack.pop()

    # ===================================================================
    # Branch: Ternary (IfExp)
    # ===================================================================

    def _walk_ifexp(self, node: ast.IfExp, add_node, add_edge,
                    ctx_stack, file_path, depth) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0

        condition = self._expr_text(node.test)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": condition or "<ternary>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.TERNARY.value,
                "condition": condition,
                "raw_type": "IfExp",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # condition
        cond_pos = self._walk_node(
            node.test, add_node, add_edge, ctx_stack, file_path, 0,
        )
        if cond_pos is not None:
            self._ast_edge(add_edge, pos, cond_pos, AstRole.CONDITION.value)

        # body → role=iftrue
        body_pos = self._walk_node(
            node.body, add_node, add_edge, ctx_stack, file_path, 0,
        )
        if body_pos is not None:
            self._ast_edge(add_edge, pos, body_pos, "iftrue")

        # orelse → role=iffalse
        else_pos = self._walk_node(
            node.orelse, add_node, add_edge, ctx_stack, file_path, 0,
        )
        if else_pos is not None:
            self._ast_edge(add_edge, pos, else_pos, "iffalse")

        return pos

    # ===================================================================
    # Branch: While
    # ===================================================================

    def _walk_while(self, node: ast.While, add_node, add_edge,
                   ctx_stack, file_path, depth) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0
        end_lineno = node.end_lineno if hasattr(node, "end_lineno") else 0

        condition = self._expr_text(node.test)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": condition or "<while>",
            "lineno": lineno,
            "end_lineno": end_lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.WHILE.value,
                "condition": condition,
                "raw_type": "While",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # condition
        cond_pos = self._walk_node(
            node.test, add_node, add_edge, ctx_stack, file_path, 0,
        )
        if cond_pos is not None:
            self._ast_edge(add_edge, pos, cond_pos, AstRole.CONDITION.value)

        # body
        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        for idx, child in enumerate(node.body):
            self._walk_node(child, add_node, add_edge, ctx_stack, file_path, idx)

        # orelse (else on while)
        if node.orelse:
            else_pos = add_node({
                "label": NodeLabel.BRANCH.value,
                "name": "<else>",
                "lineno": lineno,
                "language": self.language,
                "attrs": {
                    "type": BranchType.ELSE.value,
                    "condition": "",
                    "raw_type": "Else",
                },
            })
            ctx_stack.append((else_pos, NodeLabel.BRANCH.value))
            for idx, child in enumerate(node.orelse):
                self._walk_node(
                    child, add_node, add_edge, ctx_stack, file_path, idx,
                )
            ctx_stack.pop()

        ctx_stack.pop()
        return pos

    # ===================================================================
    # Branch: For / AsyncFor
    # ===================================================================

    def _walk_for(self, node, add_node, add_edge,
                  ctx_stack, file_path, depth) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0
        end_lineno = node.end_lineno if hasattr(node, "end_lineno") else 0
        is_async = isinstance(node, ast.AsyncFor)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": "<for>",
            "lineno": lineno,
            "end_lineno": end_lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.FOR.value,
                "condition": "",
                "raw_type": "AsyncFor" if is_async else "For",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk target and iter
        # Fix 94 (CVE-2026-29080): tuple/list loop targets
        # (`for key, value in d.items():`) fell through the generic
        # _walk_children fallback, which emits the element identifier
        # nodes but returns None — so the for-branch never got an
        # ast[LHS] edge to ANY target element and the loop variables
        # were taint islands (rucio FilterEngine dict-iteration SQLi
        # died exactly here).  Walk each element explicitly and give
        # every leaf target an ast[LHS] edge; simple Name targets keep
        # the original single-walk shape.
        _targets = [node.target]
        if isinstance(node.target, (ast.Tuple, ast.List)):
            _targets = list(node.target.elts)
        for _tgt in _targets:
            target_pos = self._walk_node(
                _tgt, add_node, add_edge, ctx_stack, file_path, 0,
            )
            if target_pos is not None:
                self._ast_edge(add_edge, pos, target_pos, AstRole.LHS.value)

        iter_pos = self._walk_node(
            node.iter, add_node, add_edge, ctx_stack, file_path, 0,
        )
        if iter_pos is not None:
            self._ast_edge(add_edge, pos, iter_pos, AstRole.RHS.value)

        # body
        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        for idx, child in enumerate(node.body):
            self._walk_node(child, add_node, add_edge, ctx_stack, file_path, idx)

        # orelse (else on for)
        if node.orelse:
            else_pos = add_node({
                "label": NodeLabel.BRANCH.value,
                "name": "<else>",
                "lineno": lineno,
                "language": self.language,
                "attrs": {
                    "type": BranchType.ELSE.value,
                    "condition": "",
                    "raw_type": "Else",
                },
            })
            ctx_stack.append((else_pos, NodeLabel.BRANCH.value))
            for idx, child in enumerate(node.orelse):
                self._walk_node(
                    child, add_node, add_edge, ctx_stack, file_path, idx,
                )
            ctx_stack.pop()

        ctx_stack.pop()
        return pos

    # ===================================================================
    # Branch: With / AsyncWith  (Fix 192a, CVE-2026-40114)
    # ===================================================================

    def _walk_with(self, node, add_node, add_edge,
                   ctx_stack, file_path, depth) -> int:
        """With / AsyncWith statement.

        Before Fix 192a (CVE-2026-40114 PraisonAI jobs API SSRF) the
        statement had no handler and fell through ``_walk_children``:
        the context expression, the ``as`` target and the body were
        emitted as orphans of the enclosing scope — no ``<with>``
        node, no own edge, and above all NO definition edge from the
        context expression to the bound name.  ``async with
        httpx.AsyncClient(timeout=30.0) as client: await
        client.post(job.webhook_url, ...)`` therefore left ``client``
        with zero dfg in-edges, so the Fix 134 typed-receiver
        resolution (constructor reaching def → use stub → qualified
        alias) could never type it, the call stayed an unqualified
        ``client.post`` and the SSRF sink family (CVI 7004) never saw
        it (first scan task 9952: ``httpx.AsyncClient(...)`` itself
        was the only sink candidate in the chain).

        Shape mirrors ``<for>``: ast[RHS] → context expression,
        ast[LHS] → every ``as`` target leaf, plus the BINDING dfg edge
        (context expr → target) — the same definition edge the
        assignment form ``client = httpx.AsyncClient()`` carries.
        Multiple ``withitem``s (``with a() as x, b() as y:``) are
        each bound; a context-only item (no ``as``) gets no target.
        """
        lineno = node.lineno if hasattr(node, "lineno") else 0
        end_lineno = node.end_lineno if hasattr(node, "end_lineno") else 0
        is_async = isinstance(node, ast.AsyncWith)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": "<async with>" if is_async else "<with>",
            "lineno": lineno,
            "end_lineno": end_lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.WITH.value,
                "condition": "",
                "raw_type": "AsyncWith" if is_async else "With",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        for item in node.items:
            ctx_pos = self._walk_node(
                item.context_expr, add_node, add_edge, ctx_stack,
                file_path, 0,
            )
            if ctx_pos is not None:
                self._ast_edge(add_edge, pos, ctx_pos, AstRole.RHS.value)
            if item.optional_vars is None:
                continue
            # tuple targets (`with a() as (x, y):`) — walk each leaf like
            # the Fix 94 for-target handling so every bound name gets the
            # ast[LHS] edge and the binding dfg edge.
            _targets = [item.optional_vars]
            if isinstance(item.optional_vars, (ast.Tuple, ast.List)):
                _targets = list(item.optional_vars.elts)
            for _tgt in _targets:
                target_pos = self._walk_node(
                    _tgt, add_node, add_edge, ctx_stack, file_path, 0,
                )
                if target_pos is None:
                    continue
                self._ast_edge(add_edge, pos, target_pos, AstRole.LHS.value)
                if ctx_pos is not None:
                    add_edge({
                        "label": EdgeLabel.DFG.value,
                        "source": ctx_pos,
                        "target": target_pos,
                    })

        # body
        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        for idx, child in enumerate(node.body):
            self._walk_node(child, add_node, add_edge, ctx_stack, file_path, idx)
        ctx_stack.pop()
        return pos

    # ===================================================================
    # Branch: Try
    # ===================================================================

    def _builtin_type(self, expr):
        """只认未被绑定遮蔽的内建类型，不执行源程序。"""
        if not isinstance(expr, ast.Name) or self._exception_bindings is None:
            return None
        if expr.id in self._exception_bindings or "*" in self._exception_bindings:
            return None
        cls = vars(builtins).get(expr.id)
        return cls if isinstance(cls, type) else None

    def _builtin_exception(self, expr):
        cls = self._builtin_type(expr)
        return cls if cls is not None and issubclass(cls, BaseException) else None

    @staticmethod
    def _simple_write(stmt, local=False):
        if local and isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            return stmt.value is None or isinstance(stmt.value, ast.Constant)
        return isinstance(stmt, ast.Pass) or (
            isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Constant)
            and all(isinstance(t, ast.Name) for t in stmt.targets))

    def _caught_types(self, expr):
        if expr is None:
            return (BaseException,)
        items = expr.elts if isinstance(expr, ast.Tuple) else [expr]
        types = tuple(self._builtin_type(item) for item in items)
        return types if all(types) else None

    def _construction_error(self, expr):
        if isinstance(expr, ast.Call):
            if expr.keywords or not all(isinstance(a, ast.Constant) for a in expr.args):
                return None
            cls, count = self._builtin_exception(expr.func), len(expr.args)
        else:
            cls, count = self._builtin_exception(expr), 0
        if cls in (UnicodeDecodeError, UnicodeEncodeError, UnicodeTranslateError):
            if count != (4 if cls is UnicodeTranslateError else 5):
                return TypeError
        return None

    def _raise_outcome(self, expr):
        return self._construction_error(expr) or self._static_group(expr) or self._raised_type(expr)

    def _raised_type(self, exc):
        args = ()
        if isinstance(exc, ast.Call):
            if exc.keywords or not all(isinstance(a, ast.Constant) for a in exc.args):
                return None
            args = tuple(a.value for a in exc.args)
            exc = exc.func
        cls = self._builtin_exception(exc)
        if cls is OSError and 2 <= len(args) <= 5:
            import errno
            if type(args[0]) is not int or len(args) > 3:
                return None
            return {
                errno.ENOENT: FileNotFoundError, errno.EACCES: PermissionError,
                errno.EPERM: PermissionError, errno.EEXIST: FileExistsError,
                errno.EISDIR: IsADirectoryError, errno.ENOTDIR: NotADirectoryError,
                errno.EINTR: InterruptedError, errno.ETIMEDOUT: TimeoutError,
                errno.EPIPE: BrokenPipeError, errno.EAGAIN: BlockingIOError,
                errno.ECONNREFUSED: ConnectionRefusedError, errno.ECONNRESET: ConnectionResetError,
            }.get(args[0])
        if cls in (UnicodeDecodeError, UnicodeEncodeError, UnicodeTranslateError):
            return None
        if cls in (SyntaxError, IndentationError, TabError) and len(args) == 2:
            return None
        return cls

    def _static_group(self, expr):
        group = getattr(builtins, "ExceptionGroup", None)
        if (not group or not isinstance(expr, ast.Call)
                or self._builtin_exception(expr.func) not in (group, builtins.BaseExceptionGroup)
                or expr.keywords or len(expr.args) != 2):
            return None
        message, items = expr.args
        if not (isinstance(message, ast.Constant) and isinstance(message.value, str)
                and isinstance(items, (ast.List, ast.Tuple))):
            return None
        invalid = not items.elts
        members = set()
        for item in items.elts:
            # 构造实参先于组对象，先失败的成员不会作为组内的异常实例。
            if isinstance(item, ast.Constant) or self._builtin_exception(item):
                # 无效成员要等整个实参序列求值后才由组构造器拒绝。
                invalid = True
                continue
            if not isinstance(item, ast.Call):
                return None
            error = self._construction_error(item)
            if error:
                return error
            cls = self._raised_type(item)
            if not cls or issubclass(cls, builtins.BaseExceptionGroup):
                return None
            members.add(cls)
        if invalid:
            return ValueError
        if self._builtin_exception(expr.func) is group and not all(issubclass(c, Exception) for c in members):
            return TypeError
        return frozenset(members)

    def _known_cause(self, expr):
        if expr is None or isinstance(expr, ast.Constant) and expr.value is None:
            return True
        if isinstance(expr, ast.Call) and not expr.args and not expr.keywords:
            return self._builtin_exception(expr.func) in (ValueError, TypeError, RuntimeError, Exception, KeyError)
        return False

    def _handler_paths(self, node, local):
        if all(self._simple_write(stmt, local) for stmt in node.body):
            return "always", ["never"] * len(node.handlers)
        possible = ["possible"] * len(node.handlers)
        last = node.body[-1]
        if not isinstance(last, ast.Raise):
            return "possible", possible
        if not all(self._simple_write(stmt, local) for stmt in node.body[:-1]) or not self._known_cause(last.cause):
            return "never", possible
        raised = self._raise_outcome(last.exc)
        if raised is None or (isinstance(raised, type) and
                             issubclass(raised, getattr(builtins, "BaseExceptionGroup", ()))):
            return "never", possible
        star = not isinstance(node, ast.Try)
        remaining = raised if isinstance(raised, frozenset) else frozenset([raised])
        if not star and isinstance(raised, frozenset):
            remaining = frozenset([_group_type(raised)])
        paths = ["never"] * len(node.handlers)
        for i, handler in enumerate(node.handlers):
            caught = self._caught_types(handler.type)
            if caught is None:
                return "never", paths[:i] + possible[i:]
            if _invalid_handler(caught, star):
                break
            matched = {cls for cls in remaining if issubclass(cls, caught)}
            if matched:
                paths[i] = "always"
                remaining = remaining - matched
                if not star:
                    break
        return "never", paths

    def _walk_try(self, node: ast.Try, add_node, add_edge,
                  ctx_stack, file_path, depth) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0
        end_lineno = node.end_lineno if hasattr(node, "end_lineno") else 0

        local = next((label == NodeLabel.FUNCTION.value for _, label, *_ in reversed(ctx_stack)
                      if label in (NodeLabel.FUNCTION.value, NodeLabel.CLASS.value)), False)
        normal, handlers = self._handler_paths(node, local)
        # 每个可能中断的语句划分一次正常延续。右值先求值，完成后才写入。
        stages = []
        points = 0
        for stmt in node.body:
            if not self._simple_write(stmt, local):
                points += 1
            stages.append(points)
        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": "<try>",
            "lineno": lineno,
            "end_lineno": end_lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.TRY.value,
                "normal_exit": normal, "throw_points": points,
                "condition": "",
                "raw_type": type(node).__name__,
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # try body
        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        for idx, child in enumerate(node.body):
            if isinstance(child, (ast.Assign, ast.AnnAssign)):
                self._walk_assign(child, add_node, add_edge, ctx_stack, file_path, idx,
                                  completed_stage=stages[idx])
            else:
                self._walk_node(child, add_node, add_edge, ctx_stack, file_path, idx)

        for h_idx, handler in enumerate(node.handlers):
            self._walk_excepthandler(
                handler, add_node, add_edge, ctx_stack, file_path, len(node.body) + h_idx,
                reachable=handlers[h_idx],
            )

        if node.orelse:
            other = add_node({
                "label": NodeLabel.BRANCH.value, "name": "<else>",
                "lineno": node.orelse[0].lineno, "language": self.language,
                "attrs": {"type": BranchType.ELSE.value, "raw_type": "TryElse",
                          "reachable": normal},
            })
            self._own_edge(add_edge, ctx_stack, other, len(node.body) + len(node.handlers))
            ctx_stack.append((other, NodeLabel.BRANCH.value))
            for idx, child in enumerate(node.orelse):
                self._walk_node(child, add_node, add_edge, ctx_stack, file_path, idx)
            ctx_stack.pop()

        # finalbody
        if node.finalbody:
            finally_pos = add_node({
                "label": NodeLabel.BRANCH.value,
                "name": "<finally>",
                "lineno": lineno,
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
                "target": finally_pos,
                "attrs": {"index": len(node.body) + len(node.handlers) + bool(node.orelse)},
            })
            ctx_stack.append((finally_pos, NodeLabel.BRANCH.value))
            for idx, child in enumerate(node.finalbody):
                self._walk_node(
                    child, add_node, add_edge, ctx_stack, file_path, idx,
                )
            ctx_stack.pop()

        ctx_stack.pop()
        return pos

    def _walk_excepthandler(self, node: ast.ExceptHandler, add_node, add_edge,
                            ctx_stack, file_path, depth, reachable="possible") -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0

        exc_name = ""
        exc_type = self._expr_text(node.type) if node.type else ""
        if node.name:
            exc_name = node.name

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": f"except {exc_type}" if exc_type else "<except>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.CATCH.value,
                "condition": exc_type,
                "exception_name": exc_name,
                "raw_type": "ExceptHandler", "reachable": reachable,
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk the exception type expression
        if node.type:
            type_pos = self._walk_node(
                node.type, add_node, add_edge, ctx_stack, file_path, 0,
            )
            if type_pos is not None:
                self._ast_edge(
                    add_edge, pos, type_pos, AstRole.CONDITION.value,
                )

        # Walk exception name as identifier
        if node.name:
            id_pos = self._emit_identifier(
                add_node, name=node.name, lineno=lineno,
                id_type=IdentifierType.VARIABLE, file_path=file_path,
            )
            self._ast_edge(add_edge, pos, id_pos, AstRole.LHS.value)

        # Walk body
        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        for idx, child in enumerate(node.body):
            self._walk_node(child, add_node, add_edge, ctx_stack, file_path, idx)
        ctx_stack.pop()

        return pos

    # ===================================================================
    # Branch: Match / match_case
    # ===================================================================

    def _walk_match(self, node: ast.Match, add_node, add_edge,
                    ctx_stack, file_path, depth) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0
        end_lineno = node.end_lineno if hasattr(node, "end_lineno") else 0

        subject = self._expr_text(node.subject)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": f"match {subject}" if subject else "<match>",
            "lineno": lineno,
            "end_lineno": end_lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.MATCH.value,
                "condition": subject,
                "raw_type": "Match",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk subject
        self._subject_parts = {}
        subj_pos = self._walk_node(
            node.subject, add_node, add_edge, ctx_stack, file_path, 0,
        )
        if subj_pos is not None:
            self._ast_edge(add_edge, pos, subj_pos, AstRole.CONDITION.value)

        parts, self._subject_parts = self._subject_parts, None
        parts[node.subject] = subj_pos
        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        for case_idx, case in enumerate(node.cases):
            matches = {}
            _match_literal(case.pattern, node.subject, matches)
            self._walk_match_case(
                case, add_node, add_edge, ctx_stack, file_path, case_idx, {pat: parts.get(expr) for pat, expr in matches.items()},
            )
        ctx_stack.pop()

        return pos

    def _pattern(self, node, subject, add_node, add_edge, ctx, path):
        kind = type(node).__name__
        name = getattr(node, "name", None) or getattr(node, "rest", None)
        pos = add_node({"label": NodeLabel.OPERATOR.value, "name": name or kind,
                        "lineno": node.lineno, "language": self.language,
                        "attrs": {"type": "pattern", "raw_type": kind}})
        for field, values in ast.iter_fields(node):
            if field in ("name", "rest"):
                continue
            for i, part in enumerate(values if isinstance(values, list) else [values]):
                if isinstance(part, ast.pattern):
                    target = self._pattern(part, subject, add_node, add_edge, ctx, path)
                elif isinstance(part, ast.expr):
                    target = self._walk_node(part, add_node, add_edge, ctx, path, i)
                elif field in ("value", "kwd_attrs"):
                    target = self._emit_const(add_node, repr(part), node.lineno, ConstType.CONSTANT)
                else:
                    continue
                if target is not None:
                    self._ast_edge(add_edge, pos, target, field, {"index": i})
        if name:
            write = add_node({"label": NodeLabel.OPERATOR.value, "name": "=",
                              "lineno": node.lineno, "language": self.language,
                              "attrs": {"type": OperatorType.ASSIGN.value, "raw_type": "PatternBinding"}})
            self._own_edge(add_edge, ctx, write, 0)
            self._ast_edge(add_edge, pos, write, "rest" if isinstance(node, ast.MatchMapping) else "capture")
            lhs = self._emit_identifier(add_node, name, node.lineno, IdentifierType.VARIABLE,
                                        path, flow=self._try_names.get(node))
            self._ast_edge(add_edge, write, lhs, "lhs")
            # 子模式取匹配成功的局部值，不把整个容器当作该值。
            subject = subject.get(node)
            if subject is None or isinstance(node, ast.MatchMapping):
                subject = add_node({"label": NodeLabel.OPERATOR.value, "name": kind,
                                    "lineno": node.lineno, "language": self.language,
                                    "attrs": {"type": "pattern_value", "raw_type": kind}})
            self._ast_edge(add_edge, write, subject, "rhs")
        return pos

    def _walk_match_case(self, node: ast.match_case, add_node, add_edge,
                         ctx_stack, file_path, depth, subject) -> int:
        lineno = node.pattern.lineno

        pattern_text = self._expr_text(node.pattern)

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": f"case {pattern_text}" if pattern_text else "<case>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": BranchType.CASE.value,
                "condition": pattern_text,
                "raw_type": "match_case",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        pattern = self._pattern(node.pattern, subject, add_node, add_edge, ctx_stack, file_path)
        self._ast_edge(add_edge, pos, pattern, AstRole.CONDITION.value)
        ctx_stack.pop()

        # Walk guard
        if node.guard:
            guard_pos = self._walk_node(
                node.guard, add_node, add_edge, ctx_stack, file_path, 0,
            )
            if guard_pos is not None:
                self._ast_edge(add_edge, pos, guard_pos, "guard")

        # Walk body
        ctx_stack.append((pos, NodeLabel.BRANCH.value))
        for idx, child in enumerate(node.body):
            self._walk_node(child, add_node, add_edge, ctx_stack, file_path, idx)
        ctx_stack.pop()

        return pos

    # ===================================================================
    # Operators: Compare
    # ===================================================================

    def _walk_compare(self, node: ast.Compare, add_node, add_edge,
                      ctx_stack, file_path, depth) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0
        end_lineno = node.end_lineno if hasattr(node, "end_lineno") else 0

        # 兼容已有二元读者，首个符号及 left/right 边保持不变。
        op_sym = _COMPARE_SYMBOLS[type(node.ops[0])]
        operands = [node.left, *node.comparators]
        spans = [_span(expr) for expr in operands]
        if self._comparison_lines is None:
            self._comparison_lines = self._comparison_source.encode().split(b'\n')
        operators = [
            {"op_index": i, "op_kind": type(op).__name__,
             "guard": {"previous_true": i - 1} if i else None,
             "span": _comparison_span(self._comparison_lines, spans[i], spans[i + 1], op)}
            for i, op in enumerate(node.ops)
        ]
        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": op_sym,
            "lineno": lineno,
            "end_lineno": end_lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.BINARY_OP.value,
                "operator": op_sym,
                "raw_type": "Compare",
                "expr_text": self._expr_text(node),
                "comparison_ops": json.dumps(operators, separators=(',', ':')),
            },
        })
        self._own_edge(add_edge, ctx_stack, pos, depth)

        # 第 i 段使用序号 i 和 i+1 的操作数，公共中间项只遍历一次。
        for i, expr in enumerate(operands):
            target = self._expression_root(expr, add_node, add_edge, ctx_stack, file_path, max(0, i - 1))
            role = AstRole.RIGHT if i else AstRole.LEFT
            self._ast_edge(add_edge, pos, target, role.value, {
                "operand_index": i, "span": _encode_span(spans[i]),
                "operand_data": _operand_data(expr),
            })
        return pos

    # ===================================================================
    # Operators: BoolOp (And / Or)
    # ===================================================================

    def _walk_boolop(self, node: ast.BoolOp, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0
        end_lineno = node.end_lineno if hasattr(node, "end_lineno") else 0

        if isinstance(node.op, ast.Or):
            op_sym = "||"
        elif isinstance(node.op, ast.And):
            op_sym = "&&"
        else:
            op_sym = type(node.op).__name__

        name = op_sym  # Operator symbol for analyzer constraint checking

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": name,
            "lineno": lineno,
            "end_lineno": end_lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.BINARY_OP.value,
                "operator": op_sym,
                "raw_type": "BoolOp",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # values → LEFT, RIGHT, ...
        for idx, val in enumerate(node.values):
            val_pos = self._walk_node(
                val, add_node, add_edge, ctx_stack, file_path, idx,
            )
            if val_pos is not None:
                role = AstRole.LEFT.value if idx == 0 else AstRole.RIGHT.value
                self._ast_edge(add_edge, pos, val_pos, role, {"operand_index": idx})

        return pos

    # ===================================================================
    # Operators: BinOp
    # ===================================================================

    def _walk_binop(self, node: ast.BinOp, add_node, add_edge,
                    ctx_stack, file_path, depth) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0
        end_lineno = node.end_lineno if hasattr(node, "end_lineno") else 0

        op_sym = _BINOP_SYMBOLS.get(type(node.op), "?")
        name = op_sym  # Operator symbol, not full expression text

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": name,
            "lineno": lineno,
            "end_lineno": end_lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.BINARY_OP.value,
                "operator": op_sym,
                "raw_type": "BinOp",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # left
        left_pos = self._walk_node(
            node.left, add_node, add_edge, ctx_stack, file_path, 0,
        )
        if left_pos is not None:
            self._ast_edge(add_edge, pos, left_pos, AstRole.LEFT.value)

        # right
        right_pos = self._walk_node(
            node.right, add_node, add_edge, ctx_stack, file_path, 0,
        )
        if right_pos is not None:
            self._ast_edge(add_edge, pos, right_pos, AstRole.RIGHT.value)

        return pos

    # ===================================================================
    # Operators: UnaryOp
    # ===================================================================

    def _walk_unaryop(self, node: ast.UnaryOp, add_node, add_edge,
                      ctx_stack, file_path, depth) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0

        op_sym = _UNARYOP_SYMBOLS.get(type(node.op), "?")
        name = op_sym  # Operator symbol

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.UNARY_OP.value,
                "operator": op_sym,
                "raw_type": "UnaryOp",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        operand_pos = self._walk_node(
            node.operand, add_node, add_edge, ctx_stack, file_path, 0,
        )
        if operand_pos is not None:
            self._ast_edge(add_edge, pos, operand_pos, AstRole.OPERAND.value)

        return pos

    # ===================================================================
    # Operators: Assign
    # ===================================================================

    def _walk_assign(self, node: ast.Assign | ast.AnnAssign, add_node, add_edge,
                     ctx_stack, file_path, depth, completed_stage=None) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0
        end_lineno = node.end_lineno if hasattr(node, "end_lineno") else 0

        annotated = isinstance(node, ast.AnnAssign)
        targets = [node.target] if annotated else node.targets
        targets_text = ", ".join(self._expr_text(t) for t in targets)
        name = f"{targets_text} = ..." if node.value is not None else targets_text

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": name,
            "lineno": lineno,
            "end_lineno": end_lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.ASSIGN.value if node.value is not None else "declaration",
                "raw_type": type(node).__name__,
                **({"completed_stage": completed_stage} if completed_stage is not None else {}),
                **({"annotation": self._expr_text(node.annotation)} if annotated else {}),
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # targets → LHS
        for t_idx, target in enumerate(targets):
            # Fix 96a (CVE-2026-29080): tuple/list assign targets
            # (`key, oper, value = and_group` /
            # `self.a, self.b = self._f(...)`) fell through the generic
            # _walk_children fallback, which emits the element identifier
            # nodes but returns None — the assign never got an ast[LHS]
            # edge to ANY element and every unpacked variable was a
            # taint island (rucio FilterEngine died at
            # `key, oper, value = and_group`).  Same root cause and
            # same shape as Fix 94's For-loop targets.  Walk each
            # element explicitly and give every leaf target an
            # ast[LHS] edge; simple Name/Attribute targets keep the
            # original single-walk shape.
            _targets = [target]
            if isinstance(target, (ast.Tuple, ast.List)):
                _targets = list(target.elts)
            unpack = isinstance(target, (ast.Tuple, ast.List))
            exact = (unpack and isinstance(node.value, (ast.Tuple, ast.List))
                     and len(_targets) == len(node.value.elts)
                     and all(isinstance(t, ast.Name) for t in _targets)
                     and not any(isinstance(e, ast.Starred) for e in node.value.elts))
            for slot, _tgt in enumerate(_targets):
                t_pos = self._walk_node(
                    _tgt, add_node, add_edge, ctx_stack, file_path, t_idx,
                )
                if t_pos is not None:
                    attrs = {"target_group": t_idx, "index": slot,
                             "binding": "item" if exact else "unpack" if unpack else "whole"}
                    self._ast_edge(add_edge, pos, t_pos, AstRole.LHS.value, attrs)

        # value → RHS
        if node.value is None:
            return pos
        val_pos = self._walk_node(
            node.value, add_node, add_edge, ctx_stack, file_path, 0,
        )
        if val_pos is not None:
            self._ast_edge(add_edge, pos, val_pos, AstRole.RHS.value)

        return pos

    # ===================================================================
    # Operators: AugAssign
    # ===================================================================

    def _walk_augassign(self, node: ast.AugAssign, add_node, add_edge,
                        ctx_stack, file_path, depth) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0
        end_lineno = node.end_lineno if hasattr(node, "end_lineno") else 0

        op_sym = _AUGASSIGN_SYMBOLS.get(type(node.op), "?=")
        target_text = self._expr_text(node.target)
        name = f"{target_text} {op_sym} ..."

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": name,
            "lineno": lineno,
            "end_lineno": end_lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.AUG_ASSIGN.value,
                "operator": op_sym,
                "raw_type": "AugAssign",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # target → LHS
        target_pos = self._walk_node(
            node.target, add_node, add_edge, ctx_stack, file_path, 0,
        )
        if target_pos is not None:
            self._ast_edge(add_edge, pos, target_pos, AstRole.LHS.value)

        # value → RHS
        val_pos = self._walk_node(
            node.value, add_node, add_edge, ctx_stack, file_path, 0,
        )
        if val_pos is not None:
            self._ast_edge(add_edge, pos, val_pos, AstRole.RHS.value)

        return pos

    # ===================================================================
    # Operators: NamedExpr (walrus, Fix 197a, CVE-2026-42858)
    # ===================================================================

    def _walk_namedexpr(self, node: ast.NamedExpr, add_node, add_edge,
                        ctx_stack, file_path, depth) -> int:
        """``target := value`` — an assignment that is also an expression.

        Same shape as Assign (operator type ``assign`` with ast[LHS] target
        and ast[RHS] value, ``raw_type`` tells them apart) so the generic
        DFG assign rule and every assign-aware analysis see the binding.
        The returned position is the operator, which is what the enclosing
        ``if``/``while``/comprehension receives as its condition/value.
        """
        lineno = node.lineno if hasattr(node, "lineno") else 0
        end_lineno = node.end_lineno if hasattr(node, "end_lineno") else 0

        name = f"{self._expr_text(node.target)} := ..."

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": name,
            "lineno": lineno,
            "end_lineno": end_lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.ASSIGN.value,
                "raw_type": "NamedExpr",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # target → LHS
        target_pos = self._walk_node(
            node.target, add_node, add_edge, ctx_stack, file_path, 0,
        )
        if target_pos is not None:
            self._ast_edge(add_edge, pos, target_pos, AstRole.LHS.value)

        # value → RHS
        val_pos = self._walk_node(
            node.value, add_node, add_edge, ctx_stack, file_path, 0,
        )
        if val_pos is not None:
            self._ast_edge(add_edge, pos, val_pos, AstRole.RHS.value)

        return pos

    # ===================================================================
    # Operators: Call
    # ===================================================================

    def _walk_call(self, node: ast.Call, add_node, add_edge,
                   ctx_stack, file_path, depth) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0
        end_lineno = node.end_lineno if hasattr(node, "end_lineno") else 0

        callee_name = ""
        call_type = CgCallType.DIRECT

        if isinstance(node.func, ast.Name):
            callee_name = node.func.id
            op_type = (OperatorType.METHOD_CALL.value if self._receiver_targets.get(node)
                       and self._receiver_kinds.get(node) not in ("function", "unbound")
                       else OperatorType.CALL.value)
        elif isinstance(node.func, ast.Attribute):
            callee_name = node.func.attr
            call_type = CgCallType.METHOD
            op_type = OperatorType.METHOD_CALL.value
        else:
            callee_name = self._expr_text(node.func) or "<call>"
            op_type = OperatorType.CALL.value

        # 归一化会展开列表，部分表达式也可能没有对应的参数边。
        # 在展开前保留路径构造实参是否全部为普通字符串字面量。
        path_attrs = {}
        if (isinstance(node.func, ast.Name) and callee_name in self._module_imports
                and self._module_imports[callee_name][1] < lineno
                and len(node.args) == 1 and not node.keywords
                and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)
                and re.fullmatch(r'[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*', node.args[0].value, re.ASCII)):
            path_attrs['fixed_module_import'] = 'importlib.import_module'
        if node in self._ambiguous_execute:
            path_attrs['query_shape'] = 'ambiguous'
        elif node in self._bound_text_calls:
            path_attrs['bound_text_literal'] = 'fixed'
        if (callee_name == 'from_string' and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name) and len(node.args) == 1
                and not isinstance(node.args[0], ast.Starred) and not node.keywords):
            binding = self._key_types.get(node.func.value.id)
            if binding and binding[1] < lineno:
                path_attrs['key_parser_type'] = binding[2]
        if (callee_name in ('Path', 'joinpath') and node.args and not node.keywords
                and all(isinstance(a, ast.Constant) and isinstance(a.value, str)
                        for a in node.args)):
            path_attrs['path_arg_kind'] = 'literal_strings'
        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": callee_name,
            "lineno": lineno,
            "end_lineno": end_lineno,
            "language": self.language,
            "attrs": {
                "type": op_type,
                "callee": callee_name,
                "raw_type": "Call",
                "receiver_kind": self._receiver_kinds.get(node, ""),
                **({"receiver_targets": json.dumps(self._receiver_targets[node])}
                   if self._receiver_targets.get(node) else {}),
                **({"callable_bindings": json.dumps(self._callable_bindings[node])}
                   if node in self._callable_bindings else {}),
                **({"incomplete_callable": True} if self._receiver_targets.get(node) == [] else {}),
                "receiver_reason": "unproven_binding" if self._receiver_kinds.get(node) == "unknown" else "",
                "argument_format": "roots",
                "argument_count": len(node.args) + len(node.keywords),
                "unpacked": (any(isinstance(a, ast.Starred) for a in node.args)
                             or any(k.arg is None for k in node.keywords)),
                **path_attrs,
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # NOTE: use edge generation moved to UseEdgeBuilder (phase 2).

        if isinstance(node.func, ast.Attribute):
            # Method call: walk value, create identifier for attr, member edge
            obj_pos = self._walk_node(
                node.func.value, add_node, add_edge, ctx_stack, file_path, 0,
            )
            member_pos = self._emit_identifier(
                add_node, name=callee_name, lineno=lineno,
                id_type=IdentifierType.PROPERTY, file_path=file_path,
            )
            if obj_pos is not None:
                add_edge({
                    "label": EdgeLabel.MEMBER.value,
                    "source": obj_pos,
                    "target": member_pos,
                    "attrs": {
                        "access_type": MemberAccessType.PROPERTY.value,
                    },
                })
                # Fix 165c (CVE-2026-44181): the receiver expression must
                # also be an ast child of the call op (role RECEIVER) so
                # parent climbs — the Fix 17a same-statement LHS skip in
                # _analyze_same_variables, scope resolution — can traverse
                # CHAINED calls: in ``pod_name = env.from_string(pod_name)
                # .render(**keywords)`` the assign's ast[rhs] points at the
                # OUTERMOST (render) call, and the inner from_string op had
                # no ast parent at all, so the climb from the RHS use died
                # at from_string and the use linked to the SAME statement's
                # LHS (self-referential loop, backward trace never reached
                # the real prior definition of pod_name).  A distinct role
                # keeps every role-filtered ast consumer (arg/callee/lhs/…)
                # untouched; the only behavioral change is that parent
                # walks gain one hop call → receiver expression.
                self._ast_edge(add_edge, pos, obj_pos,
                               AstRole.RECEIVER.value)
            # ast edge from call to member identifier
            self._ast_edge(add_edge, pos, member_pos, AstRole.CALLEE.value)

        else:
            # Walk func expression
            func_pos = self._walk_node(
                node.func, add_node, add_edge, ctx_stack, file_path, 0,
            )
            if func_pos is not None:
                self._ast_edge(add_edge, pos, func_pos, AstRole.CALLEE.value)

        # 保留原有绑定序号。原生 AST 将位置组和关键字组分开存放，
        # 跨组书写顺序只能由语法位置恢复，不能从边插入顺序推断。
        arguments = [*node.args, *node.keywords]
        spans = [_span(a) for a in arguments]
        starts = [span[:2] for span in spans if span]
        known = len(set(starts)) == len(arguments)
        order = sorted(range(len(arguments)), key=starts.__getitem__) if known else range(len(arguments))
        for index, arg_index in enumerate(order):
            arg = arguments[arg_index]
            if isinstance(arg, ast.keyword):
                kind = "keyword" if arg.arg is not None else "double_star"
                operand = arg.value
            elif isinstance(arg, ast.Starred):
                kind, operand = "star", arg.value
            else:
                kind, operand = "positional", arg
            root = self._expression_root(operand, add_node, add_edge, ctx_stack, file_path, arg_index)
            attrs = {"arg_index": arg_index, "syntax_index": index if known else "",
                     "arg_kind": kind, "span": _encode_span(spans[arg_index])}
            if kind == "keyword":
                attrs["keyword"] = arg.arg
            self._ast_edge(add_edge, pos, root, AstRole.ARG.value, attrs)

        return pos

    def _expression_root(self, expr, add_node, add_edge, ctx_stack, file_path, depth):
        root = self._walk_node(expr, add_node, add_edge, ctx_stack, file_path, depth)
        if root is not None:
            return root
        # 未支持的表达式仍占一个语法位置，不能让后续实参前移。
        return add_node({"label": NodeLabel.UNKNOWN_EXPRESSION.value, "name": "",
                         "language": self.language, "lineno": getattr(expr, "lineno", 0),
                         "attrs": {"raw_type": type(expr).__name__}})

    # ===================================================================
    # Attribute → member edge pattern
    # ===================================================================

    def _walk_attribute(self, node: ast.Attribute, add_node, add_edge,
                        ctx_stack, file_path, depth) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0

        # Walk the value (object)
        obj_pos = self._walk_node(
            node.value, add_node, add_edge, ctx_stack, file_path, 0,
        )

        # Create identifier for the attribute name
        member_pos = self._emit_identifier(
            add_node, name=node.attr, lineno=lineno,
            id_type=IdentifierType.PROPERTY, file_path=file_path,
        )

        # MEMBER edge from object to attribute
        if obj_pos is not None:
            add_edge({
                "label": EdgeLabel.MEMBER.value,
                "source": obj_pos,
                "target": member_pos,
                "attrs": {
                    "access_type": MemberAccessType.PROPERTY.value,
                },
            })

        return member_pos

    # ===================================================================
    # Subscript → 容器下标
    # ===================================================================

    def _walk_subscript(self, node: ast.Subscript, add_node, add_edge,
                        ctx_stack, file_path, depth) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0
        end_lineno = node.end_lineno if hasattr(node, "end_lineno") else 0

        value_text = self._expr_text(node.value)
        name = f"{value_text}[...]"

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": name,
            "lineno": lineno,
            "end_lineno": end_lineno,
            "language": self.language,
            "attrs": {
                "type": "subscript",
                "raw_type": "Subscript",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        # Walk value (the object being subscripted)
        val_pos = self._expression_root(
            node.value, add_node, add_edge, ctx_stack, file_path, 0,
        )
        if val_pos is not None:
            self._ast_edge(add_edge, pos, val_pos, "container")
            # Fix 117e (CVE-2026-110279): container → read-result flow.
            # ``val = tainted[key]`` — reading any element of a tainted
            # container yields tainted data (container-level over-
            # approx, same semantics as Fix 94/95/96c element flows).
            # Without this edge the subscript READ severed the chain
            # (only the key flowed into the op).
            add_edge({
                "label": "dfg",
                "source": val_pos,
                "target": pos,
            })

        # 下标不是调用实参
        if node.slice:
            slice_pos = self._expression_root(
                node.slice, add_node, add_edge, ctx_stack, file_path, 0,
            )
            if slice_pos is not None:
                self._ast_edge(
                    add_edge, pos, slice_pos, "index",
                )

        return pos

    # ===================================================================
    # Return
    # ===================================================================

    def _walk_return(self, node: ast.Return, add_node, add_edge,
                     ctx_stack, file_path, depth) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0

        pos = add_node({
            "label": NodeLabel.RETURN.value,
            "name": "",
            "lineno": lineno,
            "language": self.language,
            "attrs": {},
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        if node.value is not None:
            value = self._walk_node(node.value, add_node, add_edge, ctx_stack, file_path, 0)
            if value is not None:
                self._ast_edge(add_edge, pos, value, AstRole.VALUE.value)

        return pos

    # ===================================================================
    # Raise
    # ===================================================================

    def _walk_raise(self, node: ast.Raise, add_node, add_edge,
                    ctx_stack, file_path, depth) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": "<raise>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.THROW.value,
                "raw_type": "Raise",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        if node.exc:
            exc_pos = self._walk_node(
                node.exc, add_node, add_edge, ctx_stack, file_path, 0,
            )
            if exc_pos is not None:
                self._ast_edge(add_edge, pos, exc_pos, AstRole.VALUE.value)

        if node.cause:
            cause_pos = self._walk_node(
                node.cause, add_node, add_edge, ctx_stack, file_path, 0,
            )
            if cause_pos is not None:
                self._ast_edge(add_edge, pos, cause_pos, AstRole.RHS.value)

        return pos

    # ===================================================================
    # Break / Continue
    # ===================================================================

    def _walk_break(self, node: ast.Break, add_node, add_edge,
                    ctx_stack, file_path, depth) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": "break",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.BREAK.value,
                "raw_type": "Break",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)
        return pos

    def _walk_continue(self, node: ast.Continue, add_node, add_edge,
                       ctx_stack, file_path, depth) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": "continue",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.CONTINUE.value,
                "raw_type": "Continue",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)
        return pos

    # ===================================================================
    # Yield / YieldFrom
    # ===================================================================

    def _walk_yield(self, node: ast.Yield, add_node, add_edge,
                    ctx_stack, file_path, depth) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": "<yield>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.YIELD.value,
                "raw_type": "Yield",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        if node.value:
            val_pos = self._walk_node(
                node.value, add_node, add_edge, ctx_stack, file_path, 0,
            )
            if val_pos is not None:
                self._ast_edge(add_edge, pos, val_pos, AstRole.VALUE.value)

        return pos

    def _walk_yield_from(self, node: ast.YieldFrom, add_node, add_edge,
                         ctx_stack, file_path, depth) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": "<yield from>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.YIELD.value,
                "raw_type": "YieldFrom",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        if node.value:
            val_pos = self._walk_node(
                node.value, add_node, add_edge, ctx_stack, file_path, 0,
            )
            if val_pos is not None:
                self._ast_edge(add_edge, pos, val_pos, AstRole.VALUE.value)

        return pos

    # ===================================================================
    # Await
    # ===================================================================

    def _walk_await(self, node: ast.Await, add_node, add_edge,
                    ctx_stack, file_path, depth) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": "<await>",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.AWAIT.value,
                "raw_type": "Await",
            },
        })

        self._own_edge(add_edge, ctx_stack, pos, depth)

        if node.value:
            val_pos = self._walk_node(
                node.value, add_node, add_edge, ctx_stack, file_path, 0,
            )
            if val_pos is not None:
                self._ast_edge(add_edge, pos, val_pos, AstRole.VALUE.value)
                # Fix 117f (CVE-2026-110279): await is identity for value
                # flow — ``x = await call()`` must carry the call's result
                # (and its taint) into x.  Without this dfg edge the await
                # node severed every async call value chain in python.
                add_edge({
                    "label": "dfg",
                    "source": val_pos,
                    "target": pos,
                })

        return pos

    # ===================================================================
    # Leaf: Name (identifier)
    # ===================================================================

    def _walk_name(self, node: ast.Name, add_node, add_edge,
                   ctx_stack, file_path, depth) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0

        return self._emit_identifier(
            add_node, name=node.id, lineno=lineno, flow=self._try_names.get(node),
            id_type=IdentifierType.VARIABLE, file_path=file_path,
        )

    # ===================================================================
    # Leaf: Constant
    # ===================================================================

    def _walk_constant(self, node: ast.Constant, add_node, add_edge,
                       ctx_stack, file_path, depth) -> int:
        lineno = node.lineno if hasattr(node, "lineno") else 0
        value = node.value
        name = repr(value)

        # Determine const type
        if value is None:
            const_type = ConstType.NULL
        elif isinstance(value, bool):
            const_type = ConstType.BOOLEAN
        elif isinstance(value, (int, float, complex)):
            const_type = ConstType.NUMBER
        elif isinstance(value, str):
            const_type = ConstType.STRING
        else:
            const_type = ConstType.CONSTANT

        return self._emit_const(add_node, name=name, lineno=lineno,
                                const_type=const_type)

    # ===================================================================
    # F-string (JoinedStr) interpolation DFG
    # ===================================================================

    def _walk_joinedstr(self, node: ast.JoinedStr, add_node, add_edge,
                        ctx_stack, file_path, depth) -> int:
        """保留各片段位置。格式说明是独立子串，控制表达式不作为外层显示值。"""
        str_pos = add_node({
            "label": "const", "name": 'f"..."', "language": self.language, "lineno": node.lineno,
            "attrs": {"type": ConstType.STRING.value, "raw_type": "JoinedStr", "item_count": len(node.values)},
        })
        for index, child in enumerate(node.values):
            if isinstance(child, ast.FormattedValue):
                part = add_node({
                    "label": "operator", "name": "{}", "language": self.language, "lineno": child.lineno,
                    "attrs": {"type": "format", "raw_type": "FormattedValue",
                              "conversion": chr(child.conversion) if child.conversion != -1 else "",
                              "has_spec": child.format_spec is not None},
                })
                value = self._expression_root(child.value, add_node, add_edge, ctx_stack, file_path, depth)
                self._ast_edge(add_edge, part, value, "value")
                add_edge({"label": "dfg", "source": value, "target": str_pos})
                if child.format_spec is not None:
                    spec = self._walk_joinedstr(child.format_spec, add_node, add_edge, ctx_stack, file_path, depth)
                    self._ast_edge(add_edge, part, spec, "format_spec")
            else:
                part = self._walk_constant(child, add_node, add_edge, ctx_stack, file_path, depth)
            self._ast_edge(add_edge, str_pos, part, "segment", {"index": index})
        return str_pos

    # ===================================================================
    # Container literals (Fix 117b, CVE-2026-110279): Dict/List/Tuple/Set
    # ===================================================================

    def _walk_container_literal(self, node, add_node, add_edge,
                                ctx_stack, file_path, depth) -> int:
        """Dict/List/Tuple/Set literal — emit CONST + value-flow DFG.

        Fix 117b (CVE-2026-110279): these literals previously fell to
        ``_walk_children`` (returns None) — the literal's value expression
        nodes were emitted as orphans with no own/dfg edges, so
        ``request_options = {"headers": tainted}`` never tainted
        ``request_options`` and the outbound-request chain died at the
        last hop.  Mirror the ``_walk_joinedstr`` precedent (f-string):
        emit one CONST for the container and a dfg edge from every
        DYNAMIC (non-constant) element expression into it — a tainted
        element taints the container (container-level over-approx,
        same semantics as Fix 94/95/96c element flows).
        """
        lineno = node.lineno if hasattr(node, "lineno") else 0
        end_lineno = node.end_lineno if hasattr(node, "end_lineno") else 0

        name = self._expr_text(node)
        if len(name) > 30:
            name = name[:29] + "…"

        sequence = isinstance(node, (ast.List, ast.Tuple))
        mapping = isinstance(node, ast.Dict)
        if mapping:
            # 展开项在 keys 中占一个空位，但不生成键节点。值边按原书写序号留证。
            value_start = sum(key is not None for key in node.keys)
            proof = {'mapping_count': len(node.keys), 'raw_type': 'Dict'}
            pos = add_node({"label": NodeLabel.CONST.value, "name": name, "language": self.language,
                            "lineno": lineno, "end_lineno": end_lineno,
                            "attrs": {"type": ConstType.CONSTANT.value, **proof}})
        elif sequence:
            pos = add_node({
                "label": NodeLabel.CONST.value, "name": name, "language": self.language,
                "lineno": lineno, "end_lineno": end_lineno,
                "attrs": {"type": ConstType.CONSTANT.value, "raw_type": type(node).__name__,
                          "container_kind": type(node).__name__.lower(), "item_count": len(node.elts)},
            })
        else:
            pos = self._emit_const(add_node, name=name, lineno=lineno,
                                   const_type=ConstType.CONSTANT)

        # element expressions: Dict → keys+values (keys may be None for
        # ``{**src}`` unpacking); List/Tuple/Set → elts
        if isinstance(node, ast.Dict):
            elements = [e for e in (node.keys + node.values) if e is not None]
        else:
            elements = [e for e in node.elts if e is not None]

        for index, elt in enumerate(elements):
            if sequence:
                elt_pos = self._expression_root(elt, add_node, add_edge, ctx_stack, file_path, depth)
                attrs = {"index": index, "span": _encode_span(_span(elt)),
                         "arg_kind": "star" if isinstance(elt, ast.Starred) else "value"}
            else:
                elt_pos = self._walk_node(elt, add_node, add_edge, ctx_stack, file_path, depth)
                if elt_pos is None:
                    continue
                attrs = None
                if mapping and index >= value_start:
                    key_index = index - value_start
                    key = node.keys[key_index]
                    attrs = {"mapping_index": key_index, "mapping_span": _encode_span(_span(elt))}
                    if key is None:
                        attrs["mapping_kind"] = "unpack" if isinstance(elt, ast.Dict) else "spread"
                    else:
                        kind, name = mapping_key_kind(key)
                        attrs["mapping_kind"] = kind
                        if kind == "entry":
                            attrs["mapping_key"] = json.dumps(name)
            if self._subject_parts is not None:
                self._subject_parts[elt] = elt_pos
            self._ast_edge(add_edge, pos, elt_pos, AstRole.VALUE.value, attrs)
            if ctx_stack:
                self._own_edge(add_edge, ctx_stack, elt_pos, depth)
            if not isinstance(elt, ast.Constant):
                add_edge({
                    "label": "dfg",
                    "source": elt_pos,
                    "target": pos,
                })

        return pos

    # ===================================================================
    # Comprehensions (Fix 117c, CVE-2026-110279): ListComp/SetComp/
    # DictComp/GeneratorExp
    # ===================================================================

    def _walk_comprehension(self, node, add_node, add_edge,
                            ctx_stack, file_path, depth) -> int:
        """Comprehension — emit CONST result + iteration-source DFG.

        Fix 117c (CVE-2026-110279): ``{k.lower(): v for k, v in
        request_headers.items()}`` previously fell to ``_walk_children``
        (returns None): the result identifier got NO def edge from the
        iteration source, and the loop variables (k, v) were orphan
        islands — taint entered neither the result nor the loop vars.
        Emit one CONST for the comprehension result and add:

        - dfg(iter_source → result): the derived container carries the
          iterated container's taint (``{.. for .. in tainted.items()}``
          builds a tainted dict — the exact CVE-2026-110279 hop).
        - dfg(iter_source → each loop-target leaf): element flow, the
          comprehension analog of ``_analyze_foreach_flows``.
        - dfg(body/key/value expr → result): dynamic body values taint
          the result container (container-level over-approx).
        """
        lineno = node.lineno if hasattr(node, "lineno") else 0

        name = self._expr_text(node)

        pos = self._emit_const(add_node, name=name, lineno=lineno,
                               const_type=ConstType.CONSTANT)

        # generators: `for <target> in <iter>` clauses
        for gen in node.generators:
            iter_pos = self._walk_node(
                gen.iter, add_node, add_edge, ctx_stack, file_path, depth,
            )
            if iter_pos is not None:
                if ctx_stack:
                    self._own_edge(add_edge, ctx_stack, iter_pos, depth)
                add_edge({
                    "label": "dfg",
                    "source": iter_pos,
                    "target": pos,
                })

            # loop target(s) receive ELEMENTS of the iterated container
            targets = [gen.target]
            if isinstance(gen.target, (ast.Tuple, ast.List)):
                targets = list(gen.target.elts)
            for tgt in targets:
                tgt_pos = self._walk_node(
                    tgt, add_node, add_edge, ctx_stack, file_path, depth,
                )
                if tgt_pos is None:
                    continue
                if ctx_stack:
                    self._own_edge(add_edge, ctx_stack, tgt_pos, depth)
                if iter_pos is not None:
                    add_edge({
                        "label": "dfg",
                        "source": iter_pos,
                        "target": tgt_pos,
                    })

            # `if` filters are conditions, not value flows — walk for
            # completeness (scope attach) without dfg into the result.
            for cond in gen.ifs:
                cond_pos = self._walk_node(
                    cond, add_node, add_edge, ctx_stack, file_path, depth,
                )
                if cond_pos is not None and ctx_stack:
                    self._own_edge(add_edge, ctx_stack, cond_pos, depth)

        # body: DictComp → key+value, others → elt
        if isinstance(node, ast.DictComp):
            body_exprs = [node.key, node.value]
        else:
            body_exprs = [node.elt]
        for body in body_exprs:
            if body is None:
                continue
            body_pos = self._walk_node(
                body, add_node, add_edge, ctx_stack, file_path, depth,
            )
            if body_pos is None:
                continue
            if ctx_stack:
                self._own_edge(add_edge, ctx_stack, body_pos, depth)
            if not isinstance(body, ast.Constant):
                add_edge({
                    "label": "dfg",
                    "source": body_pos,
                    "target": pos,
                })

        return pos

    # ===================================================================
    # Fallback: walk child fields
    # ===================================================================

    def _walk_children(self, node, add_node, add_edge,
                       ctx_stack, file_path, depth) -> int | None:
        """Walk child fields of unknown node types."""
        for child in ast.iter_child_nodes(node):
            if child is not None:
                self._walk_node(
                    child, add_node, add_edge, ctx_stack, file_path, depth,
                )
        return None

    # ===================================================================
    # Utility: text representation of an expression
    # ===================================================================

    def _expr_text(self, node) -> str:
        """Best-effort text representation of an AST node."""
        if node is None:
            return ""
        if isinstance(node, str):
            return node

        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Constant):
            return repr(node.value)
        if isinstance(node, ast.Attribute):
            val = self._expr_text(node.value)
            return f"{val}.{node.attr}"
        if isinstance(node, ast.Subscript):
            val = self._expr_text(node.value)
            sl = self._expr_text(node.slice)
            return f"{val}[{sl}]"
        if isinstance(node, ast.Call):
            func = self._expr_text(node.func)
            return f"{func}()"
        if isinstance(node, ast.BinOp):
            l = self._expr_text(node.left)
            r = self._expr_text(node.right)
            op = _BINOP_SYMBOLS.get(type(node.op), "?")
            return f"{l} {op} {r}"
        if isinstance(node, ast.UnaryOp):
            operand = self._expr_text(node.operand)
            op = _UNARYOP_SYMBOLS.get(type(node.op), "?")
            return f"{op}{operand}"
        if isinstance(node, ast.Compare):
            parts = [self._expr_text(node.left)]
            for op, comp in zip(node.ops, node.comparators):
                op_sym = _COMPARE_SYMBOLS.get(type(op), "?")
                parts.append(op_sym)
                parts.append(self._expr_text(comp))
            return " ".join(parts)
        if isinstance(node, ast.BoolOp):
            vals = [self._expr_text(v) for v in node.values]
            if isinstance(node.op, ast.Or):
                return " || ".join(vals)
            else:
                return " && ".join(vals)
        if isinstance(node, ast.IfExp):
            return f"{self._expr_text(node.body)} if {self._expr_text(node.test)} else {self._expr_text(node.orelse)}"
        if isinstance(node, ast.Starred):
            return f"*{self._expr_text(node.value)}"
        if isinstance(node, ast.NamedExpr):
            return f"{self._expr_text(node.target)} := {self._expr_text(node.value)}"
        if isinstance(node, ast.Lambda):
            return f"lambda {display(declarations(node.args))}: ..."
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            elts = [self._expr_text(e) for e in node.elts]
            bracket = {
                ast.List: "[]",
                ast.Tuple: "()",
                ast.Set: "{}",
            }.get(type(node), "[]")
            return f"{bracket[0]}{', '.join(elts)}{bracket[1]}"
        if isinstance(node, ast.Dict):
            items = []
            for k, v in zip(node.keys, node.values):
                k_text = self._expr_text(k) if k else "**"
                v_text = self._expr_text(v)
                items.append(f"{k_text}: {v_text}")
            return "{" + ", ".join(items) + "}"
        if isinstance(node, ast.JoinedStr):
            return "f\"...\""
        if isinstance(node, ast.FormattedValue):
            return self._expr_text(node.value)
        if isinstance(node, ast.Slice):
            lower = self._expr_text(node.lower) if node.lower else ""
            upper = self._expr_text(node.upper) if node.upper else ""
            step = self._expr_text(node.step) if node.step else ""
            return f"{lower}:{upper}:{step}".strip(":")
        if isinstance(node, ast.ListComp):
            return "[...]"
        if isinstance(node, ast.SetComp):
            return "{...}"
        if isinstance(node, ast.DictComp):
            return "{...: ...}"
        if isinstance(node, ast.GeneratorExp):
            return "(...)"
        return str(getattr(node, "name", "")) or type(node).__name__


_TRY_TYPES = (ast.Try, getattr(ast, "TryStar", ast.Try))


def _pattern_constant(expr):
    if isinstance(expr, ast.Constant):
        return expr.value
    if (isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.USub)
            and isinstance(expr.operand, ast.Constant) and type(expr.operand.value) in (int, float, complex)):
        return -expr.operand.value
    return NotImplemented


def _match_literal(pat, subject, parts, discarded=None):
    """仅对原生常量及无展开的容器证明匹配结果，并记下子项来源。"""
    parts[pat] = subject
    if isinstance(pat, ast.MatchAs):
        return pat.pattern is None or _match_literal(pat.pattern, subject, parts, discarded)
    if isinstance(pat, ast.MatchOr):
        # 保留所有子模式的语法与来源。流分析只合并可能首个命中的绑定。
        outcome = False
        for item in pat.patterns:
            if discarded is not None and outcome is True:
                discarded.update(ast.walk(item))
                continue
            matched = _match_literal(item, subject, parts, discarded)
            if matched is False:
                if discarded is not None:
                    discarded.update(ast.walk(item))
            elif outcome is not True:
                outcome = matched
        return outcome
    value = _pattern_constant(subject)
    if value is not NotImplemented:
        if isinstance(pat, ast.MatchValue):
            expected = _pattern_constant(pat.value)
            return None if expected is NotImplemented else expected == value
        if isinstance(pat, ast.MatchSingleton):
            return pat.value is value
        if isinstance(pat, (ast.MatchSequence, ast.MatchMapping)):
            return False
    if (isinstance(pat, ast.MatchSequence) and isinstance(subject, ast.Dict)
            or isinstance(pat, ast.MatchMapping) and isinstance(subject, (ast.List, ast.Tuple))):
        return False
    if isinstance(pat, ast.MatchSequence) and isinstance(subject, (ast.List, ast.Tuple)):
        if any(isinstance(e, ast.Starred) for e in subject.elts):
            return None
        star = next((i for i, item in enumerate(pat.patterns) if isinstance(item, ast.MatchStar)), None)
        delta = len(subject.elts) - len(pat.patterns)
        if (star is None and delta) or delta < -1:
            return False
        results = [_match_literal(item, subject.elts[i + (delta if star is not None and i > star else 0)], parts, discarded)
                   for i, item in enumerate(pat.patterns) if i != star]
    elif isinstance(pat, ast.MatchMapping) and isinstance(subject, ast.Dict):
        keys = [_pattern_constant(k) for k in subject.keys]
        wanted = [_pattern_constant(k) for k in pat.keys]
        if any(k is NotImplemented for k in keys + wanted):
            return None
        # 同值键采用最后一次写入的表达式，保留原节点作为捕获来源。
        mapping = dict(zip(keys, subject.values))
        if any(k not in mapping for k in wanted):
            return False
        results = [_match_literal(item, mapping[k], parts, discarded) for k, item in zip(wanted, pat.patterns)]
    else:
        return None
    return False if False in results else None if None in results else True


def _invalid_handler(caught, star):
    # 先验证整个捕获元组，再尝试匹配其中任意类型。
    return any(not issubclass(cls, BaseException) or
               (star and issubclass(cls, builtins.BaseExceptionGroup)) for cls in caught)


def _group_type(members):
    return (builtins.ExceptionGroup if all(issubclass(member, Exception) for member in members)
            else builtins.BaseExceptionGroup)


class _ExceptionFlow:
    """按出口类别合并局部名字的末次写入。未知语句沿用通用图构建。"""

    def __init__(self, frontend):
        self.frontend = frontend
        self.reads = {}
        self.unreachable = set()

    @staticmethod
    def merge(exits, kind, state):
        if kind not in exits:
            exits[kind] = state
            return
        prior = exits[kind]
        exits[kind] = {k: prior.get(k, {None}) | state.get(k, {None})
                       for k in prior.keys() | state.keys()}

    def annotate(self, body, attrs):
        # 不把闭包、循环及动态绑定纳入简单局部语句的确定性结论。
        for stmt in body:
            for n in ast.walk(stmt):
                if isinstance(n, ast.stmt) and not isinstance(n, _TRY_TYPES + (
                        ast.Match, ast.Assign, ast.AnnAssign, ast.Expr, ast.If, ast.Return, ast.Pass, ast.Raise)):
                    return
                if isinstance(n, (ast.NamedExpr, ast.Lambda, ast.comprehension)):
                    return
                if isinstance(n, ast.ExceptHandler) and n.name:
                    return
                if isinstance(n, ast.Assign) and any(not isinstance(t, ast.Name) for t in n.targets):
                    return
                if isinstance(n, ast.AnnAssign) and not isinstance(n.target, ast.Name):
                    return
        self.block(body, {})
        for read in self.unreachable.difference(self.reads):
            attrs[read] = {"try_sources": "unreachable"}
        # 文件内序号只关联同一作用域的写入和读取，不依赖源码行号。
        for read, writes in self.reads.items():
            if None in writes or not writes:
                continue
            for target in sorted(writes, key=lambda n: (n.lineno, n.col_offset)):
                if target not in attrs:
                    attrs[target] = {"try_definition": str(len(attrs))}
            attrs[read] = {"try_sources": ",".join(sorted(attrs[t]["try_definition"] for t in writes))}

    def block(self, statements, state, active=RuntimeError):
        exits = {"normal": state}
        for stmt in statements:
            # 先读取右值，再考虑语句的写入或中断。终结块可能被不同出口多次访问。
            value = stmt.test if isinstance(stmt, ast.If) else getattr(stmt, "value", None)
            if value is not None:
                for read in ast.walk(value):
                    if isinstance(read, ast.Name) and isinstance(read.ctx, ast.Load):
                        if "normal" not in exits:
                            self.unreachable.add(read)
                        else:
                            sources = exits["normal"].get(read.id, {None})
                            self.reads.setdefault(read, set()).update(sources)
            if "normal" not in exits:
                continue
            current = exits.pop("normal")
            for kind, values in self.statement(stmt, current, active).items():
                self.merge(exits, kind, values)
        return exits

    def _match_eval(self, expr, state, exits):
        """返回正常出口及其可证真值，异常按实际求值顺序另行合并。"""
        value = _pattern_constant(expr)
        if value is not NotImplemented:
            return True, bool(value)
        if isinstance(expr, ast.BoolOp):
            stop = isinstance(expr.op, ast.Or)
            optional = False
            for i, item in enumerate(expr.values):
                normal, truth = self._match_eval(item, state, exits)
                if not normal or truth is stop:
                    for skipped in expr.values[i + 1:]:
                        self.unreachable.update(n for n in ast.walk(skipped) if isinstance(n, ast.Name))
                    return normal or optional, stop
                optional |= truth is None
            return True, None if optional else truth
        if isinstance(expr, (ast.List, ast.Tuple)) and not any(isinstance(e, ast.Starred) for e in expr.elts):
            for item in expr.elts:
                if not self._match_eval(item, state, exits)[0]:
                    return False, None
            return True, bool(expr.elts)
        if isinstance(expr, ast.Dict) and None not in expr.keys:
            for key, value in zip(expr.keys, expr.values):
                for item in (key, value):
                    if not self._match_eval(item, state, exits)[0]:
                        return False, None
                if _pattern_constant(key) is NotImplemented:
                    self.merge(exits, None, state)
            return True, bool(expr.keys)
        for read in ast.walk(expr):
            if isinstance(read, ast.Name) and isinstance(read.ctx, ast.Load):
                self.reads.setdefault(read, set()).update(state.get(read.id, {None}))
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Div, ast.FloorDiv, ast.Mod)):
            if all(isinstance(x, ast.Constant) and type(x.value) in (int, float, bool)
                   for x in (expr.left, expr.right)) and expr.right.value == 0:
                self.merge(exits, ZeroDivisionError, state)
                return False, None
        if not (isinstance(expr, ast.Name) and None not in state.get(expr.id, {None})):
            self.merge(exits, None, state)
        return True, None

    def statement(self, stmt, state, active):
        if isinstance(stmt, ast.Match):
            result = {}
            if not self._match_eval(stmt.subject, state, result)[0]:
                return result
            for case in stmt.cases:
                pat = case.pattern
                discarded = set()
                certain = _match_literal(pat, stmt.subject, {}, discarded)
                if certain is False:
                    continue
                bound = dict(state)
                captures = {}
                for part in ast.walk(pat):
                    if part in discarded:
                        continue
                    if isinstance(part, (ast.MatchAs, ast.MatchStar, ast.MatchMapping)):
                        name = getattr(part, "name", None) or getattr(part, "rest", None)
                        if name:
                            captures.setdefault(name, set()).add(part)
                bound.update(captures)
                normal, truth = self._match_eval(case.guard, bound, result) if case.guard else (True, True)
                if not normal:
                    if certain:
                        return result
                    continue
                if truth is not False:
                    for kind, values in self.block(case.body, bound, active).items():
                        self.merge(result, kind, values)
                if truth is not True:
                    paths = {"normal": bound}
                    if not certain:
                        self.merge(paths, "normal", state)
                    state = paths["normal"]
                    continue
                if certain:
                    return result
            self.merge(result, "normal", state)
            return result
        if isinstance(stmt, _TRY_TYPES):
            return self.attempt(stmt, state, active)
        if isinstance(stmt, ast.If):
            if isinstance(stmt.test, ast.Constant):
                return self.block(stmt.body if stmt.test.value else stmt.orelse, state, active)
            result = self.block(stmt.body, state, active)
            for kind, values in self.block(stmt.orelse, state, active).items():
                self.merge(result, kind, values)
            if not isinstance(stmt.test, (ast.Name, ast.Constant)):
                self.merge(result, None, state)
            return result
        if isinstance(stmt, ast.Return):
            result = {"return": state}
            if stmt.value and not isinstance(stmt.value, (ast.Name, ast.Constant)):
                result[None] = state
            return result
        if isinstance(stmt, ast.Raise):
            kind = active if stmt.exc is None else self.frontend._raise_outcome(stmt.exc)
            if not self.frontend._known_cause(stmt.cause) or (isinstance(kind, type) and issubclass(kind, getattr(builtins, "BaseExceptionGroup", ()))):
                kind = None
            return {kind: state}
        result = {}
        expr = getattr(stmt, "value", None)
        known_read = isinstance(expr, ast.Name) and None not in state.get(expr.id, {None})
        numeric = (isinstance(expr, ast.UnaryOp) and isinstance(expr.op, (ast.UAdd, ast.USub))
                   and isinstance(expr.operand, ast.Constant)
                   and type(expr.operand.value) in (int, float, complex, bool))
        if not (self.frontend._simple_write(stmt, local=True) or known_read or numeric
                or isinstance(expr, ast.Constant)):
            result[None] = state
        if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            state = {**state, **{t.id: {t} for t in targets}}
        result["normal"] = state
        return result

    @staticmethod
    def _pending_group(first, second):
        if first == "normal":
            return second
        if second == "normal":
            return first
        if first is None or second is None:
            return None
        def members(kind):
            return kind if isinstance(kind, frozenset) else frozenset([kind])
        return members(first) | members(second)

    def group_handlers(self, node, kind, state):
        grouped = isinstance(kind, frozenset)
        remaining = kind if grouped else frozenset([kind])
        # 待外抛的异常不参加后续匹配，但写入仍传给下一处理器。
        pending = {"normal": state}
        for handler in node.handlers:
            caught = self.frontend._caught_types(handler.type)
            if caught is None:
                result = {}
                for prior, values in pending.items():
                    for end, written in self.handlers(node, None, values).items():
                        self.merge(result, self._pending_group(prior, end), written)
                return result
            if _invalid_handler(caught, True):
                invalid = {}
                for values in pending.values():
                    self.merge(invalid, TypeError, values)
                return invalid
            matched = frozenset(cls for cls in remaining if issubclass(cls, caught))
            if not matched:
                continue
            remaining = remaining - matched
            updated = {}
            for prior, values in pending.items():
                for end, written in self.block(handler.body, values, matched).items():
                    self.merge(updated, self._pending_group(prior, end), written)
            pending = updated
            # 成员耗尽后仍须检查后续捕获类型，但不再进入正文。
        result = {}
        for prior, values in pending.items():
            residual = (remaining if grouped else kind) if remaining else "normal"
            self.merge(result, self._pending_group(prior, residual), values)
        return result

    def handlers(self, node, kind, state):
        if kind is not None and not isinstance(node, ast.Try):
            return self.group_handlers(node, kind, state)
        raised = _group_type(kind) if isinstance(kind, frozenset) else kind
        result = {}
        for handler in node.handlers:
            caught = self.frontend._caught_types(handler.type)
            star = not isinstance(node, ast.Try)
            if caught and _invalid_handler(caught, star):
                self.merge(result, TypeError, state)
                return result
            if kind is not None and caught is not None and not issubclass(raised, caught):
                continue
            for exit_kind, values in self.block(handler.body, state, kind).items():
                self.merge(result, exit_kind, values)
            if caught and (kind is not None or BaseException in caught):
                return result
        self.merge(result, kind, state)
        return result

    def attempt(self, node, state, active):
        exits = {}
        for kind, values in self.block(node.body, state, active).items():
            if kind == "normal":
                paths = self.block(node.orelse, values, active)
            elif kind == "return":
                paths = {kind: values}
            else:
                paths = self.handlers(node, kind, values)
            for end, written in paths.items():
                self.merge(exits, end, written)
        if not node.finalbody:
            return exits
        final = {}
        for kind, values in exits.items():
            for end, written in self.block(node.finalbody, values, active if kind in ("normal", "return") else kind).items():
                self.merge(final, kind if end == "normal" else end, written)
        return final
