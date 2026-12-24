"""Python 声明的原生提取、图上只读视图和显式实参对应关系。"""
from __future__ import annotations

import ast
from dataclasses import dataclass

from core.graph.node_edge_schema import AstRole, NodeLabel


@dataclass(frozen=True)
class Declaration:
    arg: ast.arg
    kind: str
    default: ast.expr | None = None

    @property
    def default_state(self):
        if self.default is None:
            return 'missing'
        if isinstance(self.default, ast.Constant) and self.default.value is None:
            return 'none'
        return 'expression'


def declarations(args: ast.arguments) -> list[Declaration]:
    """位置默认项与两组位置参数合并后的尾部对齐。"""
    positional = args.posonlyargs + args.args
    defaults = [None] * (len(positional) - len(args.defaults)) + args.defaults
    result = [Declaration(arg, 'POSITIONAL_ONLY' if i < len(args.posonlyargs)
                          else 'POSITIONAL_OR_KEYWORD', defaults[i])
              for i, arg in enumerate(positional)]
    if args.vararg:
        result.append(Declaration(args.vararg, 'VAR_POSITIONAL'))
    result.extend(Declaration(arg, 'KEYWORD_ONLY', default)
                  for arg, default in zip(args.kwonlyargs, args.kw_defaults, strict=True))
    if args.kwarg:
        result.append(Declaration(args.kwarg, 'VAR_KEYWORD'))
    return result


def display(params: list[Declaration]) -> str:
    parts = []
    for i, p in enumerate(params):
        previous = params[i - 1].kind if i else None
        if p.kind == 'KEYWORD_ONLY' and previous not in ('KEYWORD_ONLY', 'VAR_POSITIONAL'):
            parts.append('*')
        prefix = {'VAR_POSITIONAL': '*', 'VAR_KEYWORD': '**'}.get(p.kind, '')
        text = prefix + ast.unparse(p.arg)
        if p.default is not None:
            text += (' = ' if p.arg.annotation else '=') + ast.unparse(p.default)
        parts.append(text)
        if p.kind == 'POSITIONAL_ONLY' and (i + 1 == len(params) or params[i + 1].kind != p.kind):
            parts.append('/')
    return ', '.join(parts)


@dataclass(frozen=True)
class ParameterView:
    index: int
    name: str
    kind: str
    default_state: str
    default_id: int | None


def read_parameters(graph, function_id: int) -> tuple[ParameterView, ...]:
    """按声明序号读取，默认表达式编号仅在当前图内有效。"""
    result = []
    for edge in graph.vs[function_id].out_edges():
        v = graph.vs[edge.target]
        if edge['label'] != 'own' or v['label'] != NodeLabel.PARAMETER.value:
            continue
        defaults = [e.target for e in v.out_edges() if e['label'] == 'ast'
                    and e['role'] == AstRole.DEFAULT.value]
        attrs = v.attributes()
        state = attrs.get('default_state') or 'unknown'
        if len(defaults) != (0 if state == 'missing' else 1):
            state = 'unknown'
        result.append(ParameterView(int(edge['index']), v['name'], attrs.get('parameter_kind') or 'unknown',
                                    state, defaults[0] if len(defaults) == 1 else None))
    return tuple(sorted(result, key=lambda p: p.index))


def receiver_kinds(module: ast.Module) -> dict[ast.Call, str]:
    """只追踪当前作用域内可确定的类、直接构造和简单别名。"""
    result = {}

    class Scope(ast.NodeVisitor):
        def __init__(self, names):
            self.names = names

        def kind(self, expr):
            if isinstance(expr, ast.Name):
                return self.names.get(expr.id, 'unknown')
            if isinstance(expr, ast.Call) and self.kind(expr.func) == 'class':
                return 'instance'
            return 'unknown'

        def visit_Call(self, node):
            if isinstance(node.func, ast.Attribute):
                result[node] = self.kind(node.func.value)
            self.generic_visit(node)

        def visit_ClassDef(self, node):
            self.names[node.name] = 'class'
            Scope(self.names.copy()).body(node.body)

        def visit_FunctionDef(self, node):
            self.names[node.name] = 'unknown'
            local = self.names.copy()
            for param in declarations(node.args):
                local[param.arg.arg] = 'unknown'
            Scope(local).body(node.body)

        visit_AsyncFunctionDef = visit_FunctionDef

        def visit_Lambda(self, node):
            local = self.names.copy()
            for param in declarations(node.args):
                local[param.arg.arg] = 'unknown'
            Scope(local).visit(node.body)

        def visit_Assign(self, node):
            self.visit(node.value)
            kind = self.kind(node.value)
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.names[target.id] = kind
                else:
                    self.visit(target)

        def visit_AnnAssign(self, node):
            if node.value:
                self.visit(node.value)
                if isinstance(node.target, ast.Name):
                    self.names[node.target.id] = self.kind(node.value)

        def visit_Name(self, node):
            if not isinstance(node.ctx, ast.Load):
                self.names.pop(node.id, None)

        def body(self, statements):
            for stmt in statements:
                # 分支或循环内的赋值无法证明在后续路径上一定成立。
                if isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.While,
                                     ast.Try, ast.Match, ast.With, ast.AsyncWith)):
                    for child in ast.walk(stmt):
                        if isinstance(child, ast.Name) and not isinstance(child.ctx, ast.Load):
                            self.names.pop(child.id, None)
                    Scope(self.names.copy()).visit(stmt)
                else:
                    self.visit(stmt)

    Scope({}).body(module.body)
    return result


def _implicit_receiver(graph, call, parameter_id):
    """普通方法经类访问时不绑定实例，类方法始终绑定类。"""
    if call['type'] != 'method_call':
        return False
    for edge in graph.vs[parameter_id].in_edges():
        if edge['label'] != 'own':
            continue
        method = graph.vs[edge.source].attributes().get('method_kind')
        if method == 'instance':
            kind = call.attributes().get('receiver_kind')
            return {'class': False, 'instance': True}.get(kind)
        return method == 'classmethod'
    return None


def bind_call(graph, call_id: int, parameter_ids: list[int], *,
              receiver: bool | None = None) -> tuple[str, dict[int, int]]:
    """用实参序号代替实参值，仅返回显式传入项。接收者单独占位。"""
    call = graph.vs[call_id]
    if not call.attributes().get('argument_count') or call['unpacked'] == 'True':
        return 'unknown', {}
    args = {}
    for edge in call.out_edges():
        if edge['label'] == 'ast' and edge['role'] == 'arg':
            args[int(edge['arg_index'])] = edge.attributes().get('keyword') or ''
    if len(args) != int(call['argument_count']):
        return 'unknown', {}

    if receiver is None and parameter_ids:
        receiver = _implicit_receiver(graph, call, parameter_ids[0])
        if receiver is None:
            return 'unknown', {}
    positional = [-1] if receiver else []
    keywords = {}
    for index, name in sorted(args.items()):
        if not name:
            positional.append(index)
        elif name in keywords:
            return 'invalid', {}
        else:
            keywords[name] = index

    mapping = {}
    cursor = 0
    extras = None
    for vid in parameter_ids:
        param = graph.vs[vid]
        kind = param['parameter_kind']
        name = param['name']
        if kind == 'VAR_KEYWORD':
            extras = vid
            continue
        if kind == 'VAR_POSITIONAL':
            mapping.update((i, vid) for i in positional[cursor:] if i >= 0)
            cursor = len(positional)
            continue
        if kind in ('POSITIONAL_ONLY', 'POSITIONAL_OR_KEYWORD') and cursor < len(positional):
            if kind == 'POSITIONAL_OR_KEYWORD' and name in keywords:
                return 'invalid', {}
            index = positional[cursor]
            cursor += 1
            if index >= 0:
                mapping[index] = vid
        elif kind in ('POSITIONAL_OR_KEYWORD', 'KEYWORD_ONLY') and name in keywords:
            mapping[keywords.pop(name)] = vid
        elif param['default_state'] == 'missing':
            return 'invalid', {}

    # 仅限位置形参不消耗同名关键字，剩余关键字只能交给 **kwargs。
    if cursor != len(positional) or (keywords and extras is None):
        return 'invalid', {}
    mapping.update((index, extras) for index in keywords.values())
    return 'bound', mapping
