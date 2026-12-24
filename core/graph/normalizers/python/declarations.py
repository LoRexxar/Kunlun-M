"""Python 声明的原生提取、图上只读视图和显式实参对应关系。"""
from __future__ import annotations

import ast
from dataclasses import dataclass
from inspect import Parameter, Signature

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


def bind_call(graph, call_id: int, parameter_ids: list[int], *,
              receiver: bool = False) -> tuple[str, dict[int, int]]:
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

    positional = [-1] if receiver else []
    keywords = {}
    for index, name in sorted(args.items()):
        if not name:
            positional.append(index)
        elif name in keywords:
            return 'invalid', {}
        else:
            keywords[name] = index

    parameters = []
    for vid in parameter_ids:
        v = graph.vs[vid]
        default = Parameter.empty if v['default_state'] == 'missing' else None
        parameters.append(Parameter(v['name'], getattr(Parameter, v['parameter_kind']), default=default))
    try:
        bound = Signature(parameters).bind(*positional, **keywords)
    except TypeError:
        return 'invalid', {}

    mapping = {}
    for vid, p in zip(parameter_ids, parameters):
        if p.name not in bound.arguments:
            continue
        value = bound.arguments[p.name]
        if p.kind == Parameter.VAR_KEYWORD:
            indices = value.values()
        elif p.kind == Parameter.VAR_POSITIONAL:
            indices = value
        else:
            indices = (value,)
        mapping.update((index, vid) for index in indices if index >= 0)
    return 'bound', mapping
