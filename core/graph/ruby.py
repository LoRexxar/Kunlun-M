"""按直接调用读取 Ruby 参数，不从共享形参的入边反推本次取值。"""
from typing import NamedTuple


class Parameter(NamedTuple):
    index: int
    node: int
    kind: str
    default: int | None


class Binding(NamedTuple):
    index: int
    parameter: int
    mode: str
    value: int | None


def parameters(graph, method):
    """按声明顺序读取形参及默认表达式，供外部入口使用。"""
    result = []
    for edge in graph.es.select(_source=method, label="own"):
        param = graph.vs[edge.target]
        if param["label"] != "parameter":
            continue
        defaults = graph.es.select(_source=edge.target, label="ast", role="default")
        default = defaults[0].target if len(defaults) == 1 else None
        result.append(Parameter(int(edge["index"]), edge.target, param["parameter_kind"], default))
    return sorted(result)


def call_bindings(graph, call):
    """按唯一 use 目标选槽，未知展开不把包本身或声明默认值当作确定来源。"""
    targets = graph.es.select(_source=call, label="use")
    if len(targets) != 1:
        return []
    params = parameters(graph, targets[0].target)
    if not params:
        return []
    args = graph.es.select(_source=call, label="ast", role="arg")
    positional = []
    keywords = {}
    unknown = any(p.kind == "unknown" for p in params)
    for i, edge in enumerate(sorted(args, key=lambda e: int(e["arg_index"]))):
        kind = edge["argument_kind"]
        if int(edge["arg_index"]) != i:
            unknown = True
        if kind == "keyword":
            keywords[edge["keyword"]] = edge.target
        elif kind == "positional":
            positional.append(edge.target)
        else:
            unknown = True
    if unknown:
        return [Binding(p.index, p.node, "unknown", None) for p in params]

    required = sum(p.kind == "positional" and graph.vs[p.node]["supply"] == "required"
                   for p in params)
    cursor = 0
    result = []
    for p in params:
        value = None
        if p.kind == "keyword":
            value = keywords.pop(graph.vs[p.node]["name"], None)
        else:
            mandatory = graph.vs[p.node]["supply"] == "required"
            if mandatory:
                required -= 1
            # 尾部必选参数先留位，显式 nil、false 及零都有值节点。
            if mandatory or len(positional) - cursor > required:
                if cursor == len(positional):
                    return []
                value = positional[cursor]
                cursor += 1
        if value is not None:
            result.append(Binding(p.index, p.node, "argument", value))
        elif p.default is not None:
            result.append(Binding(p.index, p.node, "default", p.default))
        else:
            return []
    return result if cursor == len(positional) and not keywords else []


def dispatch_enabled(graph, call, receiver):
    """给定已求值接收者，决定是否继续求实参并派发。只有 nil 短路。"""
    return graph.vs[call].attributes().get("ruby_dispatch") != "safe" or receiver is not None
