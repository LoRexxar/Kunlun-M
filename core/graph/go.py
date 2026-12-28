"""按 Go 图中的明确角色、声明与位置读取来源，不依赖节点生成顺序。"""


from typing import NamedTuple


def _children(graph, parent, role):
    return [e.target for e in graph.es.select(label="ast", _source=parent, role=role)]


def slice_parts(graph, root):
    """仅返回显式提供的界限，缺省界限交给调用者按容器解释。"""
    if graph.vs[root]["raw_type"] != "slice_expression":
        raise ValueError("不是切片表达式")
    return {e["role"]: e.target for e in graph.es.select(label="ast", _source=root)
            if e["role"] in ("operand", "low", "high", "max")}


def field_source(graph, read):
    """返回直接构造对象、字段声明及实际来源。未知投影不提供确定值。"""
    receiver = _children(graph, read, "receiver")
    decl = _children(graph, read, "field_decl")
    values = [e.source for e in graph.es.select(label="dfg", _target=read)]
    if len(receiver) != 1 or len(decl) != 1 or len(values) != 1:
        return None
    obj = receiver[0]
    if graph.vs[obj]["raw_type"] == "SelectorExpression":
        parent = field_source(graph, obj)
        if parent is None:
            return None
        obj = parent[2]
    return obj, decl[0], values[0]


def ordered(graph, parent, role):
    """有缺口或重号时不将后一个位置挪到前面。"""
    key = "arg_index" if role == "arg" else "index"
    pairs = []
    for e in graph.es.select(_source=parent, label="ast", role=role):
        index = e.attributes().get(key)
        if index in ("", None):
            return []
        pairs.append((int(index), e.target))
    pairs.sort()
    return [target for i, target in pairs] if [i for i, _ in pairs] == list(range(len(pairs))) else []


class ResultSlot(NamedTuple):
    call: int
    function: int
    index: int
    value: int
    target: int


def call_targets(graph, call):
    """无赋值返回 None，多值来源不确定时返回空列表。"""
    for edge in graph.es.select(_target=call, label="ast", role="rhs"):
        parent = edge.source
        if graph.vs[parent]["type"] != "assign":
            continue
        lhs = ordered(graph, parent, "lhs")
        rhs = ordered(graph, parent, "rhs")
        if rhs == [call]:
            return lhs
        if len(rhs) == len(lhs) and call in rhs:
            return [lhs[rhs.index(call)]]
        return []
    return None


def result_slots(graph, call):
    """只为唯一声明且返回位置与消费位置完整匹配的直接调用提供对应。"""
    targets = call_targets(graph, call)
    if not targets:
        return []
    declarations = [e.target for e in graph.es.select(_source=call, label="use")
                    if graph.vs[e.target]["raw_type"] == "function_declaration"]
    if len(declarations) != 1:
        return []
    function = declarations[0]
    slots = []
    for edge in graph.es.select(_source=function, label="own"):
        if graph.vs[edge.target]["raw_type"] != "ReturnStatement":
            continue
        values = ordered(graph, edge.target, "value")
        if len(values) != len(targets):
            return []
        slots.extend(ResultSlot(call, function, i, value, targets[i])
                     for i, value in enumerate(values))
    return slots
