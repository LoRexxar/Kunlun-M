"""按 Go 图中的明确角色、声明与位置读取来源，不依赖节点生成顺序。"""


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
