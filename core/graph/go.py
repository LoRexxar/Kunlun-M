"""按 Go 图中的明确角色、声明与位置读取来源，不依赖节点生成顺序。"""


def _children(graph, parent, role):
    return [e.target for e in graph.es.select(label="ast", _source=parent, role=role)]


def slice_parts(graph, root):
    """仅返回显式提供的界限，缺省界限交给调用者按容器解释。"""
    if graph.vs[root]["raw_type"] != "slice_expression":
        raise ValueError("不是切片表达式")
    return {e["role"]: e.target for e in graph.es.select(label="ast", _source=root)
            if e["role"] in ("operand", "low", "high", "max")}
