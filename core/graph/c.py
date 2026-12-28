"""C 图上的类型和值关系。"""


def type_tokens(node):
    """按语法叶子保留声明说明符和抽象声明符的顺序。"""
    if node is None or node.type == "comment":
        return
    if not node.child_count:
        yield node.text.decode("utf8", "replace")
    else:
        for child in node.children:
            yield from type_tokens(child)


def cast_parts(graph, index):
    """返回目标类型、唯一操作数和可证的类型声明。"""
    edges = graph.es.select(_source=index)
    value, = (e.target for e in edges if e["label"] == "ast" and e["role"] == "value")
    decl = next((e.target for e in edges if e["label"] == "use" and e["role"] == "typedef"), None)
    return graph.vs[index]["cast_type"], value, decl
