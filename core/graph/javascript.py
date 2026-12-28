"""从 JavaScript 图读取有序表达式及其求值条件。索引均为当前图的节点编号。"""
from typing import NamedTuple


def _children(g, node, role):
    edges = [e for e in g.es.select(_source=node, label="ast") if e["role"] == role]
    index = "arg_index" if role == "arg" else "index"
    return [e.target for e in sorted(edges, key=lambda e: int(e.attributes().get(index) or 0))]


class ChainStep(NamedTuple):
    node: int
    receiver: int
    key: int | None
    computed: bool
    args: tuple
    guards: tuple


def chain_steps(g, node):
    """按求值顺序返回访问和调用。guards 中每一步的接收者均须非空才求键或实参。"""
    steps = []

    def walk(i):
        attrs = g.vs[i].attributes()
        if attrs["type"] == "chain":
            inner, = _children(g, i, "expression")
            walk(inner)
            return ()  # 链外不再继承内部的短路条件
        optional = attrs.get("optional") in (True, "True")
        if attrs.get("raw_type") == "MemberExpression":
            source, = (e.source for e in g.es.select(_target=i, label="member"))
            key, = _children(g, i, "right")
        elif attrs.get("raw_type") == "CallExpression" and optional:
            source, = _children(g, i, "callee")
            key = None
        else:
            return ()
        guards = walk(source)
        if optional:
            guards += (len(steps),)
        steps.append(ChainStep(i, source, key, attrs.get("computed") in (True, "True"),
                               tuple(_children(g, i, "arg")), guards))
        return guards

    walk(node)
    return steps
