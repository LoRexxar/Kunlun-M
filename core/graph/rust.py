"""从持久化关系读取 Rust 的有序选择和解构。"""
import json
from typing import NamedTuple


class Arm(NamedTuple):
    patterns: tuple[int, ...]
    default: bool
    guard: int | None
    value: int | None


def _targets(graph, node, role):
    edges = graph.es.select(_source=node, label="ast", role=role)
    # 守卫和结果只有一个端点，不需要序号。多项边的持久化序号是十进制字符串。
    if len(edges) > 1:
        edges = sorted(edges, key=lambda edge: int(edge["index"]))
    return tuple(edge.target for edge in edges)


def match_arms(graph, node):
    """按测试次序返回各项，守卫在对应模式命中后求值。"""
    for case in _targets(graph, node, "iftrue"):
        yield Arm(_targets(graph, case, "pattern"), graph.vs[case]["type"] == "default",
                  next(iter(_targets(graph, case, "guard")), None),
                  next(iter(_targets(graph, case, "value")), None))


def projection(graph, declaration):
    """返回解构路径和对应的唯一值节点，未知来源返回空值。"""
    for edge in graph.es.select(_target=declaration, label="ast", role="lhs"):
        if graph.vs[edge.source]["raw_type"] == "tuple_pattern":
            sources = graph.es.select(_target=declaration, label="dfg", type="assign")
            return tuple(json.loads(edge["path"])), sources[0].source if len(sources) == 1 else None
    return None
