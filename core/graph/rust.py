"""从持久化关系读取 Rust 的有序选择和解构。"""
from typing import NamedTuple


class Arm(NamedTuple):
    patterns: tuple[int, ...]
    default: bool
    guard: int | None
    value: int | None


def _targets(graph, node, role):
    edges = graph.es.select(_source=node, label="ast", role=role)
    return tuple(e.target for e in sorted(edges, key=lambda e: e["index"]))


def match_arms(graph, node):
    """按测试次序返回各项，守卫在对应模式命中后求值。"""
    for case in _targets(graph, node, "iftrue"):
        yield Arm(_targets(graph, case, "pattern"), graph.vs[case]["type"] == "default",
                  next(iter(_targets(graph, case, "guard")), None),
                  next(iter(_targets(graph, case, "value")), None))
