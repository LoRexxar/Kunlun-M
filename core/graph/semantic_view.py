"""普通程序图的只读结构视图。所有编号仅在当前图内有效。"""
from __future__ import annotations

from dataclasses import dataclass
import json
import re
from types import MappingProxyType
from typing import Mapping


def _edges(graph, parent, role):
    return [e for e in graph.vs[parent].out_edges()
            if e['label'] == 'ast' and e['role'] == role]


@dataclass(frozen=True)
class ArrayItem:
    index: int
    node_id: int | None
    key_id: int | None
    value_id: int | None
    form: str
    key_kind: str
    key: object
    value_kind: str
    value: object

    @property
    def reference(self):
        if self.form in ('legacy', 'ambiguous_reference', 'hole'):
            return None
        return self.form == 'reference'


@dataclass(frozen=True)
class ArrayView:
    items: tuple[ArrayItem, ...]
    exact: bool
    final: Mapping[str | int, int] | None
    reason: str | None


def _final(items):
    """只推导无需键转换的最终键到值表达式映射，不执行表达式。"""
    writes = {}
    implicit = 0
    if any(i.form == 'spread' for i in items):
        return None, 'unsupported_spread'
    for item in items:
        if item.form in ('ambiguous_reference', 'hole'):
            return None, item.form
        key = item.key
        if item.key_kind == 'implicit':
            key = implicit
            implicit += 1
        elif item.key_kind == 'integer':
            if not 0 <= key < 2**63 - 1:
                return None, 'integer_range'
            implicit = max(implicit, key + 1)
        elif item.key_kind == 'dynamic':
            return None, 'dynamic_key'
        elif item.key_kind != 'string' or re.fullmatch(r'-?(?:0|[1-9][0-9]*)', key):
            return None, 'key_conversion'
        writes[key] = item
    if any(i.value_kind == 'dynamic' for i in writes.values()):
        return None, 'dynamic_value'
    return MappingProxyType({k: i.value_id for k, i in writes.items()}), None


def php_array(graph, root: int) -> ArrayView:
    """历史图仅能恢复原始值边，不能由值顺序反推键。"""
    if graph.vs[root].attributes().get('array_data') != 'items':
        args = sorted(_edges(graph, root, 'arg'), key=lambda e: int(e['arg_index']))
        items = tuple(ArrayItem(int(e['arg_index']), None, None, e.target, 'legacy',
                                'unknown', None, 'unknown', None) for e in args)
        return ArrayView(items, False, None, 'legacy_keys_unknown')
    items = []
    for edge in sorted(_edges(graph, root, 'item'), key=lambda e: int(e['index'])):
        node = edge.target
        data = json.loads(graph.vs[node]['array_data'])
        keys = _edges(graph, node, 'key')
        values = _edges(graph, node, 'value')
        if (int(edge['index']) != len(items) or len(keys) != (data[1] != 'implicit')
                or len(values) != (data[0] != 'hole')):
            raise ValueError('数组项序号或键值关系不完整')
        items.append(ArrayItem(len(items), node, keys[0].target if keys else None,
                               values[0].target if values else None, *data))
    final, reason = _final(items)
    return ArrayView(tuple(items), reason not in ('hole', 'ambiguous_reference'), final, reason)


def php_values(graph, root: int) -> tuple[int, ...]:
    """兼容汇总只投影书写值，保留每次出现。"""
    return tuple(i.value_id for i in php_array(graph, root).items if i.value_id is not None)
