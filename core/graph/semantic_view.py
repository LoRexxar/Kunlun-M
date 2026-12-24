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


def php_values(graph, root: int, *, plain_only=False) -> tuple[int, ...]:
    """只投影值。要求普通列表时，非普通项使整份投影不可用，不能漏项后继续判断。"""
    items = php_array(graph, root).items
    if plain_only and any(i.form not in ('item', 'legacy') for i in items):
        return ()
    return tuple(i.value_id for i in items if i.value_id is not None)


@dataclass(frozen=True)
class Slot:
    root_id: int
    index: int | None
    kind: str
    keyword: str | None
    runtime_index: int | None
    span: tuple[int, ...] | None
    arg_index: int | None


@dataclass(frozen=True)
class SequenceView:
    kind: str
    items: tuple[Slot, ...]
    exact: bool
    runtime_count: int | None
    reason: str | None


def _sequence(graph, root, call):
    attrs = graph.vs[root].attributes()
    kind = 'call' if call else attrs.get('container_kind')
    if not call and kind not in ('tuple', 'list'):
        raise ValueError('该节点没有列表或元组结构')
    edges = _edges(graph, root, 'arg' if call else 'value')
    index_key = 'syntax_index' if call else 'index'
    count = attrs.get('argument_count' if call else 'item_count')
    legacy = call and attrs.get('argument_format') != 'roots'
    known = not legacy and all(e[index_key] != '' for e in edges)
    if known:
        edges.sort(key=lambda e: int(e[index_key]))
        if [int(e[index_key]) for e in edges] != list(range(int(count))):
            raise ValueError('语法项序号或数量不完整')
    elif call:
        edges.sort(key=lambda e: int(e['arg_index']))

    items = []
    expanded = False
    unsupported = False
    for edge in edges:
        data = edge.attributes()
        form = data.get('arg_kind') or 'unknown'
        index = int(data[index_key]) if known else None
        span = tuple(map(int, data['span'].split(','))) if data.get('span') else None
        expanded |= form in ('star', 'double_star')
        unsupported |= graph.vs[edge.target]['label'] == 'unknown_expression'
        runtime = index if not expanded and form in ('positional', 'value') else None
        items.append(Slot(edge.target, index, form, data.get('keyword') or None,
                          runtime, span, int(data['arg_index']) if call else None))
    reason = ('legacy_roots_unknown' if legacy else 'order_unknown' if not known
              else 'unsupported_expression' if unsupported else None)
    return SequenceView(kind, tuple(items), reason is None,
                        None if legacy or expanded else len(items), reason)


def python_arguments(graph, call: int) -> SequenceView:
    """书写项和绑定序号独立。历史图的扁平边只作汇总依据。"""
    return _sequence(graph, call, True)


def python_items(graph, container: int) -> SequenceView:
    """成员序号从各自的容器根重新开始。"""
    return _sequence(graph, container, False)


def python_values(graph, call: int) -> tuple[int, ...]:
    """按出现顺序投影叶项，不同时返回容器和其成员。展开只返回操作数一次。"""
    def leaves(slot):
        kind = graph.vs[slot.root_id].attributes().get('container_kind')
        if kind in ('list', 'tuple') and slot.kind not in ('star', 'double_star'):
            for child in python_items(graph, slot.root_id).items:
                yield from leaves(child)
        else:
            yield slot.root_id

    return tuple(v for arg in python_arguments(graph, call).items for v in leaves(arg))
