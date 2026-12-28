"""普通程序图的只读结构视图。所有编号仅在当前图内有效。"""
from __future__ import annotations

from bisect import bisect_left
from contextvars import ContextVar
from dataclasses import dataclass
from weakref import ref
import json
import re
from types import MappingProxyType
from typing import Mapping

from core.graph.semantic_contract import validate_expression, default_matches, valid_slot, comparison_position, decode_operand, is_sequence, operand_position, relation_error, valid_keyword


def _edges(graph, parent, role):
    return [e for e in graph.vs[parent].out_edges()
            if e['label'] == 'ast' and e.attributes().get('role') == role]


def java_update_target(graph, node):
    """前后缀更新的读写角色必须指向同一个操作数。"""
    attrs = graph.vs[node].attributes()
    if (attrs.get("type") != "aug_assign" or attrs.get("operator") not in ("++", "--")
            or attrs.get("result_version") not in ("old", "new")):
        return None
    lhs = _edges(graph, node, "lhs")
    operand = _edges(graph, node, "operand")
    if len(lhs) == len(operand) == 1 and lhs[0].target == operand[0].target:
        return lhs[0].target
    return None


def _index(row, key):
    """新图校验精确类型，旧图仅接受约定的非负十进制序号。"""
    attrs = row.attributes()
    if attrs.get('_semantic_types') is not None:
        item = semantic_attribute(row, key)
        if not item.exact or type(item.value) is not int or item.value < 0:
            raise ValueError(key)
        return item.value
    raw = attrs[key]
    if type(raw) is int and raw >= 0:
        return raw
    if isinstance(raw, str) and re.fullmatch('0|[1-9][0-9]*', raw):
        return int(raw)
    raise ValueError(key)


def _ordered(edges, key):
    pairs = sorted(((_index(e, key), e) for e in edges), key=lambda pair: pair[0])
    if any(i != n for n, (i, _) in enumerate(pairs)):
        raise ValueError(key)
    return [e for _, e in pairs]


class _Precision:
    @property
    def precision(self):
        if self.exact:
            return 'exact'
        return 'summary' if getattr(self, 'items', ()) else 'unknown'


@dataclass(frozen=True)
class ValueProjection:
    values: tuple[int, ...]
    reason: str
    precision: str = 'summary'


@dataclass(frozen=True)
class DeclarationView(_Precision):
    items: tuple
    ids: tuple[int, ...]
    exact: bool
    reason: str | None


# 只读阶段仅保留当前图的弱引用和缺失归属的位置。索引不写入图或缓存文件。
_parameter_index = ContextVar('parameter_index', default=None)


def _missing_owner(graph, owner):
    size = graph.vcount(), graph.ecount()
    cached = _parameter_index.get()
    if cached is None or cached[0]() is not graph or cached[1] != size:
        missing = {}
        invalid_defaults = set()
        for v in graph.vs.select(label='parameter'):
            attrs = v.attributes()
            if attrs.get('language') != 'python':
                continue
            # 同文件的默认项共同使用定义时位置记录。出现正文矛盾后，
            # 该文件带默认项的声明只能给出兼容投影，不再用于精确绑定。
            if attrs.get('default_ast'):
                for edge in _edges(graph, v.index, 'default'):
                    if not default_matches(attrs, graph.vs[edge.target]):
                        invalid_defaults.add(attrs.get('file_path'))
            if sum(e['label'] == 'own' for e in v.in_edges()) != 1:
                missing.setdefault(attrs.get('file_path'), []).append(attrs.get('lineno') or 0)
        for lines in missing.values():
            lines.sort()
        _parameter_index.set((ref(graph), size, missing, invalid_defaults))
    else:
        missing, invalid_defaults = cached[2:]
    data = graph.vs[owner].attributes()
    if data.get('file_path') in invalid_defaults and any(
            e['label'] == 'own' and graph.vs[e.target].attributes().get('default_ast')
            for e in graph.vs[owner].out_edges()):
        return True
    lines = missing.get(data.get('file_path'))
    if not lines:
        return False
    # 没有归属边时仅按位置排除无关声明，不尝试恢复参数身份。
    start, end = data.get('lineno'), data.get('end_lineno')
    if not start or not end or not lines[0]:
        return True
    pos = bisect_left(lines, start)
    return pos < len(lines) and lines[pos] <= end


def python_parameters(graph, owner):
    """声明序号与默认项的共同读取入口。保留历史可证字段。"""
    from core.graph.normalizers.python.declarations import ParameterView
    rows = []
    ids = []
    reason = None
    edges = [e for e in graph.vs[owner].out_edges()
             if e['label'] == 'own' and graph.vs[e.target]['label'] == 'parameter']
    try:
        edges = _ordered(edges, 'index')
    except (ValueError, KeyError, TypeError):
        return DeclarationView((), (), False, 'declaration_order')
    for index, edge in enumerate(edges):
        data = graph.vs[edge.target].attributes()
        if not valid_slot(graph.vs[owner], data, index):
            reason = 'parameter_owner_unknown'
        defaults = _edges(graph, edge.target, 'default')
        state = data.get('default_state')
        kind = data.get('parameter_kind')
        if kind not in ('POSITIONAL_ONLY', 'POSITIONAL_OR_KEYWORD', 'VAR_POSITIONAL',
                        'KEYWORD_ONLY', 'VAR_KEYWORD'):
            kind = 'unknown'
            reason = 'parameter_kind_unknown'
        if state not in ('missing', 'none', 'expression'):
            state = 'unknown'
            reason = 'legacy_default_unknown'
        elif len(defaults) != int(state != 'missing') or (defaults and
                relation_error(data, graph.vs[defaults[0].target].attributes(), 'default', state)):
            state = 'unknown'
            reason = 'incomplete_default'
        ids.append(edge.target)
        rows.append(ParameterView(index, data['name'], kind, state,
                                  defaults[0].target if len(defaults) == 1 and state != 'unknown' else None))
    if _missing_owner(graph, owner):
        reason = 'incomplete_declaration'
    return DeclarationView(tuple(rows), tuple(ids), reason is None, reason)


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
class ArrayView(_Precision):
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
    try:
        return _array(graph, root)
    except (ValueError, KeyError, TypeError, IndexError):
        return ArrayView((), False, None, 'incomplete_array')


def _array(graph, root: int) -> ArrayView:
    """历史图仅能恢复原始值边，不能由值顺序反推键。"""
    if graph.vs[root].attributes().get('array_data') != 'items':
        args = _ordered(_edges(graph, root, 'arg'), 'arg_index')
        items = tuple(ArrayItem(int(e['arg_index']), None, None, e.target, 'legacy',
                                'unknown', None, 'unknown', None) for e in args)
        return ArrayView(items, False, None, 'legacy_keys_unknown')
    items = []
    attrs = graph.vs[root].attributes()
    untyped = attrs.get('_semantic_types') is None
    for edge in _ordered(_edges(graph, root, 'item'), 'index'):
        node = edge.target
        item = graph.vs[node]
        if item['label'] != 'array_item' or sum(
                e['label'] == 'ast' and e.attributes().get('role') == 'item'
                for e in item.in_edges()) != 1:
            return ArrayView((), False, None, 'invalid_item_owner')
        source = item.attributes()
        if not untyped and not valid_slot(attrs, source, len(items)):
            return ArrayView((), False, None, 'array_owner_unknown')
        if source.get('_semantic_types') is None:
            untyped = True
        elif not semantic_attribute(item, 'array_data').exact:
            return ArrayView((), False, None, 'invalid_array_data')
        data = json.loads(item['array_data'])
        keys = _edges(graph, node, 'key')
        values = _edges(graph, node, 'value')
        if (int(edge['index']) != len(items) or len(keys) != (data[1] != 'implicit')
                or len(values) != (data[0] != 'hole')):
            raise ValueError('数组项序号或键值关系不完整')
        for role, links, fact in (('key', keys, data[1:3]), ('value', values, data[3:5])):
            if links and source.get('_semantic_types') is not None:
                error = relation_error(source, graph.vs[links[0].target].attributes(), role, fact)
                if error:
                    return ArrayView((), False, None, error)
        items.append(ArrayItem(len(items), node, keys[0].target if keys else None,
                               values[0].target if values else None, *data))
    if attrs.get('item_count') in (None, ''):
        if attrs.get('_semantic_types') is None:
            return ArrayView(tuple(items), False, None, 'legacy_count_unknown')
        return ArrayView((), False, None, 'missing_item_count')
    if _index(graph.vs[root], 'item_count') != len(items):
        raise ValueError('数组项数不符')
    if untyped:
        return ArrayView(tuple(items), False, None, 'legacy_operand_unknown')
    if any(item.key_kind == 'unresolved' for item in items):
        return ArrayView(tuple(items), False, None, 'key_encoding_unknown')
    if any(item.value_kind == 'unresolved' for item in items):
        return ArrayView(tuple(items), False, None, 'value_encoding_unknown')
    final, reason = _final(items)
    return ArrayView(tuple(items), reason not in ('hole', 'ambiguous_reference'), final, reason)


def php_values(graph, root: int, *, plain_only=False) -> tuple[int, ...]:
    """只投影值。要求普通列表时，非普通项使整份投影不可用，不能漏项后继续判断。"""
    return php_projection(graph, root, plain_only=plain_only).values


def php_projection(graph, root, *, plain_only=False):
    array = php_array(graph, root)
    if not array.exact and not array.items:
        return ValueProjection((), array.reason, 'unknown')
    if plain_only and any(i.form not in ('item', 'legacy') for i in array.items):
        return ValueProjection((), 'not_plain', 'unknown')
    values = tuple(i.value_id for i in array.items if i.value_id is not None)
    return ValueProjection(values, array.reason or 'keys_and_forms_omitted')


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
class SequenceView(_Precision):
    kind: str
    items: tuple[Slot, ...]
    exact: bool
    runtime_count: int | None
    reason: str | None

    @property
    def runtime_reason(self):
        if self.runtime_count is not None:
            return None
        return self.reason or 'expansion_unknown'


def _sequence(graph, root, call):
    try:
        return _read_sequence(graph, root, call)
    except (KeyError, TypeError, ValueError):
        kind = 'call' if call else graph.vs[root].attributes().get('container_kind')
        return SequenceView(kind or 'unknown', (), False, None, 'incomplete_sequence')


def _read_sequence(graph, root, call):
    attrs = graph.vs[root].attributes()
    kind = 'call' if call else attrs.get('container_kind')
    if not call and attrs.get('raw_type') in ('List', 'Tuple') and kind != attrs['raw_type'].lower():
        return SequenceView(kind or 'unknown', (), False, None, 'invalid_container')
    if not call and kind not in ('tuple', 'list'):
        raise ValueError('该节点没有列表或元组结构')
    edges = _edges(graph, root, 'arg' if call else 'value')
    index_key = 'syntax_index' if call else 'index'
    legacy = call and attrs.get('argument_format') != 'roots'
    known = not legacy and all(e.attributes().get(index_key) not in (None, '') for e in edges)
    if call:
        edges = _ordered(edges, 'arg_index')
    if not legacy:
        count = _index(graph.vs[root], 'argument_count' if call else 'item_count')
        if len(edges) != count or (not known and not call):
            raise ValueError('语法项序号或数量不完整')
        if known:
            edges = _ordered(edges, index_key)

    items = []
    expanded = False
    unsupported = False
    for edge in edges:
        data = edge.attributes()
        form = data.get('arg_kind') or 'unknown'
        if not call and (edge.target == root or sum(
                e['label'] == 'ast' and e.attributes().get('role') == 'value'
                and is_sequence(graph.vs[e.source].attributes())
                for e in graph.vs[edge.target].in_edges()) != 1):
            return SequenceView(kind, (), False, None, 'invalid_member_owner')
        if not call and form not in ('star', 'value'):
            return SequenceView(kind, (), False, None, 'invalid_member')
        if call and not legacy and (form not in ('positional', 'keyword', 'star', 'double_star')
                                    or not valid_keyword(form, data.get('keyword'))):
            return SequenceView(kind, (), False, None, 'invalid_keyword')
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
    return python_projection(graph, call).values


def python_projection(graph, call):
    """仅汇总叶节点，不能用来恢复实参数、关键字名和嵌套层次。"""
    arguments = python_arguments(graph, call)
    if not arguments.exact and not arguments.items:
        return ValueProjection((), arguments.reason, 'unknown')
    pending = [(item, True) for item in reversed(arguments.items)]
    visited = set()
    values = []
    reason = arguments.reason
    while pending:
        slot, emit = pending.pop()
        attrs = graph.vs[slot.root_id].attributes()
        if is_sequence(attrs):
            if slot.root_id in visited:
                return ValueProjection((), 'sequence_cycle_or_reuse', 'unknown')
            visited.add(slot.root_id)
            children = python_items(graph, slot.root_id)
            if not children.exact and not children.items:
                return ValueProjection((), children.reason, 'unknown')
            reason = reason or children.reason
            # 展开的操作数只投影一次，仍检查其子树的完整性。
            if emit and slot.kind in ('star', 'double_star'):
                values.append(slot.root_id)
                emit = False
            pending.extend((child, emit) for child in reversed(children.items))
        elif emit:
            values.append(slot.root_id)
    return ValueProjection(tuple(values), reason or 'argument_boundaries_omitted')


@dataclass(frozen=True)
class ComparisonOperand:
    index: int
    root_id: int
    role: str
    kind: str
    value: object
    span: tuple[int, ...] | None


@dataclass(frozen=True)
class ComparisonStep:
    """guard 为必须先成立的比较序号，首段没有前置条件。"""
    index: int
    kind: str
    left_id: int
    right_id: int
    guard: int | None
    span: tuple[int, ...] | None


@dataclass(frozen=True)
class ComparisonView(_Precision):
    operands: tuple[ComparisonOperand, ...]
    operators: tuple[ComparisonStep, ...]
    exact: bool
    reason: str | None


def python_comparisons(graph, root: int) -> ComparisonView:
    """读取结构化比较序列，不按边插入顺序、表达式文本或首符号补猜。"""
    from core.graph.node_edge_schema import PYTHON_COMPARISON_KINDS

    raw = graph.vs[root].attributes().get('comparison_ops')
    if not raw:
        return ComparisonView((), (), False, 'legacy_comparison_unknown')
    operands = []
    steps = []
    reason = None
    try:
        ops = json.loads(raw)
        edges = [e for e in graph.vs[root].out_edges() if e['label'] == 'ast']
        if not isinstance(ops, list) or not ops or len(edges) != len(ops) + 1:
            return ComparisonView((), (), False, 'comparison_arity')
        if len({e.target for e in edges}) != len(edges):
            return ComparisonView((), (), False, 'duplicate_operand')
        for i, edge in enumerate(_ordered(edges, 'operand_index')):
            role = 'right' if i else 'left'
            if edge['role'] != role:
                return ComparisonView((), (), False, 'operand_order')
            kind, value = decode_operand(edge['operand_data'])
            span = operand_position(edge['span'])
            if not span:
                reason = 'position_unknown'
            if graph.vs[edge.target]['label'] == 'unknown_expression':
                reason = 'unsupported_operand'
            operands.append(ComparisonOperand(i, edge.target, role, kind, value, span))

        for i, op in enumerate(ops):
            if (type(op['op_index']) is not int or op['op_index'] != i
                    or op['op_kind'] not in PYTHON_COMPARISON_KINDS):
                return ComparisonView((), (), False, 'operator_order')
            guard = op['guard']
            if (i == 0 and guard is not None) or (i and (
                    guard != {'previous_true': i - 1} or type(guard['previous_true']) is not int)):
                return ComparisonView((), (), False, 'comparison_guard')
            left, right = operands[i:i + 2]
            span = comparison_position(op['span'])
            if not span:
                reason = 'position_unknown'
            elif ((left.span and left.span[2:] > span[:2])
                  or (right.span and span[2:] > right.span[:2])):
                return ComparisonView((), (), False, 'comparison_position')
            steps.append(ComparisonStep(i, op['op_kind'], left.root_id, right.root_id,
                                        guard['previous_true'] if guard else None, span))
    except (KeyError, TypeError, ValueError, OverflowError):
        return ComparisonView((), (), False, 'invalid_comparison')
    return ComparisonView(tuple(operands), tuple(steps), reason is None, reason)


def semantic_attribute(record, name):
    """读取归一化扩展属性。历史图缺少类型证据时仅提供兼容值。"""
    from core.graph.semantic_fields import decode_field
    return decode_field(record.attributes(), name)


def python_format(graph, root):
    """按出现次序返回文本或表达式节点、转换符和可选格式子串编号。"""
    validate_expression(graph, root)
    parent = graph.vs[root]
    links = _ordered(_edges(graph, root, 'segment'), 'index')
    if parent['raw_type'] != 'JoinedStr' or len(links) != _index(parent, 'item_count'):
        raise ValueError('格式片段缺失')
    parts = []
    for edge in links:
        part = graph.vs[edge.target]
        if part['label'] == 'const':
            parts.append((part.index, None, None))
        else:
            values = _edges(graph, part.index, 'value')
            specs = _edges(graph, part.index, 'format_spec')
            if (part['raw_type'] != 'FormattedValue' or len(values) != 1
                    or len(specs) != semantic_attribute(part, 'has_spec').value):
                raise ValueError('格式参数不完整')
            parts.append((values[0].target, part['conversion'], specs[0].target if specs else None))
    return tuple(parts)


def python_slice(graph, root):
    """返回下界、上界、步长的节点编号。仅语法缺席返回空位。"""
    validate_expression(graph, root)
    node = graph.vs[root]
    slots = ('lower', 'upper', 'step')
    names = semantic_attribute(node, 'slice_slots').value
    if node['raw_type'] != 'Slice' or not isinstance(names, str) or names != ','.join(k for k in slots if k in names):
        raise ValueError('无效切片')
    result = []
    for i, key in enumerate(slots):
        links = _edges(graph, root, key)
        if len(links) != int(key in names) or (links and _index(links[0], 'index') != i):
            raise ValueError('切片槽位错位')
        result.append(links[0].target if links else None)
    return tuple(result)


def php_offset(graph, member: int) -> dict:
    """从成员目标读取容器编号、从零开始的层次与下标语法，不推断运行值。"""
    from core.graph.semantic_contract import read_offset
    return read_offset(graph, member)
