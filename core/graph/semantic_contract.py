"""Python 与 PHP 已声明结构的局部约束。组图和缓存读取使用相同的基数与序号检查。"""
import ast
import hashlib
from collections import defaultdict
from functools import lru_cache
import json

from core.graph.semantic_fields import TYPES, decode_field
from core.graph.node_edge_schema import PYTHON_COMPARISON_KINDS


# 这些节点的直接语法子项分别对应独立的出现位置，不包括比较链等共享关系。
EXPRESSION_ROLES = {
    'Subscript': ('container', 'index'),
    'Slice': ('lower', 'upper', 'step'),
    'JoinedStr': ('segment',),
    'FormattedValue': ('value', 'format_spec'),
}


def expression_slot(parent, role, ordinal):
    return f'{parent}:{role}:{ordinal}'


def comparison_position(coords):
    if coords is None or coords == []:
        return None
    if (not isinstance(coords, list) or len(coords) != 4 or any(type(n) is not int for n in coords)
            or coords[0] < 1 or min(coords[1], coords[3]) < 0 or coords[:2] >= coords[2:]):
        raise ValueError('比较位置无效')
    return tuple(coords)


def operand_position(encoded):
    if not isinstance(encoded, str):
        raise ValueError('操作数位置无效')
    return comparison_position([int(n) for n in encoded.split(',')] if encoded else None)


def decode_operand(encoded, loads=None):
    data = (loads or json.loads)(encoded)
    if not isinstance(data, list) or len(data) != 2:
        raise ValueError('操作数记录无效')
    kind, value = data
    native = getattr(ast, kind, None) if isinstance(kind, str) else None
    if not isinstance(native, type) or not issubclass(native, ast.expr) or isinstance(value, list):
        raise ValueError('操作数类型无效')
    if kind == 'Name':
        if not isinstance(value, str) or not value:
            raise ValueError('缺少标识符')
    elif kind != 'Constant':
        if value is not None:
            raise ValueError('复合表达式应由节点表示')
    elif isinstance(value, dict):
        if len(value) != 1:
            raise ValueError('字面值记录无效')
        if 'bytes' in value:
            value = bytes.fromhex(value['bytes'])
        elif 'complex' in value:
            parts = value['complex']
            if not isinstance(parts, list) or len(parts) != 2 or any(type(x) not in (float, int) for x in parts):
                raise ValueError('复数字面值无效')
            value = complex(*parts)
        elif value.get('ellipsis') is True:
            value = Ellipsis
        else:
            raise ValueError('未知字面值')
    return kind, value


def valid_keyword(kind, name):
    return isinstance(name, str) and bool(name) if kind == 'keyword' else name in ('', None)


def is_sequence(node):
    return ((node.get('label') == 'const' and node.get('raw_type') in ('List', 'Tuple'))
            or bool(node.get('container_kind')))


def _sequence_errors(members):
    """每个成员语法节点至多一个容器父项。沿唯一父项回溯，每条边至多处理一次。"""
    from core.graph.graph_builder import GraphStructureError
    parents = {}
    for path, pos, edge in members:
        child = edge['target']
        if child in parents:
            yield GraphStructureError(path, pos, edge, 'target', 'duplicate_member')
        else:
            parents[child] = path, pos, edge
    done = set()
    for child in parents:
        active = set()
        while child in parents and child not in done:
            active.add(child)
            path, pos, edge = parents[child]
            child = edge['source']
            if child in active:
                yield GraphStructureError(path, pos, edge, 'target', 'sequence_cycle')
                break
        done.update(active)


def array_operand(occurrence, role, kind, value):
    """出现序号仅在文件内有效。键值使用带类型的语义值，不依赖展示名称。"""
    return json.dumps([occurrence, role, kind, value], ensure_ascii=False, separators=(',', ':'))


def valid_slot(parent, child, index, *, stored=True):
    """文件内身份只依赖声明或数组的语法位置、项序号和子项出现位置。"""
    try:
        attrs = child if stored else child['attrs']
        origin = parent['syntax_origin']
        if not origin or not origin.startswith(f"{parent['lineno']}:"):
            return False
        prefix = f"{origin}:{index}:{child['lineno']}:"
        if child['label'] == 'parameter':
            return attrs['syntax_slot'] == prefix + str(attrs['col_offset'])
        return attrs['syntax_slot'] == prefix + f"{attrs['source_offset']}:{attrs['array_occurrence']}"
    except (KeyError, AttributeError, TypeError):
        return False


def default_matches(param, expr):
    try:
        return (param['default_ast'] == expr['expression_ast']
                and param['default_span'] == f"{expr['lineno']}:{expr['col_offset']}:{expr['end_lineno']}:{expr['end_col_offset']}")
    except KeyError:
        return False


def relation_error(source, target, role, fact, *, stored=True, decode_types=None):
    """局部建图、持久化复查与历史只读共用相同的归属证据。"""
    def field(row, name):
        if not stored:
            return row.get('attrs', row).get(name)
        item = decode_field(row, name, decode_types=decode_types)
        return item.value if item.present and item.exact else None

    if source.get('file_path') and source['file_path'] != target.get('attrs', target).get('file_path'):
        return 'cross_file_endpoint'
    if role == 'default':
        if target['label'] != 'default_expression' or target['language'] != 'python':
            return 'invalid_default_target'
        origin = field(source, 'default_origin')
        if not origin or origin != field(target, 'default_origin'):
            return 'default_owner_mismatch'
        expression = field(target, 'expression_ast')
        if not default_matches(source, target if stored else {**target, **target['attrs']}):
            return 'default_content_mismatch'
        if not expression or (fact == 'none') != (expression == 'Constant(value=None)'):
            return 'default_state_mismatch'
    else:
        occurrence = field(source, 'array_occurrence')
        if type(occurrence) is not int or occurrence < 0:
            return 'missing_array_occurrence'
        if target['language'] != 'php' or target['label'] in ('file', 'array_item'):
            return 'invalid_array_target'
        if field(target, 'array_operand') != array_operand(occurrence, role, *fact):
            return 'array_operand_mismatch'
        if fact[0] == 'array' and field(target, 'array_data') != 'items':
            return 'invalid_nested_array'
        if fact[0] in ('integer', 'string', 'int', 'float', 'str') and target['label'] != 'const':
            return 'invalid_literal_target'
    return None


def _validate(path, index, node, links, decode_types, owners, target_node, claimed, cached_field=None):
    loads = decode_types or json.loads

    def fail(field, reason, link=None):
        from core.graph.graph_builder import GraphStructureError
        pos, edge = link if link is not None else (None, {'source': index})
        raise GraphStructureError(path, pos, edge, field, reason)

    def value(data, key, link=None):
        if decode_types is None:
            return data.get(key)
        tags, raw = data.get(TYPES), data.get(key)
        if cached_field and type(tags) is str and type(raw) is str:
            decoded = cached_field(tags, key, raw)
        else:
            decoded = decode_field(data, key, decode_types=decode_types)
        if not decoded.exact or not decoded.present:
            fail(key, 'missing_evidence', link)
        return decoded.value

    def number(data, key, link=None):
        result = value(data, key, link)
        if type(result) is not int or result < 0:
            fail(key, 'invalid_index', link)
        return result

    def ordered(items, key, count):
        seen = set()
        for link in items:
            n = number(link[1], key, link)
            if n in seen:
                fail(key, 'duplicate_index', link)
            seen.add(n)
        if len(seen) != count:
            fail(key, 'missing_role' if len(seen) < count else 'extra_role')
        if seen and max(seen) >= count:
            fail(key, 'index_gap')

    def require(role, count):
        actual = len(roles[role])
        if actual != count:
            fail(role, 'missing_role' if actual < count else 'extra_role')

    def check_target(role, fact):
        for link in roles[role]:
            target = link[1]['target']
            if target == index or ('operand', target) in claimed:
                fail('target', 'invalid_operand_owner', link)
            claimed.add(('operand', target))
            row = target_node(target)
            if decode_types is not None:
                row = row.attributes()
            error = relation_error(node, row, role, fact, stored=decode_types is not None,
                                   decode_types=decode_types)
            if error:
                fail('target', error, link)

    roles = defaultdict(list)
    for link in links:
        data = link[1]
        if data['label'] == 'own':
            roles['parameter'].append(link)
        else:
            role = data.get('role')
            if type(role) is not str or not role:
                fail('role', 'missing_role', link)
            if decode_types is not None:
                value(data, 'role', link)
            roles[role].append(link)

    language = node.get('language')
    raw = node.get('raw_type')
    if language == 'python':
        if raw in EXPRESSION_ROLES:
            position = number(node, 'expression_position')
            for link in links:
                edge = link[1]
                role = edge['role']
                if role not in EXPRESSION_ROLES[raw]:
                    fail('role', 'extra_role', link)
                target = edge['target']
                child = target_node(target)
                attrs = child.attributes() if decode_types else child['attrs']
                # 文件内父项先于子项创建。序号不依赖合图后重新分配的节点编号。
                if (target == index or ('expression', target) in claimed
                        or child['language'] != 'python'
                        or (decode_types and node.get('file_path') != attrs.get('file_path'))
                        or (attrs.get('raw_type') in EXPRESSION_ROLES
                            and number(attrs, 'expression_position', link) <= position)):
                    fail('target', 'invalid_expression_owner', link)
                claimed.add(('expression', target))
                ordinal = number(edge, 'index', link) if role in ('segment', 'lower', 'upper', 'step') else ''
                if value(attrs, 'expression_owner', link) != expression_slot(position, role, ordinal):
                    fail('target', 'expression_slot_mismatch', link)
        if roles.get('parameter'):
            ordered(roles['parameter'], 'index', len(roles['parameter']))
            for link in roles['parameter']:
                if not valid_slot(node, target_node(link[1]['target']), link[1]['index'],
                                  stored=decode_types is not None):
                    fail('target', 'parameter_owner_mismatch', link)
        if node['label'] == 'parameter':
            if owners != 1:
                fail('own', 'missing_role' if not owners else 'extra_role')
            if value(node, 'parameter_kind') not in ('POSITIONAL_ONLY', 'POSITIONAL_OR_KEYWORD',
                                                     'VAR_POSITIONAL', 'KEYWORD_ONLY', 'VAR_KEYWORD'):
                fail('parameter_kind', 'missing_evidence')
            state = value(node, 'default_state')
            if state not in ('none', 'missing', 'expression'):
                fail('default_state', 'missing_evidence')
            require('default', int(state != 'missing'))
            check_target('default', state)
        elif raw == 'Subscript':
            if value(node, 'type') != 'subscript':
                fail('type', 'invalid_subscript')
            require('container', 1)
            require('index', 1)
        elif raw == 'Slice':
            slots = ('lower', 'upper', 'step')
            names = value(node, 'slice_slots')
            if type(names) is not str or names != ','.join(key for key in slots if key in names):
                fail('slice_slots', 'invalid_slots')
            for n, key in enumerate(slots):
                require(key, int(key in names))
                for link in roles[key]:
                    if number(link[1], 'index', link) != n:
                        fail(key, 'invalid_index', link)
        elif raw == 'JoinedStr':
            count = number(node, 'item_count')
            require('segment', count)
            ordered(roles['segment'], 'index', count)
            for link in roles['segment']:
                part = target_node(link[1]['target'])
                attrs = part.attributes() if decode_types else part['attrs']
                if not ((part['label'] == 'const' and attrs.get('type') == 'string')
                        or attrs.get('raw_type') == 'FormattedValue'):
                    fail('segment', 'invalid_target', link)
        elif raw == 'FormattedValue':
            if value(node, 'conversion') not in ('', 's', 'r', 'a'):
                fail('conversion', 'invalid_conversion')
            require('value', 1)
            has_spec = value(node, 'has_spec')
            if type(has_spec) is not bool:
                fail('has_spec', 'invalid_type')
            require('format_spec', int(has_spec))
            for link in roles['format_spec']:
                spec = target_node(link[1]['target'])
                attrs = spec.attributes() if decode_types else spec['attrs']
                if attrs.get('raw_type') != 'JoinedStr':
                    fail('format_spec', 'invalid_target', link)
        elif is_sequence(node):
            if raw not in ('List', 'Tuple') or value(node, 'container_kind') != raw.lower():
                fail('container_kind', 'invalid_container')
            count = number(node, 'item_count')
            require('value', count)
            ordered(roles['value'], 'index', count)
            for link in roles['value']:
                if value(link[1], 'arg_kind', link) not in ('value', 'star'):
                    fail('arg_kind', 'invalid_member', link)
        elif (node['label'] == 'operator' and raw == 'Call') or node.get('argument_format') == 'roots':
            if value(node, 'argument_format') != 'roots':
                fail('argument_format', 'missing_evidence')
            require('callee', 1)
            count = number(node, 'argument_count')
            require('arg', count)
            args = roles['arg']
            ordered(args, 'arg_index', count)
            for link in args:
                kind = value(link[1], 'arg_kind', link)
                if kind not in ('positional', 'keyword', 'star', 'double_star'):
                    fail('arg_kind', 'missing_evidence', link)
                name = value(link[1], 'keyword', link) if kind == 'keyword' else link[1].get('keyword')
                if not valid_keyword(kind, name):
                    fail('keyword', 'invalid_keyword', link)
            if not all(value(link[1], 'syntax_index', link) == '' for link in args):
                ordered(args, 'syntax_index', count)
        elif node['label'] == 'operator' and raw == 'Compare':
            try:
                ops = loads(value(node, 'comparison_ops'))
                if not isinstance(ops, list) or not ops:
                    fail('comparison_ops', 'missing_evidence')
                for i, op in enumerate(ops):
                    if type(op['op_index']) is not int or op['op_index'] != i:
                        fail('op_index', 'invalid_index')
                    if op['op_kind'] not in PYTHON_COMPARISON_KINDS:
                        fail('op_kind', 'invalid_operator')
                    guard = op['guard']
                    if ((not i and guard is not None) or
                            (i and (guard != {'previous_true': i - 1} or type(guard['previous_true']) is not int))):
                        fail('guard', 'invalid_guard')
            except (KeyError, TypeError, json.JSONDecodeError):
                fail('comparison_ops', 'invalid_operator')
            require('left', 1)
            require('right', len(ops))
            operands = roles['left'] + roles['right']
            ordered(operands, 'operand_index', len(ops) + 1)
            if number(operands[0][1], 'operand_index') != 0:
                fail('left', 'invalid_index')
            if len({e['target'] for _, e in operands}) != len(operands):
                fail('operand_index', 'duplicate_operand')
            if len(links) != len(operands):
                fail('role', 'extra_role')
            spans = [None] * len(operands)
            for link in operands:
                edge = link[1]
                encoded = value(edge, 'operand_data', link)
                try:
                    decode_operand(encoded, loads)
                except (ValueError, TypeError, OverflowError):
                    fail('operand_data', 'invalid_operand', link)
                span = value(edge, 'span', link)
                try:
                    spans[int(edge['operand_index'])] = operand_position(span)
                except (ValueError, TypeError):
                    fail('span', 'invalid_position', link)
            for i, op in enumerate(ops):
                try:
                    span = comparison_position(op['span'])
                except (KeyError, ValueError):
                    fail('span', 'invalid_position')
                left, right = spans[i:i + 2]
                if span and ((left and left[2:] > span[:2]) or (right and span[2:] > right[:2])):
                    fail('span', 'invalid_position')
    elif language == 'php':
        if node['label'] == 'return' and node.get('has_value') not in (None, ''):
            has_value = value(node, 'has_value')
            if type(has_value) is not bool:
                fail('has_value', 'invalid_type')
            require('value', int(has_value))
        # PHP 未支持的实参可能留出空位，只验证已记录的序号不重复。
        seen_args = set()
        for link in roles.get('arg', ()):
            arg = number(link[1], 'arg_index', link)
            if arg in seen_args:
                fail('arg_index', 'duplicate_index', link)
            seen_args.add(arg)
        if raw == 'Array' or node.get('array_data') == 'items':
            if raw != 'Array' or node['label'] != 'operator' or value(node, 'array_data') != 'items':
                fail('array_data', 'missing_evidence')
            ordered(roles['item'], 'index', number(node, 'item_count'))
            for link in roles['item']:
                target = link[1]['target']
                item = target_node(target)
                if target == index or item['label'] != 'array_item' or item['language'] != 'php':
                    fail('target', 'invalid_item', link)
                if target in claimed:
                    fail('target', 'duplicate_item', link)
                if not valid_slot(node, item, link[1]['index'], stored=decode_types is not None):
                    fail('target', 'array_owner_mismatch', link)
                claimed.add(target)
        elif roles.get('item'):
            fail('source', 'invalid_array', roles['item'][0])
        elif node['label'] == 'array_item':
            try:
                data = loads(value(node, 'array_data'))
            except (TypeError, json.JSONDecodeError):
                fail('array_data', 'missing_evidence')
            if not isinstance(data, list) or len(data) != 5:
                fail('array_data', 'missing_evidence')
            form, key_kind, key, kind, literal = data
            if (form not in ('item', 'reference', 'spread', 'hole', 'ambiguous_reference')
                    or key_kind not in ('implicit', 'integer', 'string', 'dynamic', 'null', 'conversion', 'unresolved')
                    or (key_kind == 'integer' and type(key) is not int)
                    or (key_kind == 'string' and type(key) is not str)
                    or (key_kind in ('implicit', 'dynamic', 'null', 'unresolved') and key is not None)
                    or (form in ('spread', 'hole', 'ambiguous_reference') and key_kind != 'implicit')
                    or kind not in ('str', 'int', 'float', 'bool', 'true', 'false', 'dynamic', 'array', 'null', 'unresolved')
                    or (kind in ('str', 'int', 'float', 'bool') and type(literal).__name__ != kind)
                    or (kind in ('true', 'false') and literal is not (kind == 'true'))
                    or (kind in ('dynamic', 'array', 'null', 'unresolved') and literal is not None)):
                fail('array_data', 'invalid_item')
            require('key', int(data[1] != 'implicit'))
            require('value', int(data[0] != 'hole'))
            check_target('key', (key_kind, key))
            check_target('value', (kind, literal))


def validate_file(path, nodes, edges):
    language = nodes[0].get('language')
    if language not in ('python', 'php'):
        return
    grouped = defaultdict(list)
    owners = defaultdict(int)
    for i, edge in enumerate(edges):
        if edge['label'] == 'ast' or (edge['label'] == 'own' and language == 'python'
                                      and nodes[edge['target']]['label'] == 'parameter'):
            if edge['label'] == 'own':
                owners[edge['target']] += 1
            grouped[edge['source']].append((i, {**edge.get('attrs', {}), **edge}))
    claimed = set()
    members = []
    for i, node in enumerate(nodes):
        data = {**node.get('attrs', {}), **node}
        links = grouped.get(i, ())
        _validate(path, i, data, links, None,
                  owners.get(i, 0), nodes.__getitem__, claimed)
        if language == 'python' and is_sequence(data):
            members.extend((path, pos, e) for pos, e in links if e.get('role') == 'value')
    for error in _sequence_errors(members):
        raise error
    if language == 'php':
        from core.graph.graph_builder import GraphStructureError
        for i, node in enumerate(nodes):
            if node['label'] == 'array_item' and i not in claimed:
                raise GraphStructureError(path, None, dict(target=i), 'item', 'missing_owner')


def validate_expression(graph, root):
    """直接读者只复核所读语法组件，包括包围切片的下标及嵌套格式说明。"""
    pending = [root]
    seen = set()
    claimed = set()
    while pending:
        index = pending.pop()
        if index in seen:
            continue
        seen.add(index)
        vertex = graph.vs[index]
        node = vertex.attributes()
        if node.get('raw_type') not in EXPRESSION_ROLES:
            continue
        links = []
        owned = False
        for edge in vertex.incident(mode='all'):
            if edge['label'] != 'ast':
                continue
            if edge.source == index:
                links.append((edge.index, dict(edge.attributes(), source=index, target=edge.target)))
                pending.append(edge.target)
            elif graph.vs[edge.source].attributes().get('raw_type') in EXPRESSION_ROLES:
                pending.append(edge.source)
                owned = True
        if not owned and (node.get('expression_owner') or node['raw_type'] == 'FormattedValue'):
            raise ValueError('语法子项缺少归属')
        _validate(node.get('file_path'), index, node, links, json.loads, 0, graph.vs.__getitem__, claimed)


def _valid_offset_expr(expr):
    if not isinstance(expr, dict):
        return False
    kind = expr.get('kind')
    if kind == 'call':
        return (set(expr) == {'kind', 'name', 'args'} and isinstance(expr['name'], str)
                and bool(expr['name']) and isinstance(expr['args'], list)
                and all(_valid_offset_expr(arg) and arg['kind'] != 'missing' for arg in expr['args']))
    if kind == 'offset':
        return (set(expr) == {'kind', 'base', 'index'} and _valid_offset_expr(expr['base'])
                and _valid_offset_expr(expr['index']))
    if kind in ('missing', 'unknown'):
        return set(expr) == {'kind'}
    return (kind in ('variable', 'string', 'int') and set(expr) == {'kind', 'value'}
            and type(expr['value']) is (int if kind == 'int' else str))


def read_offset(graph, member):
    """仅对已绑定的数组成员解码，旧图缺少类型证据时拒绝精确读取。"""
    vertex = graph.vs[member]
    node = vertex.attributes()
    links = [e for e in vertex.in_edges() if e['label'] == 'member']
    if len(links) != 1 or node.get('language') != 'php' or node.get('type') != 'property':
        raise ValueError('下标缺少唯一的数组成员关系')
    edge = links[0]
    attrs = edge.attributes()
    owner = graph.vs[edge.source].attributes()
    field = decode_field(node, 'offset_data')
    data = field.value if field.exact else None
    if (owner.get('language') != 'php' or owner.get('file_path') != node.get('file_path')
            or attrs.get('access_type') != 'array_offset' or not isinstance(data, str)
            or attrs.get('offset_digest') != hashlib.sha256(data.encode()).hexdigest()):
        raise ValueError('数组下标证据不完整')
    for endpoint, key in ((node, 'offset_slot'), (owner, 'offset_owner')):
        identity = decode_field(endpoint, key)
        if type(identity.value) is not int or identity != decode_field(attrs, key):
            raise ValueError('数组下标归属不符')
    record = json.loads(data)
    if (not isinstance(record, dict) or set(record) != {'depth', 'index'}
            or type(record['depth']) is not int or record['depth'] < 0
            or not _valid_offset_expr(record['index'])):
        raise ValueError('数组下标表达式不完整')
    return dict(record['index'], depth=record['depth'], container=edge.source)


def stored_errors(graph):
    """重新检查图上实际关系。历史查看不改写任何属性或凭据。"""
    from core.graph.graph_builder import GraphStructureError

    if not graph.vcount():
        return []
    if not {'language', 'label'} <= set(graph.vs.attributes()) or (
            graph.ecount() and 'label' not in graph.es.attributes()):
        return [dict(file='', field='label', reason='missing_evidence')]
    # 本轮相同的清单、比较记录和数组字面量只解码一次。字段还需同时
    # 匹配原始类型清单、字段名和字符串值，端点与归属逐条重新核验。
    decode_types = lru_cache(maxsize=256)(json.loads)

    @lru_cache(maxsize=512)
    def cached_field(tags, key, raw):
        return decode_field({TYPES: tags, key: raw}, key, decode_types=decode_types)

    versions = graph['build_versions'] if 'build_versions' in graph.attributes() else {}
    check_offsets = isinstance(versions, dict) and isinstance(versions.get('php'), int) and versions['php'] >= 32
    vertices = graph.vs
    labels = vertices['label']
    paths = vertices['file_path'] if 'file_path' in vertices.attributes() else None
    errors = []
    claimed = set()
    unowned = []
    members = []
    for vertex in vertices:
        lang = vertex['language']
        if lang not in ('python', 'php'):
            continue
        node = vertex.attributes()
        path = node.get('file_path') or node.get('name', '')
        if lang == 'python' and (node.get('expression_owner') or node.get('raw_type') == 'FormattedValue'):
            if not any(e['label'] == 'ast' and vertices[e.source].attributes().get('raw_type') in EXPRESSION_ROLES
                       for e in vertex.in_edges()):
                errors.append(GraphStructureError(path, None, dict(target=vertex.index),
                                                  'expression_owner', 'missing_owner').detail)
        if lang == 'php' and (node.get('offset_data') or node.get('offset_slot') or (
                check_offsets and node['label'] == 'identifier'
                and any(e['label'] == 'member' and e.attributes().get('access_type') == 'array_offset'
                        for e in vertex.in_edges()))):
            try:
                read_offset(graph, vertex.index)
            except ValueError:
                errors.append(GraphStructureError(path, None, dict(target=vertex.index),
                                                  'offset_data', 'invalid_offset').detail)
        if lang == 'php' and node['label'] == 'array_item':
            # 某个根若提前校验失败，后续位置尚未登记。用实际入边确认孤立项。
            if vertex.index not in claimed and not any(
                    e['label'] == 'ast' and e.attributes().get('role') == 'item'
                    and vertices[e.source]['language'] == 'php' for e in vertex.in_edges()):
                unowned.append((vertex.index, path))
        links = []
        try:
            owners = 0
            if lang == 'python' and node['label'] == 'parameter':
                owners = sum(e['label'] == 'own' for e in vertex.in_edges())
            for edge in vertex.out_edges():
                if edge['label'] not in ('ast', 'own'):
                    continue
                target = edge.target
                if node.get('file_path') and paths[target] != path:
                    raise GraphStructureError(path, edge.index, dict(source=edge.source, target=edge.target),
                                              'target', 'cross_file_endpoint')
                if edge['label'] == 'ast' or (lang == 'python' and labels[target] == 'parameter'):
                    data = edge.attributes()
                    data['source'] = vertex.index
                    data['target'] = target
                    links.append((edge.index, data))
            if lang == 'python' and is_sequence(node):
                members.extend((path, pos, e) for pos, e in links if e.get('role') == 'value')
            _validate(path, vertex.index, node, links, decode_types, owners, vertices.__getitem__, claimed, cached_field)
        except GraphStructureError as exc:
            errors.append(exc.detail)
    for i, path in unowned:
        errors.append(GraphStructureError(path, None, dict(target=i), 'item', 'missing_owner').detail)
    errors.extend(error.detail for error in _sequence_errors(members))
    return errors
