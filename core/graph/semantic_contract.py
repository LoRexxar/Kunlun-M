"""Python 与 PHP 已声明结构的局部约束。组图和缓存读取使用相同的基数与序号检查。"""
from collections import defaultdict
import json

from core.graph.semantic_fields import decode_field
from core.graph.node_edge_schema import PYTHON_COMPARISON_KINDS


def _validate(path, index, node, links, stored):
    from core.graph.graph_builder import GraphStructureError

    def fail(field, reason, link=None):
        pos, edge = link if link is not None else (None, {'source': index})
        raise GraphStructureError(path, pos, edge, field, reason)

    def value(data, key, link=None):
        if not stored:
            return data.get(key)
        decoded = decode_field(data, key)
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

    roles = defaultdict(list)
    for link in links:
        data = link[1]
        if data['label'] == 'own':
            roles['parameter'].append(link)
        else:
            if not data.get('role'):
                fail('role', 'missing_role', link)
            roles[data['role']].append(link)

    language = node.get('language')
    raw = node.get('raw_type')
    if language == 'python':
        if roles.get('parameter'):
            ordered(roles['parameter'], 'index', len(roles['parameter']))
        if node['label'] == 'parameter':
            state = value(node, 'default_state')
            if state not in ('none', 'missing', 'expression'):
                fail('default_state', 'missing_evidence')
            require('default', int(state != 'missing'))
        elif node.get('container_kind') in ('list', 'tuple'):
            count = number(node, 'item_count')
            require('value', count)
            ordered(roles['value'], 'index', count)
        elif node.get('argument_format') == 'roots':
            count = number(node, 'argument_count')
            require('arg', count)
            args = roles['arg']
            ordered(args, 'arg_index', count)
            if not all(value(link[1], 'syntax_index', link) == '' for link in args):
                ordered(args, 'syntax_index', count)
        elif raw == 'Compare':
            try:
                ops = json.loads(value(node, 'comparison_ops'))
                if not isinstance(ops, list) or not ops:
                    fail('comparison_ops', 'missing_evidence')
                for i, op in enumerate(ops):
                    if type(op['op_index']) is not int or op['op_index'] != i:
                        fail('op_index', 'invalid_index')
                    if op['op_kind'] not in PYTHON_COMPARISON_KINDS:
                        fail('op_kind', 'invalid_operator')
                    if op['guard'] != (None if not i else {'previous_true': i - 1}):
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
    elif language == 'php':
        if raw == 'Array' or node.get('array_data') == 'items':
            if value(node, 'array_data') != 'items':
                fail('array_data', 'missing_evidence')
            ordered(roles['item'], 'index', number(node, 'item_count'))
        elif node['label'] == 'array_item':
            try:
                data = json.loads(value(node, 'array_data'))
            except (TypeError, json.JSONDecodeError):
                fail('array_data', 'missing_evidence')
            if not isinstance(data, list) or len(data) != 5:
                fail('array_data', 'missing_evidence')
            require('key', int(data[1] != 'implicit'))
            require('value', int(data[0] != 'hole'))


def validate_file(path, nodes, edges):
    language = nodes[0].get('language')
    if language not in ('python', 'php'):
        return
    grouped = defaultdict(list)
    for i, edge in enumerate(edges):
        if edge['label'] == 'ast' or (edge['label'] == 'own' and language == 'python'
                                      and nodes[edge['target']]['label'] == 'parameter'):
            grouped[edge['source']].append((i, {**edge.get('attrs', {}), **edge}))
    for i, node in enumerate(nodes):
        _validate(path, i, {**node.get('attrs', {}), **node}, grouped.get(i, ()), False)


def stored_errors(graph):
    """重新检查图上实际关系。历史查看不改写任何属性或凭据。"""
    from core.graph.graph_builder import GraphStructureError

    if not graph.vcount() or 'language' not in graph.vs.attributes():
        return []
    errors = []
    for vertex in graph.vs:
        lang = vertex['language']
        if lang not in ('python', 'php'):
            continue
        node = vertex.attributes()
        path = node.get('file_path') or node.get('name', '')
        links = []
        for edge in vertex.out_edges():
            if edge['label'] == 'ast' or (edge['label'] == 'own' and lang == 'python'
                                          and graph.vs[edge.target]['label'] == 'parameter'):
                links.append((edge.index, dict(edge.attributes(), source=edge.source, target=edge.target)))
        try:
            _validate(path, vertex.index, node, links, True)
        except GraphStructureError as exc:
            errors.append(exc.detail)
    return errors
