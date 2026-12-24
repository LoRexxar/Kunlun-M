"""Python 与 PHP 已声明结构的局部约束。组图和缓存读取使用相同的基数与序号检查。"""
from collections import defaultdict
import json

from core.graph.semantic_fields import decode_field
from core.graph.node_edge_schema import PYTHON_COMPARISON_KINDS


def _validate(path, index, node, links, stored, owners):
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
            role = data.get('role')
            if type(role) is not str or not role:
                fail('role', 'missing_role', link)
            if stored:
                value(data, 'role', link)
            roles[role].append(link)

    language = node.get('language')
    raw = node.get('raw_type')
    if language == 'python':
        if roles.get('parameter'):
            ordered(roles['parameter'], 'index', len(roles['parameter']))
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
        elif node.get('container_kind') in ('list', 'tuple'):
            count = number(node, 'item_count')
            require('value', count)
            ordered(roles['value'], 'index', count)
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
                if kind == 'keyword' and not value(link[1], 'keyword', link):
                    fail('keyword', 'missing_evidence', link)
            if not all(value(link[1], 'syntax_index', link) == '' for link in args):
                ordered(args, 'syntax_index', count)
        elif node['label'] == 'operator' and raw == 'Compare':
            try:
                ops = json.loads(value(node, 'comparison_ops'))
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
    elif language == 'php':
        # PHP 未支持的实参可能留出空位，只验证已记录的序号不重复。
        seen_args = set()
        for link in roles.get('arg', ()):
            arg = number(link[1], 'arg_index', link)
            if arg in seen_args:
                fail('arg_index', 'duplicate_index', link)
            seen_args.add(arg)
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
    owners = defaultdict(int)
    for i, edge in enumerate(edges):
        if edge['label'] == 'ast' or (edge['label'] == 'own' and language == 'python'
                                      and nodes[edge['target']]['label'] == 'parameter'):
            if edge['label'] == 'own':
                owners[edge['target']] += 1
            grouped[edge['source']].append((i, {**edge.get('attrs', {}), **edge}))
    for i, node in enumerate(nodes):
        _validate(path, i, {**node.get('attrs', {}), **node}, grouped.get(i, ()), False, owners.get(i, 0))


def stored_errors(graph):
    """重新检查图上实际关系。历史查看不改写任何属性或凭据。"""
    from core.graph.graph_builder import GraphStructureError

    if not graph.vcount():
        return []
    if not {'language', 'label'} <= set(graph.vs.attributes()) or (
            graph.ecount() and 'label' not in graph.es.attributes()):
        return [dict(file='', field='label', reason='missing_evidence')]
    errors = []
    for vertex in graph.vs:
        lang = vertex['language']
        if lang not in ('python', 'php'):
            continue
        node = vertex.attributes()
        path = node.get('file_path') or node.get('name', '')
        links = []
        try:
            owners = 0
            if lang == 'python' and node['label'] == 'parameter':
                owners = sum(e['label'] == 'own' for e in vertex.in_edges())
            for edge in vertex.out_edges():
                if edge['label'] not in ('ast', 'own'):
                    continue
                target = graph.vs[edge.target]
                if node.get('file_path') and target['file_path'] != path:
                    raise GraphStructureError(path, edge.index, dict(source=edge.source, target=edge.target),
                                              'target', 'cross_file_endpoint')
                if edge['label'] == 'ast' or (lang == 'python' and target['label'] == 'parameter'):
                    links.append((edge.index, dict(edge.attributes(), source=edge.source, target=edge.target)))
            _validate(path, vertex.index, node, links, True, owners)
        except GraphStructureError as exc:
            errors.append(exc.detail)
    return errors
