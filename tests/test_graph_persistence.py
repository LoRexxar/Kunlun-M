"""S02 仅使用独立临时目录中的手写书目。"""
import json
import os
from collections import Counter
from unittest.mock import patch

import django
import pytest

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings_ci')
django.setup()

from core.graph import graph_pipeline as pipeline, semantic_view as view, workspace
from core.graph.graph_builder import AstGraphBuilder
from core.graph.graph_io import AstGraphIO


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(workspace, 'WORKSPACE_ROOT', str(tmp_path / 'graphs'))


def inputs(root, lang, second=False):
    suffix, source = {
        'python': ('.py', 'def book(title, qty=2):\n return title\nbook([1,2], qty=10)\nprint(0 < n <= 5)'),
        'php': ('.php', "<?php $book=['red'=>1,$key=>2,'blue'=>10];"),
        'java': ('.java', 'class Book { int qty = 10; }'),
    }[lang]
    paths = []
    for name in (['book', 'other'] if second else ['book']):
        path = root / (name + suffix)
        path.write_bytes(source.encode())
        paths.append(str(path))
    files = [(suffix, {'list': paths})]
    return dict(files=files, language=[lang], target_directory=str(root),
                input_digest=pipeline.scan_input_digest(str(root), files))


def load(args):
    return pipeline.load_cached_graph(args['target_directory'], args['language'], args['input_digest'])


def save(g, args, task):
    pipeline.save_scan_graph(g, task, args['target_directory'], args['language'],
                             args['input_digest'], g['applicable_files'])


def facts(g):
    return ([v.attributes() for v in g.vs],
            Counter((e.source, e.target, json.dumps(e.attributes(), sort_keys=True)) for e in g.es))


def test_types(tmp_path):
    values = [0, 1, 2, 10, '', None, False, '0', '1', '2', '10', 'False', 'None']
    data = [dict(book=x) for x in values] + [{}]
    b = AstGraphBuilder()
    b.add_file(dict(label='file', name='book', language='python'),
               [dict(label='const', attrs=a) for a in data],
               [dict(source=0, target=i+1, label='own', attrs=a) for i, a in enumerate(data)])
    g = b.build()
    io = AstGraphIO(str(tmp_path / 'typed'))
    io.save(g)
    for graph in (g, io.load()):
        for rows in (graph.vs[1:], graph.es):
            print(data, [row.attributes() for row in rows])
            assert rows['book'] == [str(x) for x in values] + ['']
            # 在读取器之前核对实际存储信息，避免以缺少接口代替失败证据。
            assert len({json.dumps(r.attributes(), sort_keys=True) for r in rows}) == len(data)
            decoded = [view.semantic_attribute(r, 'book') for r in rows]
            assert decoded[-1].present is False and decoded[-1].exact
            for x, result in zip(values, decoded[:-1], strict=True):
                assert result.present is True and result.exact
                assert type(result.value) is type(x) and result.value == x
            assert sorted(r.value for r in decoded if type(r.value) is int) == [0, 1, 2, 10]


def corrupt(lang, fault, nodes, edges):
    role = 'value' if lang == 'python' else 'item'
    selected = [e for e in edges if e['label'] == 'ast' and e['attrs'].get('role') == role
                and 'index' in e['attrs']]
    if fault == 'endpoint':
        selected[0]['target'] = len(nodes) + 1
    elif fault == 'duplicate':
        selected[1]['attrs']['index'] = 0
    else:
        required = 'default' if lang == 'python' else 'key'
        edge = next(e for e in edges if e['label'] == 'ast' and e['attrs']['role'] == required)
        edges.remove(edge)


@pytest.mark.parametrize('lang', ['python', 'php'])
@pytest.mark.parametrize('fault', ['endpoint', 'missing', 'duplicate'])
def test_bad_file(tmp_path, lang, fault, monkeypatch):
    args = inputs(tmp_path, lang, True)
    cls = pipeline._try_get_normalizer(lang)

    class Broken(cls):
        def normalize(self, tree, path, source=None):
            result = super().normalize(tree, path, source)
            if os.path.basename(path).startswith('book.'):
                corrupt(lang, fault, *result[1:])
            return result

    monkeypatch.setattr(pipeline, '_try_get_normalizer', lambda _: Broken)
    g = pipeline.build_ast_graph(**args, scan_id=701)
    cached, info = load(args)
    print(fault, lang, g['structure_errors'], g['incomplete_files'], info)
    assert pipeline.graph_build_issue(g) == 'structure_invalid'
    assert g['incomplete_files'] == 1 and g['applicable_files'] == 2
    error, = g['structure_errors']
    assert error['file'] == args['files'][0][1]['list'][0]
    assert error['reason'] == dict(endpoint='out_of_range', missing='missing_role',
                                   duplicate='duplicate_index')[fault]
    assert [n for n in g.vs['name'] if n.startswith(('book.', 'other.'))] == [
        os.path.basename(args['files'][0][1]['list'][1])]
    assert cached is None and info['reason'] == 'structure_invalid'
    assert AstGraphIO(workspace.get_scan_dir(701)).load()['structure_errors'] == [error]


@pytest.mark.parametrize('lang', ['python', 'php'])
@pytest.mark.parametrize('fault', ['missing', 'duplicate', 'marker', 'version', 'edges', 'incomplete'])
def test_damaged_cache(tmp_path, lang, fault):
    args = inputs(tmp_path, lang)
    g = pipeline.build_ast_graph(**args)
    expected = 'structure_invalid'
    if fault == 'missing':
        role = 'default' if lang == 'python' else 'value'
        e = next(e for e in g.es if e['label'] == 'ast' and e['role'] == role)
        e['role'] = ''
    elif fault == 'duplicate':
        role = 'arg' if lang == 'python' else 'item'
        key = 'syntax_index' if lang == 'python' else 'index'
        e = next(e for e in g.es if e['label'] == 'ast' and e['role'] == role and e[key] == '1')
        e[key] = '0'
    elif fault == 'marker':
        del g['structure_version']
        expected = 'structure_unverified'
    elif fault == 'version':
        del g['build_versions']
        expected = 'php_output_version_changed' if lang == 'php' else 'build_version_changed'
    elif fault == 'edges':
        g['edges_complete'] = False
        expected = 'edges_incomplete'
    else:
        g['incomplete_files'] = 1
        expected = 'parse_incomplete'
    save(g, args, 702)
    history = AstGraphIO(workspace.get_scan_dir(702)).load()
    assert facts(history) == facts(g)
    cached, info = load(args)
    print(lang, fault, info)
    assert cached is None and info['reason'] == expected
    if fault in ('missing', 'duplicate'):
        assert pipeline.graph_build_issue(history) == expected
        assert info['structure_errors'][0]['file'] == args['files'][0][1]['list'][0]
    save(history, args, 703)
    assert load(args)[1]['reason'] == expected


def ordered(g, lang):
    if lang == 'php':
        a = view.php_array(g, g.vs.find(array_data='items').index)
        assert a.reason == 'dynamic_key' and a.final is None
        return [(x.index, x.key_kind, x.value) for x in a.items]
    items = view.python_items(g, g.vs.find(container_kind='list').index)
    assert items.exact
    return [(x.index, g.vs[x.root_id]['name']) for x in items.items]


def test_cache_adoption(tmp_path):
    from core.scanner import _select_cached_graph
    shards = {}
    for lang in ('python', 'php', 'java'):
        args = inputs(tmp_path, lang)
        with patch.object(pipeline, '_parse_source', wraps=pipeline._parse_source) as parse:
            g = pipeline.build_ast_graph(**args, scan_id=704)
            assert parse.call_count == 1 and pipeline.graph_build_issue(g) is None
            shards[lang] = (args, g)
    for lang, (args, g) in shards.items():
        with patch.object(pipeline, '_parse_source', side_effect=AssertionError('热载重解析')) as parse:
            for i, task in enumerate((704, 704, 705)):
                hit, info = load(args)
                assert info['scan_id'] == task and _select_cached_graph(hit, info, True) is hit
                assert hit is not None and facts(g) == facts(hit)
                if lang != 'java':
                    assert ordered(hit, lang) == ordered(g, lang) == (
                        [(0, '1'), (1, '2')] if lang == 'python' else
                        [(0, 'string', 1), (1, 'dynamic', 2), (2, 'string', 10)])
                assert parse.call_count == 0
                print(lang, task, info, parse.call_count)
                if i == 1:
                    save(hit, args, 705)


def test_history_does_not_invent_types(tmp_path):
    import igraph
    g = igraph.Graph(n=2, edges=[(0, 1)], directed=True)
    g.vs['book'] = ['False', '']
    g.es['book'] = ['0']
    io = AstGraphIO(str(tmp_path / 'old'))
    io.save(g)
    history = io.load()
    for entry in [*history.vs, *history.es]:
        item = view.semantic_attribute(entry, 'book')
        assert item.present is None and not item.exact and item.value == entry['book']
    assert facts(history) == facts(g)


def test_repair_and_delivery(tmp_path, monkeypatch):
    from core.pretreatment import Pretreatment
    from core.parse_context import ParseArtifact
    from pathlib import Path
    args = inputs(tmp_path, 'php', True)
    path = Path(args['files'][0][1]['list'][0])
    path.write_bytes(b'<?php $book = new ($kind)(42);')
    args['input_digest'] = pipeline.scan_input_digest(str(tmp_path), args['files'])
    batch = Pretreatment()
    batch.init_pre(str(tmp_path), args['files'])
    batch.pre_ast_all(['php'])
    record = batch.parse_context.artifact(path, 'pre')
    assert record.mapping == 'unknown' and record.status == 'ok_repaired'
    g = pipeline.build_ast_graph(**args, scan_id=710, parse_context=batch.parse_context)
    assert pipeline.graph_build_issue(g) == 'parse_incomplete' and g['incomplete_files'] == 1
    assert load(args)[0] is None
    history = AstGraphIO(workspace.get_scan_dir(710)).load()
    assert 'parse_notes' in history.attributes()
    assert history['parse_notes'] == [dict(file='book.php', status='ok_repaired',
                                           mapping='unknown', reason='pre_only_repair')]
    args = inputs(tmp_path, 'python', True)
    sibling = pipeline.build_ast_graph(**args, parse_context=batch.parse_context)
    assert 'parse_notes' not in sibling.attributes()
    batch.close()
    original = ParseArtifact.tree

    def fail_one(artifact):
        if artifact.file_id == 'book.py':
            raise TypeError('交付中止')
        return original(artifact)

    monkeypatch.setattr(ParseArtifact, 'tree', fail_one)
    g = pipeline.build_ast_graph(**args, scan_id=711)
    assert g['incomplete_files'] == 1 and pipeline.graph_build_issue(g) == 'delivery_failed'
    assert load(args)[1]['reason'] == 'delivery_failed'


def test_unknown_reason(tmp_path):
    args = inputs(tmp_path, 'php')
    g = pipeline.build_ast_graph(**args, scan_id=712)
    assert pipeline.graph_build_issue(g) is None and ordered(g, 'php')[1] == (1, 'dynamic', 2)
    assert 'semantic_unknowns' in g.attributes()
    assert g['semantic_unknowns'] == {'dynamic_key': 1}
    assert load(args)[0]['semantic_unknowns'] == g['semantic_unknowns']


@pytest.mark.parametrize('lang', ['python', 'php'])
def test_cross_file_endpoint(tmp_path, lang):
    args = inputs(tmp_path, lang, True)
    g = pipeline.build_ast_graph(**args)
    role = 'default' if lang == 'python' else 'key'
    a, b = [e for e in g.es if e['label'] == 'ast' and e['role'] == role][::1 if lang == 'python' else 3]
    # 全局端点合法，但首文件关系改指另一文件。使用新哈希正常保存。
    source, target, attrs = a.source, b.target, a.attributes()
    g.delete_edges([a.index])
    g.add_edge(source, target, **attrs)
    save(g, args, 714)
    assert AstGraphIO(workspace.get_scan_dir(714)).load() is not None
    cached, info = load(args)
    assert cached is None and info['reason'] == 'structure_invalid'
    assert info['structure_errors'][0]['reason'] == 'cross_file_endpoint'


@pytest.mark.parametrize('kind', ['callee', 'parameter', 'types', 'argument_kind'])
def test_missing_evidence(tmp_path, kind):
    args = inputs(tmp_path, 'python')
    g = pipeline.build_ast_graph(**args)
    if kind == 'types':
        del g.es['_semantic_types']
    elif kind == 'argument_kind':
        next(e for e in g.es if e['role'] == 'arg')['arg_kind'] = ''
    else:
        if kind == 'parameter':
            edge = next(e for e in g.es if e['label'] == 'own' and g.vs[e.target]['name'] == 'qty')
        else:
            edge = next(e for e in g.es if e['role'] == 'callee')
        g.delete_edges([edge.index])
    save(g, args, 715)
    hit, info = load(args)
    assert hit is None and info['reason'] == 'structure_invalid'
    assert info['structure_errors'][0]['file'] == args['files'][0][1]['list'][0]


@pytest.mark.parametrize('versions', [None, {}, {'java': None}, '1', {'java': True},
                                      {'java': '1'}, {'java': 2}, {'java': 1},
                                      {'java': 3}, {'java': '2'}, {'java': 4}, {'java': '3'},
                                      {'java': 5}, {'java': '4'}, {'java': 6}, {'java': '5'}, {'java': 7}, {'java': '6'},
                                      {'java': 8}, {'java': '7'}, {'java': 9}, {'java': '8'},
                                      {'java': 10}, {'java': '9'}, {'java': 11}, {'java': '10'},
                                      {'java': 12}, {'java': '11'}, {'java': 13}, {'java': '12'}, {'java': 14}, {'java': '13'}, {'java': 15}, {'java': '14'}, {'java': 16}, {'java': '15'}, {'java': 17}, {'java': '16'}, {'java': 18}, {'java': '17'}, {'java': 19}, {'java': '18'}, {'java': 20}, {'java': '19'}, {'java': 21}, {'java': '20'}, {'java': 22}, {'java': '21'}, {'java': 23}, {'java': '22'}, {'java': 24}, {'java': '23'}, {'java': 25}, {'java': '24'}, {'java': 26}, {'java': '25'},
                                      {'java': 27}, {'java': '26'}, {'java': 28}, {'java': '27'}, {'java': 29}, {'java': '28'}, {'java': 30}, {'java': '29'}, {'java': 31}, {'java': '30'}, {'java': 32}, {'java': '31'}, {'java': 33}, {'java': '32'}, {'java': 34}, {'java': '33'}, {'java': 35}, {'java': '34'}, {'java': 36}, {'java': '35'}, {'java': 37}, {'java': '36'}, {'java': 38}, {'java': '37'}, {'java': 39}, {'java': '38'}, {'java': 40}, {'java': '39'}, {'java': 41}, {'java': '40'}, {'java': 42}, {'java': '41'}, {'java': 43}, {'java': '42'}, {'java': 44}, {'java': '43'}, {'java': 45}, {'java': '44'}, {'java': 46}, {'java': '45'}, {'java': 47}, {'java': '46'}, {'java': 48}, {'java': '47'}, {'java': 49}, {'java': '48'}, {'java': 50}, {'java': '49'}, {'java': 51}, {'java': '50'}, {'java': 52}, {'java': '51'}, {'java': 53}, {'java': '52'}, {'java': 54}, {'java': '53'}, {'java': 55}, {'java': '54'}, {'java': 56}, {'java': '55'}, {'java': 57}, {'java': '56'}, {'java': 58}, {'java': '57'}, {'java': 59}, {'java': '58'}, {'java': 60}, {'java': '59'}])
def test_java_version(tmp_path, versions):
    args = inputs(tmp_path, 'java')
    g = pipeline.build_ast_graph(**args)
    if versions is None:
        del g['build_versions']
    else:
        g['build_versions'] = versions
    from core.graph.sqlite_index import FileHash
    hashes = FileHash(workspace.get_workspace_db())
    path = args['files'][0][1]['list'][0]
    for task in (750, 751):
        save(g, args, task)
        hashes.ensure_tables()
        hashes.update_hash(path, pipeline._compute_file_hash(path), 'java', task)
        g = AstGraphIO(workspace.get_scan_dir(task)).load()
        assert ('build_versions' in g.attributes()) == (versions is not None)
        if versions is not None:
            assert json.dumps(g['build_versions']) == json.dumps(versions)
        current = pipeline.scan_input_digest(str(tmp_path), args['files'])
        valid = json.dumps(versions) == '{"java": 59}'
        if valid:
            assert pipeline.load_cached_graph(str(tmp_path))[1]['reason'] == 'input_unverified'
        for hit, info in (load(args), pipeline.load_cached_graph(str(tmp_path), None, current)):
            print(task, versions, info)
            assert info['scan_id'] == task and (hit is not None) == valid
            assert info['reason'] == (None if valid else 'build_version_changed')
    other = inputs(tmp_path, 'python')
    pipeline.build_ast_graph(**other, scan_id=751)
    assert load(other)[0] is not None


@pytest.mark.parametrize('lang,fault,field', [
    ('python', 'operand', 'operand_data'), ('python', 'member', 'arg_kind'),
    ('python', 'wrong_container', 'container_kind'), ('python', 'wrong_member', 'arg_kind'),
    ('python', 'keyword', 'keyword'),
    ('python', 'container', 'container_kind'), ('php', 'value', 'target'),
    ('php', 'duplicate_item', 'target'), ('php', 'self', 'target')])
@pytest.mark.parametrize('cold', [True, False])
def test_local_contract(tmp_path, lang, fault, field, cold):
    args = inputs(tmp_path, lang, True)
    first, other = args['files'][0][1]['list']
    cls = pipeline._try_get_normalizer(lang)

    def damage(nodes, edges, graph=None):
        def links(role):
            return [e for e in edges if e['label'] == 'ast' and attrs(e)['role'] == role]

        def attrs(row):
            return row['attrs'] if cold else row

        if field == 'container_kind':
            row = next(n for n in nodes if (n.get('attrs', {}) if cold else n.attributes()).get(field) == 'list')
        elif fault == 'keyword':
            row = next(e for e in links('arg') if attrs(e)['arg_kind'] == 'positional')
        elif lang == 'python':
            row = links('left')[0] if fault == 'operand' else links('value')[1]
        else:
            a, b = links('item')[:2]
            dest = {'self': a, 'duplicate_item': b, 'value': links('value')[0]}[fault]
            key = 'source' if fault == 'self' else 'target'
            if cold:
                a['target'] = dest[key]
            else:
                source, target, data = a.source, getattr(dest, key), a.attributes()
                graph.delete_edges([a.index])
                graph.add_edge(source, target, **data)
            return
        wrong = dict(wrong_container='tuple', wrong_member='keyword', keyword='title')
        if fault in wrong:
            attrs(row)[field] = wrong[fault]
        elif cold:
            del attrs(row)[field]
        else:
            row[field] = ''
            if fault == 'member':
                assert not view.python_items(graph, row.source).exact

    class Broken(cls):
        def normalize(self, tree, path, source=None):
            result = super().normalize(tree, path, source)
            if path == first:
                damage(*result[1:])
            return result

    if cold:
        with patch.object(pipeline, '_try_get_normalizer', return_value=Broken):
            g = pipeline.build_ast_graph(**args, scan_id=760)
        assert g['incomplete_files'] == 1 and g['applicable_files'] == 2
        alone = pipeline.build_ast_graph(files=[(args['files'][0][0], {'list': [other]})],
                                         language=[lang], target_directory=str(tmp_path))
        assert facts(g) == facts(alone)
    else:
        g = pipeline.build_ast_graph(**args)
        damage(g.vs, g.es, g)
        save(g, args, 760)
    for task in (760, 761):
        history = AstGraphIO(workspace.get_scan_dir(task)).load()
        assert facts(history) == facts(g)
        hit, info = load(args)
        print(fault, task, info)
        assert hit is None and info['reason'] == pipeline.graph_build_issue(history) == 'structure_invalid'
        error = info['structure_errors'][0]
        assert error['file'] == first and error['field'] == field and error['reason']
        if field != 'container_kind':
            assert type(error['edge_index']) is int
        if task == 760:
            save(history, args, 761)


@pytest.mark.parametrize('lang,source', [
    ('python', 'def book(a=[]):\n return ([], [*books, a], ())\nprint(0 < n <= 4)'),
    ('php', "<?php $book=['red'=>1,'red'=>2, [], [&$v], ...$books];")])
def test_legal_contract(tmp_path, lang, source):
    from pathlib import Path
    args = inputs(tmp_path, lang)
    Path(args['files'][0][1]['list'][0]).write_bytes(source.encode())
    args['input_digest'] = pipeline.scan_input_digest(str(tmp_path), args['files'])
    g = pipeline.build_ast_graph(**args)
    assert g.vcount() and pipeline.graph_build_issue(g) is None
    if lang == 'python':
        next(e for e in g.es if e['role'] == 'left')['span'] = ''
        assert view.python_comparisons(g, g.vs.find(raw_type='Compare').index).reason == 'position_unknown'
    save(g, args, 762)
    assert facts(load(args)[0]) == facts(g)


def test_unowned_item(tmp_path):
    args = inputs(tmp_path, 'php')
    g = pipeline.build_ast_graph(**args)
    root = g.vs.find(array_data='items')
    last = next(e for e in root.out_edges() if e['role'] == 'item' and e['index'] == '2')
    target = last.target
    root['item_count'] = '2'
    g.delete_edges([last.index])
    save(g, args, 763)
    hit, info = load(args)
    assert hit is None and info['reason'] == 'structure_invalid'
    error, = info['structure_errors']
    assert error['target'] == target and error['reason'] == 'missing_owner'


@pytest.mark.parametrize('fault', ['self', 'ancestor', 'shared', 'scalar', 'clean'])
@pytest.mark.parametrize('cold', [True, False])
def test_sequence_ownership(tmp_path, fault, cold):
    args = inputs(tmp_path, 'python', True)
    first, other = args['files'][0][1]['list']
    (tmp_path / 'book.py').write_text('listbooks([11,[22]],count=5)')
    args['input_digest'] = pipeline.scan_input_digest(str(tmp_path), args['files'])
    cls = pipeline._try_get_normalizer('python')

    def damage(edges, graph=None):
        if fault == 'clean':
            return
        def members(i):
            return sorted((e for e in edges if e['label'] == 'ast' and
                           (e['attrs'] if cold else e)['role'] == 'value' and
                           (e['source'] if cold else e.source) == i),
                          key=lambda e: int((e['attrs'] if cold else e)['index']))
        arg = next(e for e in edges if e['label'] == 'ast' and
                   (e['attrs'] if cold else e)['role'] == 'arg')
        outer = arg['target'] if cold else arg.target
        a, b = members(outer)
        inner = b['target'] if cold else b.target
        leaf = a['target'] if cold else a.target
        edge, dest = {'self': (b, outer), 'ancestor': (members(inner)[0], outer),
                      'shared': (a, inner), 'scalar': (b, leaf)}[fault]
        if cold:
            edge['target'] = dest
        else:
            src, attrs = edge.source, edge.attributes()
            graph.delete_edges([edge.index])
            graph.add_edge(src, dest, **attrs)

    class Broken(cls):
        def normalize(self, tree, path, source=None):
            result = super().normalize(tree, path, source)
            if path == first:
                damage(result[2])
            return result

    if cold:
        with patch.object(pipeline, '_try_get_normalizer', return_value=Broken):
            g = pipeline.build_ast_graph(**args, scan_id=781)
        if fault != 'clean':
            assert g['incomplete_files'] == 1 and g['applicable_files'] == 2
            alone = pipeline.build_ast_graph(files=[('.py', {'list': [other]})],
                                             language=['python'], target_directory=str(tmp_path))
            assert facts(g) == facts(alone)
    else:
        g = pipeline.build_ast_graph(**args)
        damage(g.es, g)
        save(g, args, 781)

    for task in (781, 782):
        history = AstGraphIO(workspace.get_scan_dir(task)).load()
        assert facts(history) == facts(g)
        hit, info = load(args)
        print('归属', fault, cold, task, info)
        if not cold or fault == 'clean':
            call = history.vs.find(file_path=first, raw_type='Call').index
            original = view.python_items
            seen = []
            def bounded(graph, root):
                seen.append(root)
                assert len(seen) <= 8, seen
                return original(graph, root)
            with patch.object(view, 'python_items', bounded):
                result = view.python_projection(history, call)
            print('历史投影', seen, result)
            if fault == 'clean':
                assert [history.vs[i]['name'] for i in result.values] == ['11', '22', '5']
            else:
                assert result.precision == 'unknown' and result.reason and not result.values
        if fault == 'clean':
            assert hit is not None and info['scan_id'] == task and not pipeline.graph_build_issue(history)
        else:
            assert hit is None and info['reason'] == pipeline.graph_build_issue(history) == 'structure_invalid'
            error = info['structure_errors'][0]
            assert error['file'] == first and error['field'] == 'target' and error['reason']
            assert type(error['edge_index']) is int
        if task == 781:
            save(history, args, 782)


def test_legacy_array_without_count(tmp_path):
    args = inputs(tmp_path, 'php')
    g = pipeline.build_ast_graph(**args)
    root = g.vs.find(array_data='items').index
    del g.vs['item_count']
    del g.vs['_semantic_types']
    del g.es['_semantic_types']
    io = AstGraphIO(str(tmp_path / 'old'))
    io.save(g)
    history = io.load()
    array = view.php_array(history, root)
    assert array.precision == 'summary' and array.reason == 'legacy_count_unknown'
    assert array.final is None and [i.value for i in array.items] == [1, 2, 10]
    assert [history.vs[i]['name'] for i in view.php_values(history, root)] == ['1', '2', '10']
    assert pipeline.graph_build_issue(history) == 'structure_invalid'


@pytest.mark.parametrize('lang', ['python', 'php'])
def test_manifest_work(tmp_path, lang):
    args = inputs(tmp_path, lang, True)
    g = pipeline.build_ast_graph(**args, scan_id=804)
    before = facts(g)
    manifests = set(g.vs['_semantic_types'] + g.es['_semantic_types'])
    original = json.loads
    for _ in range(2):
        counts = Counter()
        def counted(text, *a, **kw):
            if text in manifests:
                counts[text] += 1
            return original(text, *a, **kw)
        with patch.object(json, 'loads', counted):
            assert pipeline.graph_build_issue(g) is None
        print(lang, '类型清单', sum(counts.values()), len(counts))
        assert counts and max(counts.values()) == 1
        assert facts(g) == before
    hot, info = load(args)
    assert info['scan_id'] == 804 and facts(hot) == before


@pytest.mark.parametrize('fault', ['type', 'endpoint'])
def test_recheck_same_size(tmp_path, fault):
    args = inputs(tmp_path, 'python')
    g = pipeline.build_ast_graph(**args)
    assert not pipeline.graph_build_issue(g)
    size = g.vcount(), g.ecount()
    item = next(e for e in g.vs.find(container_kind='list').out_edges() if e['label'] == 'ast' and e['role'] == 'value')
    if fault == 'type':
        tags = json.loads(item['_semantic_types'])
        tags['index'] = 's'
        item['_semantic_types'] = json.dumps(tags)
    else:
        src, attrs = item.source, item.attributes()
        g.delete_edges([item.index])
        g.add_edge(src, src, **attrs)
    assert (g.vcount(), g.ecount()) == size
    evidence = facts(g)
    details = {}
    assert pipeline.graph_build_issue(g, details=details) == 'structure_invalid'
    error = details['structure_errors'][0]
    assert error['file'] == args['files'][0][1]['list'][0]
    assert error['field'] == ('index' if fault == 'type' else 'target')
    assert facts(g) == evidence
    save(g, args, 805)
    hot, info = load(args)
    assert hot is None and info['reason'] == 'structure_invalid'
    assert info['structure_errors'] == details['structure_errors']


@pytest.mark.parametrize('lang,column', [('python', 'comparison_ops'), ('php', 'array_data')])
def test_recheck_repeated_payload(tmp_path, lang, column):
    from core.graph.semantic_contract import stored_errors
    g = pipeline.build_ast_graph(**inputs(tmp_path, lang, True))
    values = [v for v in g.vs[column] if v and v.startswith('[')]
    assert values and len(values) == 2 * len(set(values))
    original = json.loads
    for _ in range(2):
        with patch.object(json, 'loads', wraps=original) as loads:
            assert not stored_errors(g)
            counts = Counter(call.args[0] for call in loads.call_args_list if call.args[0] in values)
            assert counts == Counter(set(values))
    g.vs[g.vs[column].index(values[0])][column] = '[]'
    assert stored_errors(g)[0]['file'] == str(tmp_path / ('book.py' if lang == 'python' else 'book.php'))
