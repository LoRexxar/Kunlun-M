"""普通书目语法的实际图关系。"""
import os

import django
import pytest

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings_ci')
django.setup()

from core.graph import graph_pipeline as p, semantic_view, workspace


@pytest.fixture
def build(tmp_path, monkeypatch):
    monkeypatch.setattr(workspace, 'WORKSPACE_ROOT', str(tmp_path / 'store'))

    def make(**sources):
        files = []
        langs = []
        for name, code in sources.items():
            ext = name.split('_')[0]
            path = tmp_path / (name + '.' + ext)
            path.write_text(('<?php ' if ext == 'php' else '') + code, encoding='utf8')
            files.append((path.suffix, {'list': [str(path)]}))
            langs.append('python' if ext == 'py' else ext)
        graph = p.build_ast_graph(files=files, language=list(dict.fromkeys(langs)),
                                  target_directory=str(tmp_path))
        assert not p.graph_build_issue(graph)
        return graph
    return make


def pairs(g, label):
    return [(g.vs[e.source], g.vs[e.target]) for e in g.es if e['label'] == label]


@pytest.mark.parametrize('call,target', [('caption', 'South\\caption'), ('\\North\\CAPTION', 'North\\caption'),
                                         ('readIt', 'North\\caption'), ('other', 'other')])
def test_b1_namespace(build, call, target):
    g = build(php_a='namespace North; function caption(){return "River";}',
              php_b='namespace South; use function North\\caption as readIt; '
                    'function caption(){return "Field";} function show(){return ' + call + '();}',
              php_c='function other(){return "Garden";}')
    assert [(a['name'], b['fullname']) for a, b in pairs(g, 'use')] == [(call, target)]
    assert ('show', target) in [(a['name'], b['fullname']) for a, b in pairs(g, 'cg')]
    expected = {'North\\caption': 'River', 'South\\caption': 'Field', 'other': 'Garden'}[target]
    assert [a['name'] for a, b in pairs(g, 'dfg') if b['name'] == call and a['label'] == 'const'] == [repr(expected)]


def children(g, v):
    return {e['role']: g.vs[e.target] for e in g.es.select(_source=v.index, label_eq='ast')}


def _check_books_call(g, target):
    call, = g.vs.select(label_eq='operator', name_eq='books')
    caller, = g.vs.select(label_eq='function', name_eq='show')
    assert call['type'] == 'call'
    assert children(g, call)['arg']['name'] == '0'
    arg = children(g, call)['arg']
    functions = {v['name']: v for v in g.vs.select(label_eq='function') if v['name'] in ('books', 'other')}
    assert 'books' in functions
    wanted = [functions[target]] if target else []
    assert [b for a, b in pairs(g, 'use') if a == call] == wanted
    assert [b for a, b in pairs(g, 'cg') if a == caller] == wanted
    params = []
    for name, fn in functions.items():
        param, = [b for a, b in pairs(g, 'own') if a == fn and b['label'] == 'parameter']
        assert param['name'] == 'i'
        if name == target:
            params.append(param)
    assert [b for a, b in pairs(g, 'dfg') if a == arg and b['label'] == 'parameter'] == params
    returns = [a for a, b in pairs(g, 'dfg') if b == call and a != arg and a['label'] == 'const']
    assert [v['name'] for v in returns] == ([repr('River' if target == 'books' else 'Field')] if target else [])


@pytest.mark.parametrize('target', [None, 'books', 'other'])
def test_b2_known_call(build, target):
    source = 'def books(i): return "River"\ndef other(i): return "Field"\n'
    if target:
        source += f'def show(books): return books(0)\ndef pages(): return show({target})'
    else:
        source += 'def show(): return books(0)'
    _check_books_call(build(py=source), target or 'books')


@pytest.mark.parametrize('expr', ['books[0]', 'books[:1]', 'books(0)'])
def test_b2_index(build, expr):
    g = build(py='def books(i): return "River"\ndef show(books): return ' + expr)
    if expr == 'books(0)':
        _check_books_call(g, None)
        return
    assert not pairs(g, 'use')
    assert not any(a['name'] == 'show' for a, b in pairs(g, 'cg'))
    assert not any(a['name'] == "'River'" and b['name'] == 'books[...]' for a, b in pairs(g, 'dfg'))
    op = g.vs.find(name='books[...]')
    assert children(g, op)['container']['name'] == 'books'
    if expr == 'books[0]':
        assert children(g, op)['index']['name'] == '0'


@pytest.mark.parametrize('expr,rhs', [('$out=$b?->title', 'title'), ('$out=($b?->title)', 'title'),
                                      ('(($out=$b))?->title', '$b'), ('$out=$b?->label()', 'label'),
                                      ('$out=$b?->owner->title', 'title'), ('$out=$b->title', 'title')])
def test_b3_access(build, expr, rhs):
    g = build(php=expr + ';')
    assign = g.vs.find(label='operator', name='$out')
    assert children(g, assign)['rhs']['name'] == rhs
    members = g.es.select(label_eq='member')
    assert bool(members)
    assert bool(members[0].attributes().get('nullsafe')) == ('?->' in expr)


@pytest.mark.parametrize('literal', ['0', '0.0', "''", 'false', 'null', '9'])
def test_b4_slots(build, literal):
    g = build(php=f'function pages($n={literal}){{return {literal};}} '
                  f'if ({literal}) $a={literal} === {literal}; $b=$k ? {literal} : {literal};')
    assert g.vs.find(label='parameter')['default_value']
    roles = {e['role']: g.vs[e.target]['name'] for e in g.es.select(label_eq='ast')}
    for role in ('left', 'right', 'value', 'iftrue', 'iffalse'):
        assert roles[role] == literal
    assert any(e['role'] == 'condition' and g.vs[e.target]['name'] == literal for e in g.es.select(label_eq='ast'))


def test_b4_missing(build):
    g = build(php='function pages($n){return;} $a=0 ?: 2; $b=0 ? 0 : 2;')
    roles = [e['role'] for e in g.es.select(label_eq='ast')]
    assert 'value' not in roles and roles.count('iftrue') == 1
    assert g.vs.find(label='parameter')['default_value'] == ''


@pytest.mark.parametrize('source,text', [(r'"\u{41}"', 'A'), (r'"\q"', '\\q'), (r"'\q'", '\\q'),
                                         (r'"\\n"', '\\n'), (r'"\xff"', None), ('"$x"', None)])
def test_b5_string(build, source, text):
    g = build(php=f'$a=["code"=>1,"code"=>{source}];')
    a = semantic_view.php_array(g, g.vs.find(raw_type='Array').index)
    item = a.items[1]
    if text is None:
        assert item.value_kind != 'str' and a.reason
    else:
        assert a.exact and item.value == text and item.value_kind == 'str'
        assert g.vs[item.value_id]['name'] == repr(text)


@pytest.mark.parametrize('name', ['caption', 'label'])
def test_b6_partition(build, name):
    from collections import Counter
    from core.graph.graph_io import AstGraphIO
    sources = dict(py='def caption(n): return "River"\ndef show(): return caption(1)',
                   php=f'function {name}($n){{return "Field";}} function readBook(){{return {name}(1);}}')
    reference = AstGraphIO.merge({'python': build(py=sources['py']), 'php': build(php=sources['php'])})

    def facts(g):
        def identity(v):
            return tuple(v.attributes().get(k) for k in ('language', 'name', 'label', 'lineno', 'type'))
        return (Counter(map(identity, g.vs)),
                Counter((identity(g.vs[e.source]), e['label'], e.attributes().get('role'),
                         identity(g.vs[e.target])) for e in g.es))

    for order in (sources, dict(reversed(list(sources.items())))):
        g = build(**order)
        assert len(pairs(g, 'cg')) == 4
        assert facts(g) == facts(reference)


@pytest.mark.parametrize('conversion', ['!s', '!r', '!a', ''])
def test_b7_format(build, conversion):
    g = build(py='out=f"{{USD}} {price' + conversion + ':{width()}.{digits}f} {price}"')
    assert [a['name'] for a, b in pairs(g, 'use')] == ['width']
    root = g.vs.find(raw_type='JoinedStr')
    parts = semantic_view.python_format(g, root.index)
    assert [g.vs[v]['name'] for v, _, _ in parts] == ["'{USD} '", 'price', "' '", 'price']
    assert parts[1][1] == conversion.lstrip('!')
    spec = semantic_view.python_format(g, parts[1][2])
    assert [g.vs[v]['name'] for v, _, _ in spec] == ['width', "'.'", 'digits', "'f'"]
    assert not any(a['name'] == 'width' and b.index == root.index for a, b in pairs(g, 'dfg'))
    edge = g.es.select(label_eq='ast', role_eq='format_spec')[0]
    edge['role'] = 'value'
    assert p.graph_build_issue(g)


@pytest.mark.parametrize('expr,slots', [('k:', ('k', None, None)), (':k', (None, 'k', None)),
                                       ('::k', (None, None, 'k')), (':', (None, None, None)),
                                       ('0:None:-1', ('0', 'None', '-')), ('lo:hi:step', ('lo', 'hi', 'step'))])
def test_b8_slice(build, expr, slots):
    g = build(py=f'out=books[{expr}]')
    op = g.vs.find(raw_type='Subscript')
    assert not pairs(g, 'use')
    root = children(g, op)['index']
    assert root['raw_type'] == 'Slice'
    ids = semantic_view.python_slice(g, root.index)
    assert tuple(g.vs[i]['name'] if i is not None else None for i in ids) == slots
    if slots[-1] == '-':
        assert children(g, g.vs[ids[-1]])['operand']['name'] == '1'
    edge = g.es.select(label_eq='ast', role_eq='index')[0]
    edge['role'] = 'container'
    assert p.graph_build_issue(g) == 'structure_invalid'


@pytest.mark.parametrize('literal', ['0', '0.0', "''", 'false', 'null', '7'])
def test_php_runtime_slots(build, literal):
    import json
    import shutil
    import subprocess
    if not shutil.which('php'):
        pytest.skip('缺少 PHP 对照解释器')
    source = f'function pages($n={literal}){{return {literal};}}'
    runtime = source + ' echo json_encode([get_debug_type(pages()),pages()],JSON_PRESERVE_ZERO_FRACTION);'
    kind, actual = json.loads(subprocess.check_output(['php', '-n', '-r', runtime]))
    g = build(php=source + f'if ({literal}) $a={literal} === {literal}; $b=$k ? {literal} : {literal};')
    values = [v for v in g.vs if v['label'] == 'const' and v['name'] == literal]
    assert len(values) == 6
    for v in values + [g.vs.find(label='parameter')]:
        assert v['php_kind'] == kind
        field = semantic_view.semantic_attribute(v, 'php_value')
        assert field.exact and field.present and type(field.value) is type(actual) and field.value == actual
    g.es.select(label_eq='ast', role_eq='value')[0]['role'] = 'right'
    assert p.graph_build_issue(g) == 'structure_invalid'


def test_php_ambiguous_namespace(build):
    g = build(php='namespace A {function readBook(){return 1;}} '
                  'namespace B {function readBook(){return 2;}} namespace C {readBook();}')
    assert all(b['is_external'] for a, b in pairs(g, 'use'))


def test_format_bad_child(build):
    g = build(py='out=f"{price:{width}}"')
    parts = g.es.select(label_eq='ast', role_eq='segment')
    g.vs[parts[0].target]['raw_type'] = 'Unknown'
    assert p.graph_build_issue(g) == 'structure_invalid'


@pytest.mark.parametrize('access', ['?->title', '?->label()', '?->owner->title', '->title'])
@pytest.mark.parametrize('receiver', ['null', 'new Book()'])
def test_r1_concat(build, tmp_path, access, receiver):
    from core.parse_context import ParseContext
    source = f'$b={receiver}; $out="[".$b{access}."]";'
    g = build(php=source)
    assert pairs(g, 'member')[0][0]['name'] == '$b'
    f = str(tmp_path / 'php.php')
    direct = p._parse_source(f, 'php')
    with ParseContext(str(tmp_path)) as ctx:
        assert repr(ctx.parse(f, 'php').tree()) == repr(direct)
    assert type(direct[1].expr.left).__name__ == 'BinaryOp'
    build(php=f'$b={receiver}; $out="[".($b{access})."]";')
    assert repr(p._parse_source(f, 'php')) == repr(direct)


def test_r1_grouped_receiver(build):
    g = build(php='$out=("prefix".$b)?->label;')
    assert pairs(g, 'member')[0][0]['name'] == '.'


@pytest.mark.parametrize('key,value', [
    ('"k"', '"a"'), ('("k")', '("a")'), ("'k' /*文*/", "'a' //尾\n"),
    ('(( /*前*/ "k" /*后*/ ))', r'(/*前*/ ("\u{61}" /*后*/))'),
    ('"k"', r'"\x61" /*注*/'),
])
def test_r2_literal(build, key, value):
    body = f'$a=[{key}=>{value},"k"=>"B"];'
    g = build(php=body)
    view = semantic_view.php_array(g, g.vs.find(raw_type='Array').index)
    assert view.exact and view.reason is None
    first, last = view.items
    assert first.key == 'k' and first.value_kind == 'str' and first.value == 'a'
    assert g.vs[first.value_id]['name'] == "'a'"
    assert view.final == {'k': last.value_id}
    attrs = g.vs[first.node_id]
    for start, field in [('source_offset', 'key_token'), ('value_offset', 'value_token')]:
        assert ('<?php ' + body)[int(attrs[start]):].startswith(attrs[field])


def test_r2_inside_quotes(build):
    g = build(php=r'''$a=["/*,*/"=>("//,=>/*a*/\""), "b"=>"$text", "c"=>"\xff"];''')
    view = semantic_view.php_array(g, g.vs.find(raw_type='Array').index)
    assert not view.exact
    a, b, c = view.items
    assert (a.key, a.value) == ('/*,*/', '//,=>/*a*/"')
    assert b.value_kind == 'dynamic' and c.value_kind == 'unresolved'


@pytest.mark.parametrize('case', ['self', 'shared', 'bounds', 'missing', 'type', 'cross', 'conversion', 'order'])
def test_r3_corrupt(build, case):
    g = build(py='a=f"{x:{width}}{x}"\nb=f"{y}"\nc=shelf[i:i]')
    formats = g.vs.select(raw_type='JoinedStr')
    parent = formats[0]
    read = semantic_view.python_format
    if case in ('bounds', 'missing', 'type'):
        parent = g.vs.find(raw_type='Slice')
        read = semantic_view.python_slice

    def edge(role, n=0):
        return g.es.select(label_eq='ast', role_eq=role)[n]

    def redirect(link, target):
        g.add_edge(link.source, target, **link.attributes())
        g.delete_edges([link.index])

    if case == 'self':
        redirect(edge('format_spec'), parent.index)
    elif case == 'shared':
        redirect(edge('segment', 1), edge('segment', 2).target)
    elif case == 'cross':
        redirect(edge('segment', 1), edge('segment', -1).target)
    elif case == 'conversion':
        g.vs.find(raw_type='FormattedValue')['conversion'] = 'x'
    elif case == 'order':
        edge('segment', 1)['index'] = '1'
    elif case == 'bounds':
        redirect(edge('lower'), edge('upper').target)
    else:
        if case == 'type':
            g.vs.find(raw_type='Subscript')['type'] = 'call'
        edge('index')['role'] = 'container'
    assert p.graph_build_issue(g) == 'structure_invalid'
    with pytest.raises(ValueError):
        read(g, parent.index)


@pytest.mark.parametrize('expr', ['shelf[i:i]', 'f"{price}{price}"', 'f"{shelf[i:i]:{width}}"'])
def test_r3_distinct_occurrences(build, expr):
    g = build(py='out=' + expr)
    for root in g.vs.select(raw_type='Slice'):
        lo, hi, step = semantic_view.python_slice(g, root.index)
        assert lo != hi and step is None
    for root in g.vs.select(raw_type='JoinedStr'):
        ids = [v for v, _, _ in semantic_view.python_format(g, root.index)]
        assert len(set(ids)) == len(ids)


def offsets(g):
    return [semantic_view.php_offset(g, m.index) for _, m in pairs(g, 'member')]


def test_offset_container_control(build):
    g = build(php="$out=$books['a']['b'];")
    assert [(a['name'], b['name']) for a, b in pairs(g, 'member')] == [
        ('$books', 'a'), ('$books', 'b')]
    assert [g.vs[e.target]['name'] for e in g.es if e['label'] == 'ast' and e['role'] == 'rhs'] == ['$books']


@pytest.mark.parametrize('key,expected', [
    ('$title', ('variable', '$title')), ("'$title'", ('string', '$title')),
    ('$code', ('variable', '$code')), ("''", ('string', '')),
    ('0', ('int', 0)), ("'0'", ('string', '0')),
    (r'("\x42" /* 注 */)', ('string', 'B')), (r'"\xff"', ('unknown', None)),
])
def test_offset_key(build, key, expected):
    g = build(php=f'$out=$books[{key}];')
    item, = offsets(g)
    assert (item['kind'], item.get('value')) == expected
    assert g.vs[item['container']]['name'] == '$books'


def test_offset_chain_and_append(build):
    g = build(php="$out=$books['a']['b']; $books[]=0; $x=$books[$i]; $y=$books[$i];")
    assert [(i['depth'], i['kind'], i.get('value')) for i in offsets(g)] == [
        (0, 'string', 'a'), (1, 'string', 'b'), (0, 'missing', None),
        (0, 'variable', '$i'), (0, 'variable', '$i')]


@pytest.mark.parametrize('text,value', [("'title'", 'title'), ("'$title'", '$title')])
def test_offset_calls(build, text, value):
    g = build(php=f'$a=$books[pick({text})]; $b=$books[pick(pick({text}),0)]; '
                  f'$c=$books[pick(0,pick({text}))];')
    simple, left, right = offsets(g)
    assert simple['kind'] == 'call' and simple['name'] == 'pick'
    assert simple['args'] == [{'kind': 'string', 'value': value}]
    assert left['args'] == right['args'][::-1]
    assert left['args'][0]['args'] == simple['args']
    assert left['args'][1] == {'kind': 'int', 'value': 0}
    assert not pairs(g, 'cg')


@pytest.mark.parametrize('damage', ['swap', 'missing', 'args'])
def test_offset_invalid_owner(build, damage):
    g = build(php="$a=$books[pick('a')]; $b=$other[pick('b')];")
    (_, first), (_, second) = pairs(g, 'member')
    if damage == 'swap':
        first['offset_data'] = second['offset_data']
    elif damage == 'missing':
        first['offset_data'] = ''
    else:
        first['offset_data'] = first['offset_data'].replace('"args"', '"lost"')
    with pytest.raises(ValueError):
        semantic_view.php_offset(g, first.index)
    assert p.graph_build_issue(g)


def test_offset_repeated_and_nested_keys(build):
    g = build(php=r"""$a=$books[pick("a,b", ('x'))]; $b=$books[pick("a,b", ('x'))];
                      $c=$books[$columns["\x42"]];""")
    first, second, nested = offsets(g)
    assert first['args'] == second['args'] == [
        {'kind': 'string', 'value': 'a,b'}, {'kind': 'string', 'value': 'x'}]
    assert first['container'] != second['container']
    assert nested['base'] == {'kind': 'variable', 'value': '$columns'}
    assert nested['index'] == {'kind': 'string', 'value': 'B'}


@pytest.mark.parametrize('key', ['art', 'history'])
@pytest.mark.parametrize('wrap', [False, True])
def test_offset_call_result(build, key, wrap):
    expr = f"rowOf('{key}')['name']"
    if wrap:
        expr = f"ident(({expr}))"
    item, = offsets(build(php=f'$out=$shelf[{expr}];'))
    if wrap:
        assert item['name'] == 'ident'
        item, = item['args']
    assert item['base'] == {'kind': 'call', 'name': 'rowOf', 'args': [{'kind': 'string', 'value': key}]}
    assert item['index'] == {'kind': 'string', 'value': 'name'}


def test_offset_grouped_container(build):
    item, = offsets(build(php="""$out=$shelf[(rowOf('art'))['name']];"""))
    assert item['base']['args'] == [{'kind': 'string', 'value': 'art'}]
    assert item['index'] == {'kind': 'string', 'value': 'name'}


def test_offset_call_two_keys(build):
    item, = offsets(build(php=r"""$out=$shelf[(pairOf("a,b", ('\x42'))['row']['name'])];"""))
    assert item['index'] == {'kind': 'string', 'value': 'name'}
    assert item['base']['index'] == {'kind': 'string', 'value': 'row'}
    assert item['base']['base'] == {'kind': 'call', 'name': 'pairOf', 'args': [
        {'kind': 'string', 'value': 'a,b'}, {'kind': 'string', 'value': r'\x42'}]}


@pytest.mark.parametrize('neighbor', [
    "$extra=$box->{'titles'}['edition'];", "$extra=$box->{$entry}['edition'];",
    "if(true) [$first]=['hello'];",
])
@pytest.mark.parametrize('before', [True, False])
def test_offset_neighbor(build, neighbor, before):
    main = "$a=$shelf['art']; $b=$shelf[asKey('history')];"
    g = build(php=neighbor + main if before else main + neighbor)
    key, call = [semantic_view.php_offset(g, b.index) for a, b in pairs(g, 'member') if a['name'] == '$shelf']
    assert key['value'] == 'art'
    assert call['args'] == [{'kind': 'string', 'value': 'history'}]


@pytest.mark.parametrize('reverse', [True, False])
def test_offset_balanced_interference(build, reverse):
    left, right = "if(true) [$first]=['hello'];", "$z=$box->{'titles'}['edition'];"
    if reverse:
        left, right = right, left
    g = build(php=left + "$a=$shelf['art']; $b=$shelf['poetry'];" + right + "$c=$shelf['end'];")
    values = [(a['name'], semantic_view.php_offset(g, b.index)['value'])
              for a, b in pairs(g, 'member') if b['name'] in ('edition', 'art', 'poetry', 'end')]
    assert [v for name, v in values if name == '$shelf'] == ['art', 'poetry', 'end']
    assert [v for name, v in values if name != '$shelf'] == ['edition']


@pytest.mark.parametrize('key,expected', [
    ('$key', {'kind': 'variable', 'value': '$key'}),
    ('0', {'kind': 'int', 'value': 0}),
    ("'['", {'kind': 'string', 'value': '['}),
    ("''", {'kind': 'string', 'value': ''}),
    ("ident('art')", {'kind': 'call', 'name': 'ident', 'args': [{'kind': 'string', 'value': 'art'}]}),
])
def test_offset_group_native(build, tmp_path, key, expected):
    from core.parse_context import ParseContext
    from unittest.mock import patch
    from core import pretreatment

    g = build(php=f'$a=$shelf[{key}]; $b=($shelf)\n[{key}];')
    path = str(tmp_path / 'php.php')
    direct = p._parse_source(path, 'php')
    with ParseContext(str(tmp_path)) as ctx, patch.object(
            pretreatment, 'make_parser', wraps=pretreatment.make_parser) as parser:
        for _ in range(2):
            assert repr(ctx.parse(path, 'php').tree()) == repr(direct)
        assert parser.call_count == 1
    plain, grouped = [stmt.expr for stmt in direct]
    assert grouped.lineno == 2 and grouped.node.name == '$shelf'
    assert type(grouped.expr) is type(plain.expr) and repr(grouped.expr) == repr(plain.expr)
    for item in offsets(g):
        assert {k: v for k, v in item.items() if k not in ('container', 'depth')} == expected


@pytest.mark.parametrize('source,values', [
    ("echo ($shelf)['art'];", ['art']),
    ("$x=$ok ? ($shelf)['art'] : ($shelf)['history'];", ['art', 'history']),
    ("$x=$heading . (catalog())['history'];", ['history']),
    ("$x=$shelf['art']; $y=$heading . ($shelf)['history'];", ['art', 'history']),
])
def test_offset_group_context(build, source, values):
    assert [i['value'] for i in offsets(build(php=source))] == values


@pytest.mark.parametrize('reverse', [False, True])
def test_offset_group_occurrences(build, reverse):
    entries = [("$x=$shelf['art'];", 'art'), ("$y=$heading . (($shelf))[ident('history')];", 'history'),
               ("echo (($shelf))['poetry'];", 'poetry'), ("$z=$shelf['art'];", 'art')]
    if reverse:
        entries.reverse()
    graph = build(php="if($ok) [$first]=['hello'];" + ''.join(s for s, _ in entries))
    items = offsets(graph)
    assert len({i['container'] for i in items}) == 4
    assert [i['args'][0]['value'] if i['kind'] == 'call' else i['value']
            for i in items] == [v for _, v in entries]


def test_offset_group_local_evidence(build, tmp_path):
    from core.graph.normalizers.php.normalizer import _offset_ranges, _offset_tokens
    source = "$a=$shelf['a']; $b=(($shelf))['b']; $c=$shelf['c'];"
    build(php=source)
    path = str(tmp_path / 'php.php')
    tree = p._parse_source(path, 'php')
    ranges = _offset_ranges('<?php ' + source)
    tree[1].expr.offset_span = None
    assert [[t.value for t in _offset_tokens(stmt.expr, ranges)] for stmt in tree] == [
        ["'a'"], [], ["'c'"]]


@pytest.mark.parametrize('literal,value', [
    ("'author'", 'author'), ('"author"', 'author'), ("'x[y]'", 'x[y]'),
    (r'"\x42ook"', 'Book'), (r"'a\'b'", "a'b"), ('"书"', '书'),
])
def test_literal_offset_positions(build, tmp_path, literal, value):
    from unittest.mock import patch
    from core import pretreatment
    from core.parse_context import ParseContext

    source = f'$out={literal} /* 注释 */\n [0]; $other=$books["art"];'
    graph = build(php=source)
    path = tmp_path / 'php.php'
    raw = path.read_bytes()
    text = raw.decode('utf8')
    direct = p._parse_source(str(path), 'php')
    offset = direct[0].expr
    assert offset.node == value and offset.expr == 0
    assert offset.offset_span == (text.index('[0]'), text.index('[0]') + 2)
    with ParseContext(str(tmp_path)) as ctx, patch.object(
            pretreatment, 'make_parser', wraps=pretreatment.make_parser) as parser:
        assert repr(ctx.parse(str(path), 'php').tree()) == repr(direct)
        assert not p.graph_build_issue(p.build_ast_graph(
            files=[('.php', {'list': [str(path)]})], language=['php'],
            target_directory=str(tmp_path), parse_context=ctx))
        assert parser.call_count == 1
    assert raw == path.read_bytes()
    (container, member), (books, key) = pairs(graph, 'member')
    assert container['name'] == repr(value) and container['lineno'] == 1
    assert member['lineno'] == 2 and int(container['literal_start']) == text.index(literal)
    assert container['literal_raw'] == literal and container['php_value'] == value
    assert semantic_view.php_offset(graph, member.index) == {
        'container': container.index, 'depth': 0, 'kind': 'int', 'value': 0}
    assert books['name'] == '$books' and semantic_view.php_offset(graph, key.index)['value'] == 'art'


@pytest.mark.parametrize('reverse', [False, True])
def test_literal_offset_order(build, reverse):
    parts = ["$out='author'[-1];", "$a=$map['ab'[1]];", "$b='text'[1][0];", "$c=$name[$loc];"]
    graph = build(php="""/* 'note'[2] */ $s="'x'[1]"; """ + ''.join(reversed(parts) if reverse else parts))
    groups = {}
    for node, member in pairs(graph, 'member'):
        groups.setdefault(node['name'], []).append(semantic_view.php_offset(graph, member.index))
    assert set(groups) == {"'author'", "'text'", '$name', '$map'}
    assert groups["'author'"][0]['value'] == -1
    assert [(x['depth'], x['value']) for x in groups["'text'"]] == [(0, 1), (1, 0)]
    assert groups['$map'][0]['base'] == {'kind': 'string', 'value': 'ab'}
    assert groups['$map'][0]['index'] == {'kind': 'int', 'value': 1}
    assert groups['$name'][0]['value'] == '$loc'


def test_literal_offset_invalid(tmp_path):
    path = tmp_path / 'broken.php'
    path.write_text("<?php $bad='author'[0; $other=$books['art'];", encoding='utf8')
    assert p._parse_source(str(path), 'php') is None


@pytest.mark.parametrize('literal', ["''", '""', "('')", '((""))', "'a'"])
def test_empty_string_offset(build, literal):
    graph = build(php=f"$out={literal}[0]; $other=$books['art'];")
    (base, key), (books, other) = pairs(graph, 'member')
    value = 'a' if literal == "'a'" else ''
    assert base['name'] == repr(value) and base['php_kind'] == 'string'
    assert base['php_value'] == value and key['name'] == '0'
    assert semantic_view.php_offset(graph, key.index) == {
        'kind': 'int', 'value': 0, 'depth': 0, 'container': base.index}
    assert semantic_view.php_offset(graph, other.index)['value'] == 'art'
    assert [e.target for e in graph.es if e['label'] == 'ast' and e['role'] == 'rhs'] == [
        base.index, books.index]


@pytest.mark.parametrize('prefix', ['b', 'B'])
@pytest.mark.parametrize('quote', ["'abc'", r'"\x61bc"'])
@pytest.mark.parametrize('grouped', [False, True])
def test_binary_literal_offset(build, tmp_path, prefix, quote, grouped):
    literal = prefix + quote
    expr = '(' + literal + ')' if grouped else literal
    stmt = '$a=' + expr + '[1];'
    other = "$b=$books['art'];"
    source = stmt + other if grouped else other + stmt
    graph = build(php=source)
    native = p._parse_source(str(tmp_path / 'php.php'), 'php')
    offset = native[0 if grouped else 1].expr
    assert offset.node == 'abc' and offset.expr == 1
    assert 'FunctionCall(' not in repr(native)
    assert not any(v['label'] == 'call' or v.attributes().get('raw_type') == 'FunctionCall'
                   for v in graph.vs)
    base, member = pairs(graph, 'member')[0 if grouped else 1]
    assert base['php_value'] == 'abc' and base['literal_raw'] == literal
    assert int(base['literal_start']) == ('<?php ' + source).index(literal)
    assert semantic_view.php_offset(graph, member.index) == {
        'kind': 'int', 'value': 1, 'depth': 0, 'container': base.index}


def test_binary_name_real_call(build, tmp_path):
    graph = build(php="$x=b('abc')[0];")
    node = p._parse_source(str(tmp_path / 'php.php'), 'php')[0].expr.node
    assert node.name == 'b' and node.params[0].node == 'abc'
    assert offsets(graph)[0]['value'] == 0


def assert_php_incomplete(tmp_path, expression):
    from core.graph.graph_io import AstGraphIO
    from core.parse_context import ParseContext

    source = tmp_path / 'invalid.php'
    source.write_text('<?php $out=' + expression + ';', encoding='utf8')
    with ParseContext(str(tmp_path)) as context:
        record = context.parse(str(source), 'php')
        assert record.status == 'syntax_error' and record.tree() is None
        graph = p.build_ast_graph(files=[('.php', {'list': [str(source)]})], language=['php'],
                                  target_directory=str(tmp_path), parse_context=context)
    assert p.graph_build_issue(graph) == 'parse_incomplete'
    io = AstGraphIO(str(tmp_path / 'stored'))
    io.save(graph)
    assert p.graph_build_issue(io.load()) == 'parse_incomplete'


@pytest.mark.parametrize('expr', [
    "label 'abc'[1]", 'label "abc"[1]', "$title /* 空白 */ 'abc'[0]",
    "b 'abc'[0]", 'B/**/"abc"[0]', "word b'abc'[1]", "$title B\"abc\"[0]",
    r"Books\b'abc'[0]", "$box->b'abc'[0]",
])
def test_missing_literal_operator(build, tmp_path, expr):
    assert_php_incomplete(tmp_path, expr)
    assert offsets(build(php="echo 'abc'[1];"))[0]['value'] == 1


def test_literal_expression_contexts(build):
    g = build(php="""$a=tag('abc')[1]; $b=$s . 'abc'[0];
                     $c=$ok ? 'abc'[1] : "xyz"[2]; $d=tag(tag('abc'[1]));""")
    assert [x['value'] for x in offsets(g)] == [1, 0, 1, 2, 1]


@pytest.mark.parametrize('expr', [
    "tag(,'abc'[0])", 'tag(,$s)', "tag($s,,'abc'[1])",
    "tag('abc'[1],,)", 'tag(,)', 'tag(tag(,$s),$s)',
])
def test_argument_gap(build, tmp_path, expr):
    assert_php_incomplete(tmp_path, expr)


def test_argument_gap_controls(build, tmp_path):
    graph = build(php="$a=tag(); $b=tag($s,); $c=tag(',,a'[0], tag('abc'[1],),); [$x,,$z]=['a','b','c'];")
    tree = p._parse_source(str(tmp_path / 'php.php'), 'php')
    assert [len(n.expr.params) for n in tree[:3]] == [0, 1, 2]
    assert tree[1].expr.params[0].node.name == '$s'
    first, second = tree[2].expr.params
    assert first.node.node == ',,a'
    assert second.node.name == 'tag' and len(second.node.params) == 1
    assert second.node.params[0].node.node == 'abc'
    assert [x['value'] for x in offsets(graph)] == [0, 1]


@pytest.mark.parametrize('raw,value', [('B"abc"', 'abc'), ("b''", ''), (r'B"\x41bc"', 'Abc'), ("B'\"'", '"')])
def test_context_4_prefix(build, tmp_path, raw, value):
    other = "$other=$books['art'];"
    for before, after in [('', ''), ('', other), (other, ''), ('/* [ */', '')]:
        src = before + '$title=' + raw + ';' + after
        g = build(php=src)
        native = p._parse_source(str(tmp_path / 'php.php'), 'php')
        assert native[int(before == other)].expr == value
        rhs, = [g.vs[e.target] for e in g.es if e.attributes().get('role') == 'rhs'
                and g.vs[e.source]['name'] == '$title']
        assert rhs['php_value'] == value and rhs['literal_raw'] == raw
        assert int(rhs['literal_start']) == ('<?php ' + src).index(raw)


@pytest.mark.parametrize('expr', ["title 'abc'", 'title "abc"', "b 'abc'", 'B  "abc"', "title b'abc'"])
def test_context_4_invalid(build, tmp_path, expr):
    assert_php_incomplete(tmp_path, expr)


def test_context_4_real_call(build, tmp_path):
    build(php="$title=b('abc');")
    assert p._parse_source(str(tmp_path / 'php.php'), 'php')[0].expr.name == 'b'


@pytest.mark.parametrize('expr', ["$list[0] 'abc'[1]", "($list) 'abc'[1]",
                                  "$list->{$key} 'abc'[1]", "$list[0] b'abc'[1]"])
def test_context_5_virtual_call(build, tmp_path, expr):
    assert_php_incomplete(tmp_path, expr)


@pytest.mark.parametrize('before', ['if ($flag)', 'if ($flag) {}'])
def test_context_5_control(build, before):
    g = build(php=before + " 'abc'[0];")
    assert [x['value'] for x in offsets(g)] == [0]


@pytest.mark.parametrize('callee,indices', [('$list[0]', [0, 1]), ('($call)', [1]), ('$box->read', [1])])
def test_context_5_real(build, tmp_path, callee, indices):
    g = build(php="$title=" + callee + "('abc')[1];")
    tree = p._parse_source(str(tmp_path / 'php.php'), 'php')
    call = tree[0].expr.node
    assert [arg.node for arg in call.params] == ['abc']
    assert len([v for v in g.vs if v.attributes().get('raw_type') in ('FunctionCall', 'MethodCall')]) == 1
    assert [semantic_view.php_offset(g, e.target)['value'] for e in g.es
            if e['label'] == 'member' and e.attributes().get('access_type') == 'array_offset'] == indices


@pytest.mark.parametrize('grouped', [False, True])
@pytest.mark.parametrize('literal,index,items', [
    ('"$abc"', 0, ['$abc']), ('"[$abc]"', 1, ["'['", '$abc', "']'"]),
    ('"A$abc-$name!"', 1, ["'A'", '$abc', "'-'", '$name', "'!'"]),
])
def test_context_6_interpolation(build, tmp_path, grouped, literal, index, items):
    expr = '(' + literal + ')' if grouped else literal
    g = build(php=f"$title={expr}[{index}]; $other=$books['art'];")
    tree = p._parse_source(str(tmp_path / 'php.php'), 'php')
    assert tree[0].expr.expr == index and "Variable('$abc')" in repr(tree[0].expr.node)
    assert [item['value'] for item in offsets(g)] == [index, 'art']
    root = offsets(g)[0]['container']
    assert any(e.target == root and e.attributes().get('role') == 'rhs'
               and g.vs[e.source]['name'] == '$title' for e in g.es)

    def leaves(i):
        children = {e.attributes().get('role'): e.target for e in g.es if e.source == i and e['label'] == 'ast'}
        if not children:
            return [g.vs[i]['name']]
        assert g.vs[i]['name'] == '.'
        return leaves(children['left']) + leaves(children['right'])

    assert leaves(root) == items


def test_context_6_unclosed(build, tmp_path):
    assert_php_incomplete(tmp_path, '"[$abc][1]')


@pytest.mark.parametrize('suffix', ['', '[0]'])
def test_context_4_escape(build, tmp_path, suffix):
    raw = "B\"\\'\""
    g = build(php='$title=' + raw + suffix + ';')
    expr = p._parse_source(str(tmp_path / 'php.php'), 'php')[0].expr
    assert (expr.node if suffix else expr) == "\\'"
    item, = [g.vs[e.target] for e in g.es if e.attributes().get('role') == 'rhs']
    assert item['php_value'] == "\\'" and item['literal_raw'] == raw


@pytest.mark.parametrize('prefix', ['', 'B'])
@pytest.mark.parametrize('text,expected', [
    (r'\101z', 'Az'), (r'\q', r'\q'), (r"\'", r"\'"), (r'\u{4e66}', '书'),
    (r'\xE4\xB9\xA6', '书'), (r'\\101', r'\101'), (r'\$', '$'), (r'\xff', None),
])
def test_bytes_7_static(build, tmp_path, prefix, text, expected):
    raw = prefix + '"' + text + '"'
    for suffix in ['', f'$head={raw}[0];']:
        code = f'$title={raw};' + suffix
        g = build(php=code)
        tree = p._parse_source(str(tmp_path / 'php.php'), 'php')
        rhs = [g.vs[e.target] for e in g.es if e.attributes().get('role') == 'rhs']
        assert len(rhs) == len(tree) == (2 if suffix else 1)
        for i, v in enumerate(rhs):
            if expected is None:
                assert v['php_kind'] == 'unknown'
            else:
                assert (tree[i].expr.node if i else tree[i].expr) == expected
                assert v['php_value'] == expected
            assert v['literal_raw'] == raw
            assert int(v['literal_start']) == ('<?php ' + code).index(raw, 0 if not i else code.index(';') + 6)
        if suffix:
            assert offsets(g)[0]['value'] == 0 and offsets(g)[0]['container'] == rhs[1].index


@pytest.mark.parametrize('prefix', ['', 'B'])
@pytest.mark.parametrize('body,items', [
    (r'\q$abc', [r'\q', '$abc']), ('q$abc', ['q', '$abc']),
    (r'$abc-\101', ['$abc', '-A']), ('$abc-101', ['$abc', '-101']),
    (r'\u{4e66}$abc\q', ['书', '$abc', r'\q']),
    (r'$abc\xE4\xB9\xA6', ['$abc', '书']),
    (r'\e$abc\X41', ['\x1b', '$abc', 'A']),
    (r'\\101$abc\$', [r'\101', '$abc', '$']),
    (r'\xff$abc', [b'\xff', '$abc']),
])
def test_bytes_8_segments(build, tmp_path, prefix, body, items):
    raw = prefix + '"' + body + '"'
    g = build(php=f'$title={raw}; $head={raw}[0];')

    def native(node):
        if isinstance(node, (str, bytes)):
            return [node]
        if type(node).__name__ == 'Variable':
            return [node.name]
        assert node.op == '.'
        return native(node.left) + native(node.right)

    def graph(i):
        v = g.vs[i]
        if v['label'] == 'identifier':
            return [v['name']]
        if v['label'] == 'const':
            return [None if v['php_kind'] == 'unknown' else v['php_value']]
        assert v['name'] == '.'
        children = {e['role']: e.target for e in g.es if e.source == i and e['label'] == 'ast'}
        return graph(children['left']) + graph(children['right'])

    for _ in range(2):
        a, b = p._parse_source(str(tmp_path / 'php.php'), 'php')
        assert native(a.expr) == native(b.expr.node) == items
    left, right = [e.target for e in g.es if e.attributes().get('role') == 'rhs']
    assert graph(left) == graph(right) == [None if isinstance(x, bytes) else x for x in items]
    assert offsets(g)[0]['container'] == right


def test_bytes_8_default(build, tmp_path):
    build(php=r'function title($name="\101z"){ return $name; }')
    fn, = p._parse_source(str(tmp_path / 'php.php'), 'php')
    assert fn.params[0].default == 'Az'


def assert_book_array(g, source, target, key, value):
    owner, = [e.target for e in g.es if e.attributes().get('role') == 'rhs'
              and g.vs[e.source]['name'] == target]
    assert g.vs[owner]['raw_type'] == 'Array'
    array = semantic_view.php_array(g, owner)
    item, = array.items
    assert (array.exact, item.key, item.value) == (True, key, value)
    assert array.final == {key: item.value_id}
    attrs = g.vs[item.node_id]
    for expr, token, offset, expected in (
            (item.key_id, 'key_token', 'source_offset', key),
            (item.value_id, 'value_token', 'value_offset', value)):
        assert g.vs[expr]['php_value'] == expected
        start = int(attrs[offset])
        assert start == source.index(repr(expected), source.index(target + '='))
        assert attrs[token] == source[start:start + len(repr(expected))] == repr(expected)


@pytest.mark.parametrize('before,after', [
    ('', ''), ("$ch='book'[0];", ''), ('', "$ch='book'[0];"),
    ("function initial(){return 'book'[0];}", ''), ("if(true) ['title'=>'Atlas'];", ''),
])
def test_array_origin_loss(build, before, after):
    code = before + "$shelf=['genre'=>'art'];" + after
    assert_book_array(build(php=code), '<?php ' + code, '$shelf', 'genre', 'art')


@pytest.mark.parametrize('reverse', [False, True])
@pytest.mark.parametrize('same', [False, True])
def test_array_origin_collision(build, reverse, same):
    key, value = ('genre', 'art') if same else ('title', 'Atlas')
    statements = ["$shelf=['genre'=>'art'];", f"$books=array('{key}'=>'{value}');"]
    if reverse:
        statements.reverse()
    code = "if(true) ['author'=>'Me'];" + ''.join(statements) + "$ch='book'[0];"
    g = build(php=code)
    assert_book_array(g, '<?php ' + code, '$shelf', 'genre', 'art')
    assert_book_array(g, '<?php ' + code, '$books', key, value)


@pytest.mark.parametrize('code,expected', [
    ("$a=array('genre'=>'art');", ["array('genre'=>'art')"]),
    ("function f($a=['key'=>array('a')],$b=array('x'=>['b'])){}",
     ["['key'=>array('a')]", "array('a')", "array('x'=>['b'])", "['b']"]),
    ("function f(){return array('a'=>['b'=>pick(1,2),'c'=>'d',]);} $a=['q'=>'r'];",
     ["array('a'=>['b'=>pick(1,2),'c'=>'d',])", "['b'=>pick(1,2),'c'=>'d',]", "['q'=>'r']"]),
    ("$a=array('a'=>'b')['a'];$b=['c'=>'d']['c'];", ["array('a'=>'b')", "['c'=>'d']"]),
])
def test_array_origin_delivery(build, tmp_path, code, expected):
    from core.parse_context import ParseContext
    from core.graph.normalizers.php.normalizer import _array_heads
    from phply import phpast

    def arrays(root):
        if isinstance(root, list):
            for n in root:
                yield from arrays(n)
        elif isinstance(root, phpast.Node):
            if isinstance(root, phpast.Array):
                yield root
            for field in root.fields:
                yield from arrays(getattr(root, field))

    src = '<?php ' + code
    path = tmp_path / 'book.php'
    path.write_text(src, encoding='utf8')
    with ParseContext(str(tmp_path)) as ctx:
        artifact = ctx.parse(str(path), 'php')
        for _ in range(2):
            tree = artifact.tree()
            nodes = list(arrays(tree))
            assert len(nodes) == len(expected)
            heads = _array_heads(tree, src)
            for node, text in zip(nodes, expected):
                start, opening, end = node.array_span
                assert src[start:end + 1] == text and src[opening] in '[('
                assert heads[id(node)][0] is not None


@pytest.mark.parametrize('damage', ['source', 'missing', 'foreign'])
def test_array_origin_conflict_is_local(build, monkeypatch, damage):
    from core.graph.normalizers.php import normalizer
    original = normalizer._array_heads

    def conflict(tree, source):
        if damage == 'source':
            source = source.replace("'art'", "'ink'")
        elif damage == 'missing':
            tree[0].expr.nodes[0].arrow_pos = None
        else:
            tree[0].expr.nodes[0].array_span = tree[1].expr.array_span
        return original(tree, source)

    monkeypatch.setattr(normalizer, '_array_heads', conflict)
    code = "$a=['genre'=>'art','title'=>'Atlas'];$b=['genre'=>'book'];"
    g = build(php=code)
    a, b = [semantic_view.php_array(g, e.target) for e in g.es if e.attributes().get('role') == 'rhs']
    assert not a.exact and a.items[0].value is None
    assert (a.items[1].key, a.items[1].value) == ('title', 'Atlas')
    assert b.exact and b.items[0].value == 'book'


@pytest.mark.parametrize('token,quote', [
    (prefix + quote + 'genre' + quote, quote)
    for prefix in ('', 'b', 'B') for quote in ("'", '"')
] + [('$field', ''), ('0', '')])
def test_array_key_quote_origin(build, token, quote):
    code = f"$a=[({token})=>'art'];$b=array({token}=>'ink');"
    g = build(php=code)
    source = '<?php ' + code
    for owner in ('$a', '$b'):
        rhs, = [e.target for e in g.es if e.attributes().get('role') == 'rhs'
                and g.vs[e.source]['name'] == owner]
        item, = semantic_view.php_array(g, rhs).items
        attrs = g.vs[item.node_id]
        assert attrs['key_quote'] == quote
        if quote:
            pos = source.index(token, source.index(owner + '='))
            assert (int(attrs['source_offset']), int(attrs['key_end'])) == (pos, pos + len(token))
            assert attrs['key_token'] == token and item.key == 'genre'
        else:
            assert not attrs['key_token'] and not attrs['key_end']


@pytest.mark.parametrize('damage', ['intact', 'missing', 'null'])
@pytest.mark.parametrize('body', ["['genre'=>'art']", "array('genre'=>'art','title'=>'Atlas')",
                                  "['genre'=>'art','detail'=>array('page'=>'ink')]"])
def test_array_separator_origin_is_local(build, monkeypatch, damage, body):
    from core.graph.normalizers.php import normalizer
    original = normalizer._array_heads

    def inspect(tree, source):
        target = tree[0].expr
        assert len(target.array_commas) == len(target.nodes) - 1
        assert tree[1].expr.array_commas == tree[2].expr.array_commas == ()
        if damage == 'missing':
            del target.array_commas
        elif damage == 'null':
            target.array_commas = None
        return original(tree, source)

    monkeypatch.setattr(normalizer, '_array_heads', inspect)
    code = f"$a={body};$b=array('genre'=>'book');$c=[];"
    g = build(php=code)
    assert_book_array(g, '<?php ' + code, '$b', 'genre', 'book')
    a, _, c = [semantic_view.php_array(g, e.target) for e in g.es if e.attributes().get('role') == 'rhs']
    assert not c.items
    assert (a.items[0].key, a.items[0].value) == (('genre', 'art') if damage == 'intact' else (None, None))
    if 'detail' in body:
        inner = semantic_view.php_array(g, a.items[1].value_id)
        assert inner.exact and (inner.items[0].key, inner.items[0].value) == ('page', 'ink')
