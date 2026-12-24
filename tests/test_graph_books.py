"""e021d9ea 的普通程序基线，保留原始字节（包括换行）和解释器输出。"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

import django

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings_ci')
django.setup()

from core.graph.graph_pipeline import build_ast_graph, graph_build_issue


def snapshot(graph, root):
    # 只排序边，不改变顶点序号、方向、属性或平行边的出现次数。
    def encode(value):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)

    result = dict(属性={k: graph[k] for k in graph.attributes()},
                  节点=[v.attributes() for v in graph.vs],
                  边=sorted([(e.source, e.target, e.attributes()) for e in graph.es], key=encode))
    return encode(result).replace(encode(str(root))[1:-1], '<样例目录>').replace(
        root.as_posix(), '<样例目录>')


def test_books(tmp_path):
    cases = json.loads(Path(__file__).with_name('graph_books.json').read_text(encoding='utf8'))
    assert list(cases) == [f'{i}-{j}' for i in range(12) for j in range(2)] + ['声明0', '声明1']
    print(sys.version, subprocess.check_output(['php', '-n', '-r', 'echo PHP_VERSION;']))
    graphs = {}
    for key, case in cases.items():
        root = tmp_path / key
        root.mkdir()
        path = root / case['file']
        path.write_bytes(case['source'].encode())
        assert hashlib.sha256(path.read_bytes()).hexdigest() == case['sha256']
        lang = 'python' if path.suffix == '.py' else 'php'
        cmd = [sys.executable, '-I', '-B'] if lang == 'python' else ['php', '-n']
        output = subprocess.check_output([*cmd, str(path)], timeout=10).decode().strip()
        assert output == case['output'], key
        g = build_ast_graph(files=[(path.suffix, {'list': [str(path)]})],
                            language=[lang], target_directory=str(root))
        assert graph_build_issue(g) is None and g['applicable_files'] == 1 and g.is_directed()
        graphs[key] = snapshot(g, root)
        print(key, repr(output), hashlib.sha256(graphs[key].encode()).hexdigest())
        vertices = [v.attributes() for v in g.vs]
        group, _, side = key.partition('-')
        if group == '4':
            assert any(v.get('raw_type') == 'Else' for v in vertices) == (side == '0')
        if group in ('5', '11'):
            assert any(v.get('operator') == '+*'[int(side)] for v in vertices)
        if group == '6':
            assert any(v.get('default_value') == '12'[int(side)] for v in vertices)
        if group == '9':
            assert any(v.get('is_reference') == 'True' for v in vertices) == (side == '1')
        if group in ('7', '8'):
            names = [v['name'] for v in vertices if v['label'] == 'identifier']
            if side == '0':
                previous = names
            else:
                assert names != previous
            if group == '8':
                assert 'xy'[int(side)] in names
        if key.startswith('声明'):
            params = sorted((int(e['index']), g.vs[e.target]['name']) for e in g.es
                            if e['label'] == 'own' and g.vs[e.target]['label'] == 'parameter')
            print(key, params)
            if key == '声明1':
                assert params == [(0, 'first'), (1, 'second')]
            else:
                assert sorted(name for _, name in params) == ['first', 'second']

    collisions = [i for i in range(12) if graphs[f'{i}-0'] == graphs[f'{i}-1']]
    print('完整图碰撞', collisions)
    assert graphs['0-0'] != graphs['0-1']
    assert graphs['10-0'] != graphs['10-1']
    assert graphs['2-0'] != graphs['2-1']
    assert graphs['3-0'] != graphs['3-1']
    assert set(collisions) <= {0, 2, 3, 10}
    a, b = (json.loads(graphs[f'1-{i}']) for i in range(2))
    print('比较差异', [(x, y) for x, y in zip(a['节点'], b['节点']) if x != y])
    assert '0 < n < 5' in graphs['1-0'] and '0 < n <= 5' in graphs['1-1']


def test_snapshot_preserves_parallel_edges(tmp_path):
    import igraph

    g = igraph.Graph(n=2, edges=[(0, 1), (0, 1), (1, 0)], directed=True)
    g.es['index'] = [0, 0, 1]
    original = snapshot(g, tmp_path)
    assert json.loads(original)['边'] == [
        [0, 1, {'index': 0}], [0, 1, {'index': 0}], [1, 0, {'index': 1}]]
    reordered = igraph.Graph(n=2, edges=[(1, 0), (0, 1), (0, 1)], directed=True)
    reordered.es['index'] = [1, 0, 0]
    assert snapshot(reordered, tmp_path) == original
    g.es[0]['index'] = 2
    assert snapshot(g, tmp_path) != original
