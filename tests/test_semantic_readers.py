"""普通书目语法的精确读取、兼容投影及跨层对照。"""
import ast
import json
import os
from collections import Counter
from unittest.mock import patch

import django
import pytest

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings_ci')
django.setup()
from core.graph import graph_pipeline as pipeline, semantic_view as view, workspace
from core.graph.normalizers.python.declarations import bind_call, read_parameters


def build(root, text, lang='python'):
    path = root / ('book.py' if lang == 'python' else 'book.php')
    path.write_bytes(text.encode())
    files = [(path.suffix, {'list': [str(path)]})]
    return pipeline.build_ast_graph(files=files, language=[lang], target_directory=str(root))


@pytest.mark.parametrize('fault', ['clean', 'order', 'default', 'duplicate', 'unpacked', 'kind'])
def test_readers(tmp_path, fault):
    g = build(tmp_path, 'def book(code, /, qty=None): pass\nbook(11, 23)')
    fn = g.vs.find(label='function')
    call = g.vs.find(raw_type='Call')
    ids = [g.vs.find(name=n, label='parameter').index for n in ('code', 'qty')]
    args = sorted((e for e in call.out_edges() if e['role'] == 'arg'), key=lambda e: int(e['arg_index']))
    if fault == 'default':
        next(e for e in g.es if e['role'] == 'default')['role'] = ''
    elif fault == 'duplicate':
        args[1]['syntax_index'] = '0'
    elif fault == 'unpacked':
        args[0]['arg_kind'] = 'star'
    elif fault == 'kind':
        args[0]['arg_kind'] = ''
    params = read_parameters(g, fn.index)
    result = bind_call(g, call.index, ids[::-1] if fault == 'order' else ids)
    print(fault, params, result)
    if fault in ('clean', 'order'):
        assert [(p.index, p.name) for p in params] == [(0, 'code'), (1, 'qty')]
        assert result == ('bound', dict(enumerate(ids)))
    else:
        assert result == ('unknown', {})
        if fault == 'default':
            assert params[1].default_state == 'unknown'


@pytest.mark.parametrize('what', ['array', 'sequence', 'call', 'declaration', 'comparison'])
def test_missing_order(tmp_path, what):
    if what == 'array':
        g = build(tmp_path, "<?php $book=['a'=>1,2];", 'php')
        root = g.vs.find(array_data='items')
        next(e for e in root.out_edges() if e['role'] == 'item')['index'] = ''
        result = view.php_array(g, root.index)
    else:
        g = build(tmp_path, 'def book(a,b): pass\nbook([1,2],3)\n1 < a <= 5')
        if what == 'declaration':
            fn = g.vs.find(label='function')
            next(e for e in fn.out_edges() if g.vs[e.target]['label'] == 'parameter')['index'] = ''
            assert read_parameters(g, fn.index) == ()
            return
        raw, key, role, reader = {
            'sequence': ('List', 'index', 'value', view.python_items),
            'call': ('Call', 'arg_index', 'arg', view.python_arguments),
            'comparison': ('Compare', 'operand_index', 'left', view.python_comparisons),
        }[what]
        root = g.vs.find(raw_type=raw)
        next(e for e in root.out_edges() if e['role'] == role)[key] = ''
        result = reader(g, root.index)
    print(what, result)
    assert not result.exact and result.reason
    if what == 'sequence':
        assert not result.items
