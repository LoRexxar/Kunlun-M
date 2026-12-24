"""兼容期内旧注册表接口显式弃用，构建之间没有共享结果。"""
import os
import subprocess
import sys

import django
import pytest

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings_ci')
django.setup()

from core.graph import graph_pipeline as pipeline


def read():
    with pytest.warns(DeprecationWarning, match='get_source_registries'):
        return pipeline.get_source_registries()


def test_independent_import():
    subprocess.run([sys.executable, '-c', """
import django, warnings
django.setup()
from core.graph.graph_pipeline import get_source_registries
with warnings.catch_warnings(record=True) as seen:
    warnings.simplefilter('always')
    a, b = get_source_registries(), get_source_registries()
    assert a == b == {} and a is not b
    assert [w.category for w in seen] == [DeprecationWarning] * 2
"""], check=True)


def test_interleaved(tmp_path):
    def build(name):
        path = tmp_path / (name + '.py')
        path.write_text(f'{name} = 1\n')
        g = pipeline.build_ast_graph(files=[('.py', {'list': [str(path)]})], language=['python'])
        assert name in g.vs['name']
        return g

    first = build('first')
    a = read()
    assert a == {}
    a['first'] = first
    second = build('second')
    b = read()
    assert b == {}
    b['second'] = second
    assert a == {'first': first} and read() == {}

