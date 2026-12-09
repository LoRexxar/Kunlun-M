"""扫描注册表、图缓存和入口识别回归测试。"""
import gc
import os
import weakref

import django
import igraph as ig
import pytest

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Kunlun_M.settings_ci")
django.setup()

from core.core_engine.python.source_discovery import SourceRegistry as PythonRegistry
from core.core_engine.go.source_discovery import SourceRegistry as GoRegistry
from core.core_engine.php.source_discovery import SourceRegistry as PhpRegistry
from core.graph import knowledge_bridge
from core.graph.graph_analyzer import GraphAnalyzer
from core.scanner import _has_source_receiver


def test_call_language_and_receiver_scope():
    graph = ig.Graph(n=3, edges=[(0, 1), (1, 2)], directed=True)
    graph.vs["name"] = ["request", "args", "request.args.get"]
    graph.vs["label"] = ["identifier", "identifier", "operator"]
    graph.vs["language"] = ["python"] * 3
    graph.vs["file_path"] = ["views.py"] * 3
    graph.es["label"] = ["member", "dfg"]
    python = PythonRegistry()
    python.add_source_member("request.args")
    registries = {"python": python, "go": GoRegistry()}
    assert _has_source_receiver(graph, 2, registries)
    graph.vs[2]["language"] = "go"
    assert not _has_source_receiver(graph, 2, registries)
    graph.vs[2]["language"] = "python"
    graph.vs[2]["name"] = "other.get"
    assert not _has_source_receiver(graph, 2, registries)

    php = PhpRegistry()
    php.source_members.add("request.args")
    php._member_scope["request.args"] = {"controller"}
    graph.vs[2]["language"] = "php"
    graph.vs[2]["name"] = "request.args.get"
    assert not _has_source_receiver(graph, 2, {"php": php})
    graph.vs[2]["file_path"] = "app/Controller/Main.php"
    assert _has_source_receiver(graph, 2, {"php": php})


def test_php_receiver_cache_is_owned_by_live_graph(monkeypatch):
    # 强制复用缓存键，避免测试依赖 CPython 的内存分配顺序。
    monkeypatch.setattr(knowledge_bridge, "id", lambda graph: 12345, raising=False)

    def receiver(class_name, source):
        graph = ig.Graph(n=3, edges=[(source, 0)], directed=True)
        graph.vs["name"] = ["reader", "", ""]
        graph.vs["type"] = ["", "new", "new"]
        graph.vs["label"] = ["identifier", "operator", "operator"]
        graph.vs[source]["name"] = class_name
        graph.es["label"] = ["dfg"]
        return graph

    first = receiver("ZipArchive", 1)
    second = receiver("LocalReader", 2)
    for graph, expected in [(first, "ZipArchive"), (second, "LocalReader")]:
        incoming = knowledge_bridge._get_enrich_adjacency(graph)[2]
        assert knowledge_bridge._new_expr_receiver_class(graph, 0, incoming) == expected
    ref = weakref.ref(second)
    del graph, second
    gc.collect()
    assert ref() is None


@pytest.mark.parametrize("owner,parent,expected", [
    ("RemoteKernelManager", "BaseManager", True),
    ("RemoteProcessProxy", "BaseProxy", True),
    ("ChildManager", "RemoteKernelManager", True),
    ("OtherManager", "BaseManager", False),
])
def test_kernel_entry_declaring_class(owner, parent, expected):
    graph = ig.Graph(n=4, edges=[(0, 1), (0, 2), (2, 3)], directed=True)
    graph.vs["name"] = [owner, parent, "_launch_kernel", "kwargs"]
    graph.vs["label"] = ["class", "class", "function", "parameter"]
    graph.es["label"] = ["crg", "own", "own"]
    graph.es["type"] = ["extends", "", ""]
    analyzer = GraphAnalyzer(graph, language="python")
    result = analyzer._is_jupyter_kernel_env_param(3)
    assert result == (f"{owner}._launch_kernel" if expected else None)
