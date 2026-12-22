"""站内相对地址的查询值变化与最终回执。"""
import os

import django

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Kunlun_M.settings_ci")
django.setup()


def test_local_query_receipt(tmp_path, monkeypatch):
    from core import scanner
    from core.graph import graph_pipeline
    from core.graph.graph_analyzer import GraphAnalyzer

    sample = tmp_path / "links.php"
    sample.write_text("""<?php
$label = $_GET['label'];
$category = $_GET['category'];
header("Location: report.php?label={$label}");
header('Location: report.php?label=' . $label);
header('location: /reports/today?name=' . $label);
header('Location: /products?category=' . $category . '&page=1');
header("Location: /products?category={$category}&name={$label}");
header('Location: ' . $label);
header('Location: /' . $category . '?page=1');
header('Location: //example.invalid/?name=' . $label);
header('Location: /products?category=' . $category . '&name=' . $label);
header('Location: report.php?label=' . $label . '&page=1'); header('Location: ' . $category);
""", encoding="utf-8")
    files = [(".php", {"list": [str(sample)], "count": 1})]
    graph = graph_pipeline.build_ast_graph(files=files, language=["php"])
    analyzer = GraphAnalyzer(graph, language="php")
    calls = graph.vs.select(type_eq="call", name_eq="header")
    assert not any(analyzer._fixed_host_location_guard(v.index) for v in calls)
    assert sorted(v["lineno"] for v in calls if analyzer._fixed_host_location_guard(
        v.index, allow_relative=True)) == [4, 5, 6, 7, 8, 12, 13]

    # 复用上面的真实图，隔离存储，检查同一行独立调用仍有回执。
    receipts = []
    monkeypatch.setattr(graph_pipeline, "build_ast_graph", lambda **kwargs: graph)
    monkeypatch.setattr(scanner, "check_update_or_new_scanresult", lambda **kwargs: None)
    monkeypatch.setattr(scanner.Running, "data", lambda self, data: receipts.append(data))
    assert scanner.scan(str(tmp_path), s_sid="links", language=["php"], files=files,
                        no_cache=True, is_unconfirm=True)
    assert receipts[-1]["code"] == 1001
    rows = receipts[-1]["result"]["vulnerabilities"]
    assert sorted((int(r["line_number"]), str(r["id"])) for r in rows) == [
        (9, "1013"), (10, "1013"), (11, "1013"), (13, "1013")]
    assert "category" in next(r["analysis"] for r in rows if int(r["line_number"]) == 13)
