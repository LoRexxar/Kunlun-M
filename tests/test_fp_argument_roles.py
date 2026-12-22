"""无害参数角色夹具与历史记录身份回归。"""
import os

import django

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Kunlun_M.settings_ci")
django.setup()

from core.scanner import _template_arg_index
from rules.java.CVI_6073 import CVI_6073
from rules.php.CVI_1010 import CVI_1010
from tools.fp_rootcause import dedupe_key


def test_identity():
    def key(project=1, rule="1", loc="a/view:1", code="show", row=1):
        return dedupe_key(rule, loc, project, code, row)

    assert key() == key(row=2)
    assert len({key(), key(project=2), key(rule="2"), key(loc="b/view:1"),
                key(loc="a/view:2"), key(code="print")}) == 6
    assert key(code="") != key(code="", row=2)
    assert key(loc="view") != key(loc="view", row=2)


def test_template_positions():
    macro = "macroscreenrenderer.executemacro"
    assert _template_arg_index("java", 6073, macro, 3) == 1
    assert _template_arg_index("java", 6073, macro, 2) == 1
    assert _template_arg_index("java", 6073, "freemarkerworker.rendertemplate", 3) == 0
    assert _template_arg_index("java", 6073, "flexiblestringexpander.expandstring", 2) == 0
    assert _template_arg_index("java", 6073, "groovyutil.eval", 2) == 0
    assert _template_arg_index("java", 6073, "executemacro", 3) is None
    assert _template_arg_index("java", 6073, macro, 4) is None
    assert _template_arg_index("java", 6004, macro, 3) is None
    rule = CVI_6073()
    writer = {"template_index": 1, "label": "const"}
    assert rule.main("", [writer, {"label": "identifier"}]) is None
    assert rule.main("", [writer, {"label": "const"}, {"label": "identifier"}]) is False


def test_authentication_call():
    rule = CVI_1010()

    def check(name, kind):
        return rule.main("", [{"sink_name": name, "sink_type": kind}, {}, {}])

    assert check("ldap_bind", "call") is False
    assert check("ldap_bind", "method_call") is None
    assert check("ldap_bind", "static_call") is None
    assert check("ldap_search", "call") is None
    assert rule.main("ldap_bind", []) is None

def test_presence_dispatch():
    from core.scanner import _match_rules_for_sink, _get_rule_sink_names, _presence_allowed
    from rules.python.CVI_7004 import CVI_7004
    from rules.typescript.CVI_9703 import CVI_9703

    url, files = CVI_7004(), CVI_9703()
    assert not _match_rules_for_sink("request_token", [url], _get_rule_sink_names)
    for rule, name, allowed in [
        (url, "httpx.AsyncClient.get", False), (url, "aiohttp.ClientSession", False),
        (url, "httpx.Client", False), (url, "requests.get", True),
        (url, "client.fetch_token", True), (files, "readFile", False),
        (files, "copyBinaryFile", True),
    ]:
        assert _match_rules_for_sink(name, [rule], _get_rule_sink_names) == [rule]
        assert _presence_allowed(rule, name) is allowed


def test_path_argument_roles():
    from rules.python.CVI_7005 import CVI_7005

    rule = CVI_7005()
    arg = dict(sink_name="Path.replace", sink_type="method_call", label="identifier")
    assert rule.main("", [dict(arg, keyword="tzinfo")]) is False
    assert rule.main("", [dict(arg, keyword="target")]) is None
    assert rule.main("", [dict(arg, keyword="")]) is None
    assert rule.main("", [dict(arg, sink_name="other.replace", keyword="tzinfo")]) is None
    fixed = dict(name="'report'", sink_name="open", sink_type="call", label="const", type="string")
    variable = dict(label="identifier", arg_index="1")
    assert rule.main("", [dict(fixed, arg_index="0"), variable]) is False
    assert rule.main("", [dict(fixed, name="f'...'", arg_index="0"), variable]) is None
    assert rule.main("", [dict(fixed, keyword="mode"), dict(variable, keyword="file")]) is None


def test_path_receiver_requires_literal_segments(tmp_path):
    from core.graph.graph_pipeline import build_ast_graph
    from core.scanner import _fixed_path_receiver

    sample = tmp_path / "example.py"
    sample.write_text(
        "from pathlib import Path\n"
        "Path('reports', 'today').write_text(label)\n"
        "Path('reports', name).write_text(label)\n"
        "Path(f'{name}').write_text(label)\n"
        "output.write_text(label)\n"
    )
    graph = build_ast_graph(files=[(".py", {"list": [str(sample)]})], language=["python"])
    calls = graph.vs.select(type_eq="method_call", name_eq="write_text")
    assert {v["lineno"]: _fixed_path_receiver(graph, v.index) for v in calls} == {
        2: True, 3: False, 4: False, 5: False,
    }


def test_relative_redirect_needs_a_complete_local_path():
    from core.graph.graph_analyzer import GraphAnalyzer

    check = GraphAnalyzer._relative_location_query_prefix
    assert check("'Location: report.php?label='")
    assert check("'location: /reports/today?name='")
    assert not check("'Location: '")
    assert not check("'Location: /'")
    assert not check("'Location: //example.invalid/?name='")
    assert not check("'Location: $target?name='")
    assert not check("'Location: reports'")
    assert not check("'Subject: report.php?label='")


def test_print_r_does_not_decide_sibling_output():
    from rules.php.CVI_1000 import CVI_1000

    rule = CVI_1000()
    line = "print_r($label, true); echo $other;"
    arg = {"sink_name": "print_r", "sink_type": "call"}
    assert rule.main(line, [arg, {"name": "true"}]) is False
    assert rule.main(line, [{"sink_name": "echo"}]) is None
    assert rule.main(line, [dict(arg, sink_name="printf"), {"name": "1"}]) is None
    assert rule.main(line, [dict(arg, sink_type="method_call"), {"name": "1"}]) is None
    assert rule.main(line) is None


def test_macro_context_does_not_decide_template():
    rule = CVI_6073()
    line = "executeMacro(out, text, label.expandString(ctx));"
    for name in ("executeMacro", "this.executeMacro", "MacroScreenRenderer.executeMacro"):
        writer = {"sink_name": name, "label": "const"}
        assert rule.main(line, [writer, {"label": "identifier"}, {}]) is None
        assert rule.main(line, [dict(writer, template_index=1), {"label": "identifier"}, {}]) is None
    assert rule.main("label.expandString(ctx)", [{"sink_name": "label.expandString"}]) is False


def test_shadowed_path_stays_unknown(tmp_path):
    from core.graph.graph_pipeline import build_ast_graph
    from core.scanner import _fixed_path_receiver

    sample = tmp_path / "shadow.py"
    sample.write_text("from pathlib import Path\ndef show(Path, value):\n"
                      "    Path('report').write_text(value)\n")
    graph = build_ast_graph(files=[(".py", {"list": [str(sample)]})], language=["python"])
    call = graph.vs.select(type_eq="method_call", name_eq="write_text")[0]
    assert not _fixed_path_receiver(graph, call.index)


def test_receiver_transform_keeps_dynamic_sources(tmp_path):
    from core.graph.graph_pipeline import build_ast_graph
    from core.graph.knowledge_bridge import _enrich_from_source_registry
    from core.core_engine.python.source_discovery import SourceRegistry

    sample = tmp_path / "labels.py"
    sample.write_text("'label'.strip()\nvalue.strip()\nf'{value}'.strip()\n"
                      "'label'.strip(chars)\ndef strip():\n    return value\n")
    graph = build_ast_graph(files=[(".py", {"list": [str(sample)]})], language=["python"])
    registry = SourceRegistry()
    registry.user_source_functions["strip"] = object()
    calls = graph.vs.select(type_eq="method_call", name_eq="strip")
    assert {v["lineno"]: _enrich_from_source_registry(graph, v.index, "strip", registry)
            for v in calls} == {1: False, 2: True, 3: True, 4: True}
    assert not graph.es.select(_source=calls[0].index, label="use")
    assert graph.es.select(_source=calls[1].index, label="use")


def test_adjacent_path_binding_and_conditional_assignment(tmp_path):
    from core.graph.graph_pipeline import build_ast_graph
    from core.scanner import _fixed_path_receiver

    sample = tmp_path / "assigned.py"
    sample.write_text("from pathlib import Path\n"
                      "def report(label):\n"
                      "    target = Path('report')\n"
                      "    target.write_text(label)\n"
                      "    target = Path(label)\n"
                      "    target.write_text('label')\n"
                      "    if label:\n"
                      "        target = Path('report')\n"
                      "    target.write_text(label)\n")
    graph = build_ast_graph(files=[(".py", {"list": [str(sample)]})], language=["python"])
    calls = graph.vs.select(type_eq="method_call", name_eq="write_text")
    assert {v["lineno"]: _fixed_path_receiver(graph, v.index) for v in calls} == {
        4: True, 6: False, 9: False,
    }


def test_method_selectors_are_not_local_variables(tmp_path):
    from core.graph.graph_pipeline import build_ast_graph

    sample = tmp_path / "names.py"
    sample.write_text("def show(label, first, second):\n"
                      "    render = label\n"
                      "    first.render(label)\n"
                      "    second.render(render)\n")
    graph = build_ast_graph(files=[(".py", {"list": [str(sample)]})], language=["python"])
    props = graph.vs.select(type_eq="property", name_eq="render")
    local = graph.vs.select(type_eq="variable", name_eq="render")
    assert len(props) == len(local) == 2
    assert not graph.es.select(_source=props[0].index, _target=props[1].index, label="dfg")
    assert not graph.es.select(_source=local[0].index, _target=props[0].index, label="dfg")
    assert graph.es.select(_source=local[0].index, _target=local[1].index, label="dfg")


def test_binding_is_independent_of_query_text():
    from rules.python.CVI_7002 import CVI_7002

    rule = CVI_7002()
    sql = dict(sink_name="cursor.execute", sink_type="method_call", arg_index="0",
               label="const", type="string", name="'SELECT ?'")
    param = dict(name="params", arg_index="1")
    assert rule.main("", [sql, param]) is False
    assert rule.main("", [dict(sql, label="identifier", fixed_query_literal=True), param]) is False
    assert rule.main("", [dict(sql, label="identifier"), dict(param, name="rows")]) is None
    assert rule.main("", [dict(sql, name="f'...'"), param]) is None
    assert rule.main("", [sql, sql, param]) is None
    assert rule.main("", [dict(sql, sink_name="other.execute"), param]) is None
    assert rule.main("", [sql, dict(param, keyword="options")]) is None
    assert rule.main("db.aql.execute(query, values)", [sql, param]) is None


def test_query_literal_does_not_cross_loop_rebinding(tmp_path):
    from core.graph.graph_pipeline import build_ast_graph
    from core.scanner import _adjacent_python_rhs

    sample = tmp_path / "loop.py"
    sample.write_text("def grouped(cursor, labels):\n"
                      "    query = 'SELECT ?'\n"
                      "    for label in labels:\n"
                      "        cursor.execute(query, [label])\n"
                      "def changed(cursor, labels):\n"
                      "    query = 'SELECT ?'\n"
                      "    for label in labels:\n"
                      "        cursor.execute(query, [label])\n"
                      "        query = label\n")
    graph = build_ast_graph(files=[(".py", {"list": [str(sample)]})], language=["python"])
    calls = graph.vs.select(type_eq="method_call", name_eq="execute")
    found = {}
    for call in calls:
        arg = next(graph.vs[e.target] for e in graph.es.select(_source=call.index, label="ast")
                   if e["role"] == "arg" and graph.vs[e.target]["name"] == "query")
        found[call["lineno"]] = _adjacent_python_rhs(graph, call.index, arg, allow_loop=True) is not None
    assert found == {4: True, 8: False}


def test_path_join_requires_fixed_root_and_each_segment(tmp_path):
    from core.graph.graph_pipeline import build_ast_graph
    from core.scanner import _fixed_path_receiver

    sample = tmp_path / "joined.py"
    sample.write_text("from pathlib import Path\n"
                      "def report(label, other):\n"
                      "    folder = Path('reports')\n"
                      "    output = folder / 'daily' / 'report.txt'\n"
                      "    output.write_text(label)\n"
                      "    (Path('reports') / 'file').write_text(label)\n"
                      "    (Path(label) / 'file').write_text(label)\n"
                      "    (Path('reports') / f'{label}').write_text(label)\n"
                      "    (other / 'file').write_text(label)\n"
                      "    output = Path('reports') / 'file'\n"
                      "    if label:\n"
                      "        output = Path(label)\n"
                      "    output.write_text(label)\n")
    graph = build_ast_graph(files=[(".py", {"list": [str(sample)]})], language=["python"])
    calls = graph.vs.select(type_eq="method_call", name_eq="write_text")
    assert {v["lineno"]: _fixed_path_receiver(graph, v.index) for v in calls} == {
        5: True, 6: True, 7: False, 8: False, 9: False, 13: False,
    }


def test_php_argument_guards_stay_scoped(tmp_path):
    from core.graph.graph_pipeline import build_ast_graph
    from core.graph.graph_analyzer import GraphAnalyzer
    from core.scanner import _match_sink_arg_index, _PATH_SINK_INDEX

    sample = tmp_path / "labels.php"
    sample.write_text('<?php\n'
                      'header("Location: report.php?label={$label}");\n'
                      'header("Location: " . $label);\n'
                      'fwrite($channels[0], $label);\n')
    graph = build_ast_graph(files=[(".php", {"list": [str(sample)]})], language=["php"])
    analyzer = GraphAnalyzer(graph, language="php")
    calls = graph.vs.select(type_eq="call", name_eq="header")
    assert {v["lineno"]: [analyzer._fixed_host_location_guard(v.index, allow_relative=k)
                          for k in (False, True)] for v in calls} == {
        2: [False, True], 3: [False, False],
    }
    write = graph.vs.select(type_eq="call", name_eq="fwrite")[0]
    args = [e.target for e in graph.es.select(_source=write.index, label="ast") if e["role"] == "arg"]
    assert len(args) == 2 and _match_sink_arg_index(_PATH_SINK_INDEX, "fwrite") == 0
    assert not analyzer._php_exec_target_in_subtree(args[0])
    assert not analyzer._php_write_handle_daemon_config(args[0])


def test_joinpath_preserves_dynamic_segments_and_unknown_receivers(tmp_path):
    from core.graph.graph_pipeline import build_ast_graph
    from core.scanner import _fixed_path_receiver

    sample = tmp_path / "segments.py"
    sample.write_text("from pathlib import Path\n"
                      "def save(label, other):\n"
                      "    Path('a').joinpath('b', 'c').write_text(label)\n"
                      "    Path(label).joinpath('b').write_text(label)\n"
                      "    Path('a').joinpath(label).write_text(label)\n"
                      "    Path('a').joinpath('b', label).write_text(label)\n"
                      "    other.joinpath('b').write_text(label)\n"
                      "    Path('a').joinpath(*label).write_text(label)\n"
                      "    Path('a').joinpath('b').joinpath('c').write_bytes(label)\n"
                      "    Path('a').joinpath('b').joinpath(label).write_bytes(label)\n"
                      "    Path('a', *label).write_text(label)\n"
                      "    Path('a').joinpath(f'{label}').write_bytes(label)\n")
    graph = build_ast_graph(files=[(".py", {"list": [str(sample)]})], language=["python"])
    calls = graph.vs.select(type_eq="method_call", name_in=["write_text", "write_bytes"])
    actual = {v["lineno"]: _fixed_path_receiver(graph, v.index) for v in calls}
    assert actual == {n: n in (3, 9) for n in range(3, 13)}


def test_curl_payload_option_requires_exact_ast_and_rule(tmp_path):
    from core.graph.graph_pipeline import build_ast_graph
    from core.scanner import _curl_payload_option

    sample = tmp_path / "options.php"
    sample.write_text("<?php\n"
                      "curl_setopt($h, CURLOPT_POSTFIELDS, $label);\n"
                      "curl_setopt($h, CURLOPT_USERPWD, $label);\n"
                      "curl_setopt($h, CURLOPT_PROXYUSERPWD, $label);\n"
                      "curl_setopt($h, CURLOPT_COOKIE, $label);\n"
                      "curl_setopt($h, CURLOPT_URL, $label);\n"
                      "curl_setopt($h, $option, $label);\n"
                      "curl_setopt($h, CURLOPT_PROXY, $label);\n"
                      "curl_setopt($h, $flag ? CURLOPT_POSTFIELDS : CURLOPT_URL, $label);\n"
                      "curl_setopt($h, 'CURLOPT_POSTFIELDS', $label);\n"
                      "$client->curl_setopt($h, CURLOPT_POSTFIELDS, $label);\n")
    graph = build_ast_graph(files=[(".php", {"list": [str(sample)]})], language=["php"])
    checked = {}
    for call in graph.vs.select(name_eq="curl_setopt"):
        if call["type"] not in ("call", "method_call"):
            continue
        args = [e.target for e in graph.es.select(_source=call.index, label="ast") if e["role"] == "arg"]
        checked[call["lineno"]] = _curl_payload_option(graph, call.index, args, 1001)
        assert not _curl_payload_option(graph, call.index, args, None)
        assert not _curl_payload_option(graph, call.index, args, 1017)
        assert not _curl_payload_option(graph, call.index, args[::-1], 1001)
    assert checked == {n: 2 <= n <= 5 for n in range(2, 12)}


def test_php_numeric_output_only_proves_the_whole_expression(tmp_path):
    from core.graph.graph_analyzer import GraphAnalyzer
    from core.graph.graph_pipeline import build_ast_graph

    sample = tmp_path / "numbers.php"
    sample.write_text("<?php\n"
                      "echo 1000 * $value;\n"
                      "print 1000 * ($delay + $value);\n"
                      "echo $key + 1;\n"
                      "echo $a + $b;\n"
                      "echo 1000 * $value, $other;\n"
                      "echo 1000 * $value . $other;\n"
                      "echo $value ?? 1;\n"
                      "echo $value . 1;\n"
                      "echo $value * $factor;\n"
                      "echo 1000 * $value; echo $other;\n")
    graph = build_ast_graph(files=[(".php", {"list": [str(sample)]})], language=["php"])
    analyzer = GraphAnalyzer(graph, language="php")
    calls = graph.vs.select(type_eq="call", name_in=["echo", "print"])
    found = [(v["lineno"], analyzer._php_numeric_output(v.index)) for v in calls]
    assert found == [(n, n <= 4) for n in range(2, 11)] + [(11, True), (11, False)]


def test_php_numeric_output_integer_choices(tmp_path, monkeypatch):
    """分别核对整数与文案证明，拼接、并列和同一行其他输出不能借用证明。"""
    from core import scanner
    from core.graph import graph_pipeline
    from core.graph.graph_analyzer import GraphAnalyzer

    sample = tmp_path / "counts.php"
    sample.write_text("""<?php
echo 'Stock ' . ($_GET['qty'] ? 12 : 18);
print 'Page ' . ($_GET['page'] ? 0 : 1);
echo 'Temp ' . ($_GET['qty'] ? -1 : 0);
echo 'Units ' . ($_GET['qty'] ? (int)$_GET['qty'] : 18);
echo 'Stock ' . ($_GET['qty'] ? 15 : 25) . ' / ' . ($_GET['page'] ? 1 : 2);
echo 'Page ' . ($_GET['page'] ? (int)$_GET['page'] + 1 : 1);
print 'Page ' . ($_GET['page'] ? 1 : 1 - (int)$_GET['page']);
echo 'Stock ' . ($_GET['qty'] ? 2 * (int)$_GET['qty'] : 0);
echo 'Stock ' . ($_GET['qty'] ?: 18);
echo 'Stock ' . ($_GET['qty'] ? $_GET['label'] : 18);
echo 'Stock ' . ($_GET['qty'] ? 12 : $_GET['label']);
echo $_GET['label'] . ($_GET['qty'] ? 12 : 18);
echo 'Stock ' . ($_GET['qty'] ? 12 : 18), $_GET['label'];
echo 'Stock ' . ($_GET['qty'] ? 12 : 18) . $_GET['label'];
echo 'Stock ' . ($_GET['qty'] ? caption($_GET['label']) : 18);
echo 'Stock ' . ($_GET['qty'] ? $box->value : 18);
echo 'Stock ' . ($_GET['qty'] ? $_GET['first'] + $_GET['second'] : 18);
echo $_GET['label'];
echo 'Page ' . ($_GET['page'] + 1);
echo 'Page ' . ($_GET['page'] ? 1 + $_GET['page'] : 0);
echo 'Page ' . ($_GET['page'] ? (int)$_GET['page'] + 1 : $_GET['label']);
echo 'Page ' . ($_GET['page'] ? (int)$_GET['page'] + 1 : 1) . $_GET['label'];
echo 'State ' . ($_GET['qty'] ? 'in' : 'out');
print 'Unit ' . (($_GET['qty'] ? 'kg' : '')) . '.';
echo 'Count ' . ($_GET['qty'] ? 0 : 'none');
echo 'Page ' . ($_GET['page'] ? (int)$_GET['page'] : 'last');
echo 'Stock ' . ($_GET['qty'] ? ($_GET['page'] ? 'few' : 'many') : 'empty');
echo 'State ' . ($_GET['qty'] ?: 'out');
echo 'State ' . ($_GET['qty'] ? $_GET['label'] : 'out');
echo 'State ' . ($_GET['qty'] ? 'in' : caption('out'));
echo 'State ' . ($_GET['qty'] ? $box->value : 'out');
echo 'State ' . ($_GET['qty'] ? "Item {$_GET['label']}" : 'out');
echo 'State ' . ($_GET['qty'] ? 'in' : 'out') . $_GET['label'];
echo 'State ' . ($_GET['qty'] ? 'in' : 'out'), $_GET['label'];
echo 'State ' . ($_GET['qty'] ? 'in' : 'out'); print $_GET['label'];
print $_GET['label']; echo 'State ' . ($_GET['qty'] ? 'in' : 'out');
echo 'Item ' . ($_GET['qty'] ? $_GET['label'] : $_GET['page']); print $_GET['page'];
echo 'Item ' . ($_GET['qty'] ? 'empty' : $_GET['qty']);
echo 'Item ' . ($_GET['qty'] ? $_GET[$_GET['label']] : 'empty');
echo 'Item ' . ($_GET['qty'] ? $_GET['unconfirmed'] : 'empty');
""", encoding="utf-8")
    files = [(".php", {"list": [str(sample)], "count": 1})]
    graph = graph_pipeline.build_ast_graph(files=files, language=["php"])
    analyzer = GraphAnalyzer(graph, language="php")
    calls = graph.vs.select(type_eq="call", name_in=["echo", "print"])
    assert [v["lineno"] for v in calls if analyzer._php_numeric_output(v.index)] == list(range(2, 10))
    assert [v["lineno"] for v in calls if analyzer._php_proven_output(v.index)] == (
        list(range(2, 10)) + list(range(24, 29)) + [36, 37])

    # 使用同一份真实语法图，隔离图索引和结果存储，核对最终回执。
    receipts = []
    monkeypatch.setattr(graph_pipeline, "build_ast_graph", lambda **kwargs: graph)
    monkeypatch.setattr(scanner, "check_update_or_new_scanresult", lambda **kwargs: None)
    monkeypatch.setattr(scanner.Running, "data", lambda self, data: receipts.append(data))
    assert scanner.scan(str(tmp_path), s_sid="counts", language=["php"], files=files,
                        special_rules=["CVI_1000.py", "CVI_10002.py"], no_cache=True)
    assert receipts[-1]["code"] == 1001
    rows = receipts[-1]["result"]["vulnerabilities"]
    assert sorted(int(r["line_number"]) for r in rows) == list(range(10, 24)) + list(range(29, 38)) + [38, 38, 39, 40, 41]
    assert [r["code_content"] for r in rows if 36 <= int(r["line_number"]) <= 37] == ["print", "print"]

    # 回执说明区分条件和显示值，保留原分支节点及同一行的独立输出。
    by_call = {(int(r["line_number"]), r["code_content"]): r for r in rows}
    detail = {line: r["analysis"] for (line, call), r in by_call.items() if call == "echo"}
    assert "真分支显示 $_GET 的 qty 项" in detail[29]
    assert detail[30] == "选择条件为 $_GET 的 qty 项，真分支显示 $_GET 的 label 项，假分支显示 固定值"
    assert by_call[30, "echo"]["chain"][-1][:2] == ("branch", "$_GET[qty]")
    assert all("来源未知" in detail[n] for n in (31, 32, 33, 40))
    assert "真分支显示 $_GET 的 label 项，假分支显示 $_GET 的 page 项" in detail[38]
    assert "选择条件" not in by_call[38, "print"]["analysis"]
    assert "假分支显示 $_GET 的 qty 项" in detail[39]
    assert "unconfirmed" in detail[41] and by_call[41, "echo"]["is_unconfirm"] is False


def test_php_boolean_and_formatted_display(tmp_path, monkeypatch):
    """按整条语句验证商品文案、布尔显示及混合输出的最终回执。"""
    from core import scanner
    from core.graph import graph_pipeline
    from core.graph.graph_analyzer import GraphAnalyzer

    sample = tmp_path / "items.php"
    sample.write_text(r"""<?php
echo 'Item ' . ($_GET['qty'] ? ($_GET['gift'] ? 'gift' : 'box') : 'none') . '.';
echo (bool)$_GET['gift'];
print 'Gift ' . (boolean)$_GET['gift'] . '.';
echo !$_GET['gift'];
echo 'Open ' . (!$_GET['gift']) . '.';
echo $_GET['qty'] ? (bool)$_GET['gift'] : 'empty';
echo sprintf('%s', $_GET['qty'] ? ($_GET['gift'] ? 'gift' : 'box') : 'none');
echo sprintf('%d %s', $_GET['qty'], 'unit ' . ($_GET['gift'] ? 'kg' : 'lb') . '.');
echo sprintf('%s', (bool)$_GET['gift']);
echo sprintf('%d %s', $_GET['qty'], !$_GET['gift']);
echo sprintf('%s', $_GET['gift'] ? 2 : 1);
echo sprintf('%s', $_GET['gift'] ?: 'box');
echo sprintf('%s', $_GET['qty'] ? ($_GET['gift'] ? $_GET['name'] : 'box') : 'none');
echo 'Gift ' . (bool)$_GET['gift'] . $_GET['name'];
echo (bool)$_GET['gift'], $_GET['name'];
echo !$_GET['gift']; print $_GET['name'];
echo sprintf('%s', "Item {$_GET['name']}" . ($_GET['gift'] ? 'kg' : 'lb'));
echo sprintf('%s', caption($_GET['gift']));
echo sprintf('%d %s %s', $_GET['qty'], !$_GET['gift'], $_GET['name']);
echo sprintf($_GET['fmt'], !$_GET['gift']);
echo sprintf('%s', 'Bob\'s ' . ($_GET['gift'] ? "kg" : "lb"));
echo sprintf('%s', ($_GET['gift'] ? 'kg' : 'lb') . $_GET['name']);
echo sprintf('%s', $_GET['gift'] ? 'kg' : caption('lb'));
echo sprintf('%s', $_GET['gift'] ? 'kg' : 'lb');
echo $_GET['gift'] === 'yes';
echo 'Gift ' . ($_GET['gift'] === 'yes');
echo sprintf('%d %s', $_GET['qty'], $_GET['gift'] === 'yes');
echo sprintf('%d %s', $_GET['qty'], $_GET['gift'] ? ($_GET['qty'] ? 'kg' : 'lb') : 'none');
echo sprintf('%d %s', $_GET['qty'], !$_GET['gift']) . $_GET['name'];
echo !$_GET['gift'] . $_GET['name'];
echo !$_GET['gift'], $_GET['name'];
echo $_GET['gift'] === 'yes' ? $_GET['name'] : 'none';
echo 'Item ' . ($_GET['gift'] ?: 'none');
echo "Gift \"yes\" " . (!$_GET['gift']) . " {$_GET['name']}";
echo $catalog->sprintf('%d %s', $_GET['qty'], !$_GET['gift']);
echo sprintf('%s', !$_GET['gift']);
echo $_GET['qty'] ? !$_GET['gift'] : 'none';
echo sprintf('%d %s', $_GET['qty'], 'Bob\'s ' . ($_GET['gift'] ? 'kg' : 'lb'));
echo sprintf('%d %s', $_GET['qty'], (bool)$_GET['gift']);
""", encoding="utf-8")
    files = [(".php", {"list": [str(sample)], "count": 1})]
    graph = graph_pipeline.build_ast_graph(files=files, language=["php"])
    analyzer = GraphAnalyzer(graph, language="php")
    calls = graph.vs.select(type_eq="call", name_in=["echo", "print"])
    assert [(v["lineno"], v["name"]) for v in calls if analyzer._php_proven_output(v.index)] == [
        (line, "print" if line == 4 else "echo")
        for line in [*range(2, 13), 17, 22, *range(25, 30), *range(37, 41)]
    ]

    receipts = []
    monkeypatch.setattr(graph_pipeline, "build_ast_graph", lambda **kwargs: graph)
    monkeypatch.setattr(scanner, "check_update_or_new_scanresult", lambda **kwargs: None)
    monkeypatch.setattr(scanner.Running, "data", lambda self, data: receipts.append(data))
    assert scanner.scan(str(tmp_path), s_sid="items", language=["php"], files=files,
                        special_rules=["CVI_1000.py", "CVI_10002.py"], no_cache=True)
    assert receipts[-1]["code"] == 1001
    rows = receipts[-1]["result"]["vulnerabilities"]
    assert sorted((int(r["line_number"]), r["code_content"]) for r in rows) == [
        (line, "print" if line == 17 else "echo")
        for line in [13, 14, 17, 18, 19, 20, 21, 24, *range(30, 37)]
    ]


def test_php_display_keeps_short_choices_and_custom_calls(tmp_path):
    from core.graph.graph_analyzer import GraphAnalyzer
    from core.graph.graph_pipeline import build_ast_graph

    sample = tmp_path / "options.php"
    sample.write_text(r"""<?php
echo (!$gift) ?: 'none';
echo sprintf('%s', (!$gift) ?: 'none');
echo sprintf('%s', $gift ? "unit $name" : 'none');
echo sprintf('%s', $gift ? 'kg' : 'lb') . $name;
echo sprintf('%s', !$gift, $name);
echo Catalog::sprintf('%s', !$gift);
echo sprintf('%s', $gift ? 'kg' : render($name));
""", encoding="utf-8")
    custom = tmp_path / "custom.php"
    custom.write_text("<?php namespace Catalog; echo sprintf('%s', !$gift);", encoding="utf-8")
    graph = build_ast_graph(files=[(".php", {"list": [str(sample), str(custom)]})], language=["php"])
    analyzer = GraphAnalyzer(graph, language="php")
    calls = graph.vs.select(type_eq="call", name_eq="echo")
    assert len(calls) == 8
    assert not any(analyzer._php_proven_output(v.index) for v in calls)


def test_php_format_requires_complete_integer_conversions(tmp_path):
    from core.graph.graph_analyzer import GraphAnalyzer
    from core.graph.graph_pipeline import build_ast_graph

    sample = tmp_path / "formats.php"
    sample.write_text("<?php\n"
                      "echo sprintf('%03d', $label);\n"
                      "echo sprintf('%% %1$d', $label);\n"
                      "echo sprintf('%1$s', $label);\n"
                      "echo sprintf('%8.3s', $label);\n"
                      "echo sprintf('%d' . $format, $label);\n"
                      "echo sprintf('%c', $label);\n"
                      "echo sprintf('%d %s', $label, $other);\n"
                      "echo sprintf(translate('%d'), $label);\n"
                      "echo sprintf($format, $label);\n")
    graph = build_ast_graph(files=[(".php", {"list": [str(sample)]})], language=["php"])
    analyzer = GraphAnalyzer(graph, language="php")
    calls = graph.vs.select(type_eq="call", name_eq="sprintf")
    found = {v["lineno"]: analyzer._format_string_arg0(v.index) for v in calls}
    assert found == {2: "%03d", 3: "%% %1$d", **{n: None for n in range(4, 11)}}


def test_sqlalchemy_bound_text_requires_a_complete_literal_and_mapping(tmp_path):
    from core.graph.graph_pipeline import build_ast_graph

    sample = tmp_path / "records.py"
    sample.write_text(
        'import sqlalchemy as dbapi\n'
        'conn.execute(dbapi.text("SELECT :label"), {"label": value})\n'
        'conn.execute(dbapi.text("SELECT :label, :n"), {"n": n, "label": value})\n'
        'conn.execute(dbapi.text(query), {"label": value})\n'
        'conn.execute(dbapi.text(f"SELECT {column}"), {"label": value})\n'
        'conn.execute(dbapi.text("SELECT " + column), {"label": value})\n'
        'conn.execute(other.text("SELECT :label"), {"label": value})\n'
        'conn.execute(dbapi.text("SELECT :labels"), {"label": value})\n'
        'conn.execute(dbapi.text("SELECT :label"), {**values})\n'
        'conn.execute(dbapi.text("SELECT :label"), {"label": value}, extra=value)\n'
        'conn.execute(dbapi.text("SELECT :label", value), {"label": value})\n'
    )
    graph = build_ast_graph(files=[(".py", {"list": [str(sample)]})], language=["python"])
    calls = graph.vs.select(type_eq="method_call", name_eq="execute")
    assert [v["lineno"] for v in calls if v["bound_text_literal"] == "fixed"] == [2, 3]


def test_sqlalchemy_text_does_not_assume_an_unbound_or_shadowed_import():
    import ast
    from core.graph.normalizers.python.normalizer import _bound_text_calls

    call = 'conn.execute(sa.text("SELECT :label"), {"label": value})'
    for prefix in ("", "import other as sa\n", "import sqlalchemy as sa\nsa = other\n",
                   "import sqlalchemy as sa\ndef rows(sa):\n    ",
                   "import sqlalchemy as sa\nsa.text = other\n",
                   "import sqlalchemy as sa\nfrom other import *\n"):
        assert not _bound_text_calls(ast.parse(prefix + call))


def test_fixed_format_fragments_require_a_unique_literal_template():
    import ast
    from core.graph.normalizers.python.normalizer import _fixed_format_calls

    sample = ast.parse("""
def show(cursor, value):
    query = 'SELECT value {suffix}'
    if value:
        cursor.execute(query.format(suffix='WHERE id=%s'), [value])
    cursor.execute(query.format(suffix=value), [value])
    cursor.execute(query.format(**values), [value])
    cursor.execute(query.format(suffix=''), [value], extra=value)
def changed(cursor, value):
    query = 'SELECT value {suffix}'
    if value:
        query = value
    cursor.execute(query.format(suffix='WHERE id=%s'), [value])
def conditional(cursor, value):
    if value:
        query = 'SELECT value {suffix}'
    cursor.execute(query.format(suffix='WHERE id=%s'), [value])
""")
    assert [n.lineno for n in _fixed_format_calls(sample)] == [5]


def test_local_query_helper_must_have_only_fixed_callers_and_fragments():
    import ast
    from core.graph.normalizers.python.normalizer import _fixed_format_calls

    source = """
def labels(cursor, value):
    main = 'SELECT label {condition}'
    other = 'SELECT alias {condition}'
    if value:
        part = 'WHERE id=%s'
    else:
        part = ''
    def run(template):
        statement = template.format(condition=part)
        cursor.execute(statement, [value])
    run(main)
    run(other)
"""
    assert [n.lineno for n in _fixed_format_calls(ast.parse(source))] == [11]
    for change in (source.replace("run(other)", "run(value)"),
                   source.replace("part = ''", "part = value"),
                   source + "    callback = run\n",
                   source + "    run(*args)\n",
                   source.replace("def run", "@decorate\n    def run")):
        assert not _fixed_format_calls(ast.parse(change))


def test_key_parser_needs_direct_import_and_exact_signature(tmp_path):
    from core.graph.graph_pipeline import build_ast_graph
    from rules.python.CVI_7006 import CVI_7006

    sample = tmp_path / "keys.py"
    sample.write_text(
        "from opaque_keys.edx.keys import CourseKey as Key\n"
        "Key.from_string(value)\n"
        "Key.from_string(value, context)\n"
        "Key.from_string(*values)\n"
        "other.from_string(value)\n"
        "CourseKey.from_string(value)\n"
    )
    graph = build_ast_graph(files=[(".py", {"list": [str(sample)]})], language=["python"])
    calls = graph.vs.select(type_eq="method_call", name_eq="from_string")
    rule = CVI_7006()
    skipped = []
    for call in calls:
        arg = dict(key_parser_type=call["key_parser_type"], sink_type=call["type"],
                   sink_name=call["name"], label="identifier")
        if rule.main("", [arg]) is False:
            skipped.append(call["lineno"])
    assert skipped == [2]


def test_key_parser_rebinding_keeps_template_checks():
    import ast
    from core.graph.normalizers.python.normalizer import _direct_imports

    key = 'opaque_keys.edx.keys.CourseKey'
    for body in ("Key = alternate", "def show(Key): pass", "Key.from_string = render",
                 "from other import Key", "from other import *"):
        tree = ast.parse("from opaque_keys.edx.keys import CourseKey as Key\n" + body)
        assert not _direct_imports(tree, {key}, 'from_string')


def test_integer_and_constant_output_needs_every_slot(tmp_path):
    from core.graph.graph_analyzer import GraphAnalyzer
    from core.graph.graph_pipeline import build_ast_graph

    sample = tmp_path / "labels.php"
    sample.write_text("""<?php
echo sprintf('%d %s', $id, 'label');
echo sprintf('%2$s %1$d', $id, $flag ? 'a' : '');
echo sprintf('%d %s', $id, $name);
echo sprintf('%d %s', $id, $flag ?: 'a');
echo sprintf('%1$d %1$s', $id);
echo sprintf('%d %s', $id, 'a'), $name;
echo sprintf('%d %s', $id, 'a') . $name;
echo $obj->sprintf('%d %s', $id, 'a');
echo sprintf('%d %s', $id, $flag ? $name : '');
echo sprintf('%d %s', $id, Helper::clean($name));
echo sprintf('%d %*s', $id, 'a');
echo sprintf('%d %s', $id, 'a', $name);
""")
    graph = build_ast_graph(files=[(".php", {"list": [str(sample)]})], language=["php"])
    analyzer = GraphAnalyzer(graph, language="php")
    calls = graph.vs.select(type_eq="call", name_eq="echo")
    assert [v["lineno"] for v in calls if analyzer._php_numeric_output(v.index)] == [2, 3]


def test_query_expansion_and_custom_receivers_keep_checks(tmp_path):
    from core.graph.graph_pipeline import build_ast_graph
    from rules.python.CVI_7002 import CVI_7002

    sample = tmp_path / "labels.py"
    sample.write_text("""
class Local:
    def execute(self, text, value): pass
def show(cursor, value):
    cursor.execute("SELECT label", [value])
    cursor.execute("SELECT label", *value)
    cursor.execute("SELECT label", [*value])
    cursor.execute("SELECT label", value, value)
    cursor.execute("SELECT label", **value)
def other(cursor: Local, value):
    cursor.execute("SELECT label", [value])
def local(value):
    cursor = Local()
    cursor.execute("SELECT label", [value])
""")
    graph = build_ast_graph(files=[(".py", {"list": [str(sample)]})], language=["python"])
    rule = CVI_7002()
    calls = graph.vs.select(type_eq="method_call", name_eq="execute")
    assert len(calls) == 7
    for v in calls:
        first = dict(sink_type='method_call', sink_name='cursor.execute', label='const',
                     type='string', name="'SELECT label'", arg_index='0',
                     ambiguous_execute=v['query_shape'] == 'ambiguous')
        assert (rule.main('', [first, {'arg_index': '1'}]) is False) == (v['lineno'] == 5)


def test_closed_helper_excludes_deferred_calls_and_external_changes():
    import ast
    from core.graph.normalizers.python.normalizer import _fixed_format_calls

    source = """
def labels(cursor, value):
    query = 'SELECT label {suffix}'
    part = ''
    def run(template):
        statement = template.format(suffix=part)
        cursor.execute(statement, [value])
    run(query)
    unrelated = lambda item: item
"""
    assert len(_fixed_format_calls(ast.parse(source))) == 1
    for change in (source.replace("run(query)", "callback = lambda: run(query)"),
                   source.replace("run(query)", "calls = (run(query) for item in values)"),
                   source.replace("part = ''", "global part\n    part = ''"),
                   source.replace("[value]", "*value"),
                   source.replace("part = ''", "part = settings.value")):
        assert not _fixed_format_calls(ast.parse(change))


def test_text_import_aliases_cannot_prove_method_identity():
    import ast
    from core.graph.normalizers.python.normalizer import _bound_text_calls

    for body in ("alias = sa\nalias.text = replacement", "setattr(sa, 'text', replacement)",
                 "import sqlalchemy as alt\nalt.text = replacement"):
        tree = ast.parse("import sqlalchemy as sa\n" + body +
                         '\nconn.execute(sa.text("SELECT :label"), {"label": value})')
        assert not _bound_text_calls(tree)


def test_header_literals_require_matching_complete_pair():
    from rules.java.CVI_6075 import CVI_6075

    rule = CVI_6075()
    for method in ('setHeader', 'addHeader'):
        args = [dict(arg_index=str(i), sink_name='HttpServletResponse.' + method,
                     type='string', label='const', name=name)
                for i, name in enumerate(('"Example"', '"fixed"'))]
        source = 'resp.' + method + '("Example", "fixed");'
        assert rule.main(source, args) is False
        assert rule.main(source + ' // example', args) is False
        assert rule.main(source + ' display(value);', args) is None
        assert rule.main(source.replace('"fixed"', '"fixed" + value'), args) is None
        assert rule.main(source, args[::-1]) is None
        assert rule.main(source, [args[0], dict(args[1], label='identifier')]) is None


def test_module_literal_requires_standard_import_and_one_argument(tmp_path):
    from core.graph.graph_pipeline import build_ast_graph
    from rules.python.CVI_7001 import CVI_7001

    sample = tmp_path / "loader.py"
    sample.write_text("""from importlib import import_module
import_module("example.labels")
import_module(value)
import_module(".labels")
import_module("example.labels", package)
import_module("example." + value)
import_module(*args)
""")
    graph = build_ast_graph(files=[(".py", {"list": [str(sample)]})], language=["python"])
    calls = graph.vs.select(type_eq="call", name_eq="import_module")
    assert [v['lineno'] for v in calls if v['fixed_module_import']] == [2]
    arg = dict(arg_index='0', label='const', type='string', sink_name='import_module',
               sink_type='call', fixed_module_import='importlib.import_module')
    rule = CVI_7001()
    assert rule.main('', [arg]) is False
    assert rule.main('', [arg, arg]) is None
    for change in (dict(sink_type='method_call'), dict(label='identifier'), dict(fixed_module_import='')):
        assert rule.main('', [dict(arg, **change)]) is None


def test_module_import_shadowing_keeps_checks():
    import ast
    from core.graph.normalizers.python.normalizer import _direct_imports

    for line in ('from .importlib import import_module', 'from custom import import_module',
                 'import importlib\nimportlib.import_module = other\nfrom importlib import import_module',
                 'from importlib import import_module\nimport_module = other',
                 'from importlib import import_module\ndef load(import_module): pass'):
        module = ast.parse(line + '\nimport_module("example.labels")')
        assert not _direct_imports(module, {'importlib.import_module'}, None)


def test_php_trim_requires_an_uninterrupted_literal_assignment(tmp_path):
    from core.graph.graph_analyzer import GraphAnalyzer
    from core.graph.graph_pipeline import build_ast_graph

    sample = tmp_path / "trim_labels.php"
    sample.write_text("""<?php
$title = ' label ';
echo sprintf('%d %s', $id, trim($title));
print sprintf('%d %s', $id, trim(' example '));
$title = ' label ';
if ($flag) $title = $name;
echo sprintf('%d %s', $id, trim($title));
echo sprintf('%d %s', $id, trim($id));
echo sprintf('%d %s', $id, $obj->trim(' label '));
echo sprintf('%d %s', $id, trim(' label ', $name));
echo sprintf('%d %s', $id, htmlspecialchars($name, ENT_QUOTES));
echo sprintf('%d %s', $id, 'prefix ' . $id);
$title = ' label ';
echo sprintf('%d %s', update($title), trim($title));
echo sprintf($fmt, $id, trim('label'));
echo sprintf('%d %s', $id, trim('label')), $name;
function labels($id) {
    $title = ' label ';
    echo sprintf('%d %s', $id, trim($title));
}
""")
    graph = build_ast_graph(files=[(".php", {"list": [str(sample)]})], language=["php"])
    analyzer = GraphAnalyzer(graph, language="php")
    calls = graph.vs.select(type_eq="call", name_in=["echo", "print"])
    assert [v['lineno'] for v in calls] == [3, 4, 7, 8, 9, 10, 11, 12, 14, 15, 16, 19]
    assert [v['lineno'] for v in calls if analyzer._php_numeric_output(v.index)] == [3, 4, 19]


def test_php_output_origin_uses_string_slots_only(tmp_path, monkeypatch):
    from core.graph.graph_analyzer import AnalysisResult, GraphAnalyzer
    from core.graph.graph_pipeline import build_ast_graph

    sample = tmp_path / "labels.php"
    sample.write_text("""<?php
echo sprintf('%d %s', $id, $name);
echo sprintf('%d %s %s', $id, $id ? 'a' : '', $name);
echo sprintf('%1$d %1$s', $id);
echo sprintf('%2$s %1$d', $id, $name);
echo sprintf('%d %s', $id, htmlspecialchars($name, ENT_QUOTES));
echo sprintf('%d %s', $id, $id ? $name : '');
echo sprintf('%d %s', $id, $id ?: 'name');
echo sprintf('%d %s', $id, trim($name));
echo sprintf('%d %s', $id, 'text') . $name;
echo sprintf('%d %s', $id, 'text'), $name;
echo $printer->sprintf('%d %s', $id, $name);
echo sprintf($format, $id, $name);
echo sprintf('%d %s', $id, $unknown);
""")
    graph = build_ast_graph(files=[(".php", {"list": [str(sample)]})], language=["php"])
    analyzer = GraphAnalyzer(graph, language="php")

    def trace(pos):
        name = graph.vs[pos]['name'].lstrip('$')
        if name in ('id', 'name'):
            return AnalysisResult(code=1, reason=name, path=[pos])

    monkeypatch.setattr(analyzer, 'parameters_back', trace)
    calls = graph.vs.select(type_eq="call", name_eq="echo")
    results = {v['lineno']: analyzer._php_format_origin(v.index) for v in calls}
    for line in (2, 3, 5, 6, 7, 9, 10, 11):
        assert results[line].reason.endswith('name')
    assert results[4].reason == results[8].reason == 'id'
    assert results[12] is results[13] is None
    assert results[14].is_inconclusive and not results[14].path
