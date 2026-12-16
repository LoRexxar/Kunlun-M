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
