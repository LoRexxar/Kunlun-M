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
