# -*- coding: utf-8 -*-

"""
    Java Template Data-Model XSS Rule (FreeMarker / Restlet)
    ~~~~
    Detects user-controlled data placed into a template data model that
    is rendered into the HTTP response without encoding.

    Coverage:
      - Restlet FreeMarker: TemplateRepresentation.setDataModel(map)
        (the representation is returned from a Restlet Resource and
        serialized as TEXT_HTML — unescaped ${...} in the .ftl renders
        attacker input into the page)

    Ground truth: CVE-2026-44203 OpenAM OAuth2/OIDC form_post
    (FormPostResponse.ftl ${redirectUri}/${formValues[key]} and
    checkSession.ftl ${baseUrl} rendered unescaped; fix 078bd47 added
    ?html in templates — Java-side chain is request param -> data model
    map -> setDataModel).

    :author:    KunLun-M
    :homepage:  https://github.com/LoRexxar/Kunlun-M
    :license:   MIT, see LICENSE for more details
    :copyright: Copyright (c) 2024 LoRexxar. All rights reserved
"""

from utils.api import *

class CVI_6082(SingleRuleMixin):
    def __init__(self):
        self.svid = 6082
        self.language = "java"
        self.vulnerability = "Reflected XSS (Template Data Model)"
        self.description = "将用户可控数据放入模板数据模型(TemplateRepresentation.setDataModel)渲染进HTTP响应，模板未编码时导致反射XSS。"
        self.level = 3

        self.match_mode = "function-param-regex"
        self.match = r'\.setDataModel\s*\('
        self.unmatch = [
            r'escape', r'\?html', r'encode',
        ]
        self.vul_function = [
            # Restlet FreeMarker template representation — the model map
            # (arg0) is rendered into the HTML response by the template.
            "TemplateRepresentation.setDataModel",
        ]

    def main(self, regex_string, sink_args=None, context=None, **kwargs):
        """
        Graph-based filtering:
        - const arg0 (empty/static model literal) → safe
        - context shows the model was escaped/sanitized → safe
        """
        full_text = ''
        if isinstance(regex_string, str):
            full_text = regex_string
        if context and isinstance(context, str):
            full_text = full_text + ' ' + context

        if sink_args:
            arg0 = sink_args[0]
            # A const literal model carries no user input
            if arg0.get('label') == 'const' or arg0.get('type') in ('string', 'constant'):
                return False
            return None

        # Regex fallback: escaped template usage on the same line
        if not isinstance(regex_string, str):
            regex_string = str(regex_string)
        if re.search(r'escape|\?html|encode', regex_string, re.I):
            return False
        return None
