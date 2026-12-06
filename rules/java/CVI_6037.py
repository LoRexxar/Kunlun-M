# -*- coding: utf-8 -*-

"""
    Java Fastjson Deserialization Rule (AST-enhanced)
    ~~~~
"""

from utils.api import *

class CVI_6037(SingleRuleMixin):
    def __init__(self):
        self.svid = 6037
        self.language = "java"
        self.vulnerability = "Fastjson Deserialization"
        self.description = "Fastjson反序列化用户可控JSON可能导致远程代码执行"
        self.level = 4

        self.match_mode = "function-param-regex"
        self.match = "parseObject|parse"
        self.unmatch = [r"SafeMode", r"autoTypeFilter", r"ParserConfig.getGlobalInstance\\(\\).setAutoTypeSupport"]
        # Fix 181 (CVE-2025-51742 jshERP): com.alibaba.fastjson.JSONObject and
        # JSONArray extend JSON and inherit the very same static parse API.
        # Application code reaches the untyped parse through the subclass
        # name as often as through JSON itself — jshERP 2.3.1
        # AccountItemService:197-238 (JSONArray.parseArray(inserted) /
        # JSONObject.parseObject(x.getString(i)), @RequestParam-reachable)
        # and DepotItemService:320/323 (@RequestBody rows) were real untyped
        # parses that the JSON.*-only sink family never nominated (scan
        # task9515: only MaterialController:388 reported).  Qualified names
        # only (no short-name matching).
        self.vul_function = [
            "JSON.parseObject", "JSON.parse", "JSON.parseArray",
            "JSONObject.parseObject", "JSONObject.parse", "JSONObject.parseArray",
            "JSONArray.parseObject", "JSONArray.parse", "JSONArray.parseArray",
        ]

    def main(self, regex_string, sink_args=None, context=None, **kwargs):
        """二次筛选：只保留 JSON/Fastjson 上下文
        
        parseArray(text, Class) 和 parseObject(text, Class) 指定了
        目标类型，不存在 autoType 多态反序列化风险，应跳过。
        危险的是无类型参数的 parse(text) / parseObject(text)。
        """
        code = regex_string.strip() if isinstance(regex_string, str) else str(regex_string)
        full_text = code
        if context and isinstance(context, str):
            full_text = code + ' ' + context

        # Typed deserialization: parse(Array|Object)(text, Xxx.class)
        # → no autoType risk, skip regardless of graph/regex mode.
        # Fix 181a: arg0 may itself contain ONE level of parentheses
        # (parseObject(map.get("k"), Foo.class)); the old `[^)]+` body
        # stopped at that inner ')' and let the typed call through.
        # Fix 181b: the typed check runs on the sink call ONLY (`code` already
        # folds multi-line calls).  Matching it against the ±15-line context
        # window killed every untyped parse that merely sits near a typed
        # one — jshERP's own idiom (MaterialService :155 typed
        # parseObject(beanJson, Material.class) then :165 untyped
        # JSON.parseObject(beanJson), 10 lines apart) lost the untyped sink.
        if re.search(r'parse(?:Object|Array)\s*\((?:[^()]|\([^()]*\))+,\s*[\w.\[\]]+\.class\s*[,)]', code):
            return False

        # SafeMode / autoType filtering configured
        if re.search(r'SafeMode|autoTypeFilter|ParserConfig\.getGlobalInstance\(\)\.setAutoTypeSupport', full_text, re.I):
            return False

        if sink_args:
            # Graph path: const arg is hardcoded → safe
            if len(sink_args) >= 1:
                arg0 = sink_args[0]
                if arg0.get('label') == 'const' or arg0.get('type') in ('string', 'constant'):
                    return False
                if arg0.get('resolved_value', ''):
                    return False
            return None

        if not re.search(r'JSON|json|fastjson|alibaba', code, re.I):
            return False
        return None
