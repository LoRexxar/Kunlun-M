# -*- coding: utf-8 -*-
from utils.api import *

class CVI_7002(SingleRuleMixin):
    """
    Python SQL 注入
    覆盖: cursor.execute, Django ORM raw/extra, SQLAlchemy, psycopg2 等
    """
    def __init__(self):
        self.svid = 7002
        self.language = "python"
        self.vulnerability = "SQL注入"
        self.description = "使用了可能存在SQL注入风险的数据库操作函数"
        self.level = 7
        self.match_mode = "function-param-regex"
        self.match = r"cursor\.execute|connection\.execute|session\.execute|engine\.execute|db\.execute|\.raw\(|\.extra\(|RawSQL\(|cursor\.executemany|connection\.cursor|text\(|\.from_statement\("
        self.vul_function = ["execute", "cursor.execute", "raw", "extra", "sqlalchemy.text"]
        # CVE-2026-63489 (Yeti <=2.5.0): ArangoDB AQL injection.  User-controlled
        # `sorting` / `filter_aliases` from POST /api/v2/*/search are f-string
        # interpolated into AQL identifier/expression positions in
        # core/database_arango.py (o.{field} SORT / o.{alias} FILTER) and the
        # assembled string is executed via `_db.aql.execute(aql, bind_vars=...)`
        # (commit 89d8b61c fixed with a strict [a-zA-Z0-9_.]+ allowlist).  The
        # sink is an attribute-chain call (`cls._db.aql.execute`) whose receiver
        # is a library object with no user-defined function node — qualified
        # matching can never hit, so declare the bare method name (Path C,
        # receiver-agnostic) and fall back to presence reporting: the AQL text
        # is built from crosses-frame f-string fragments the source model
        # cannot back-trace, but every real AQL-write goes through this call.
        self.method_sinks = ["execute"]
        # CVE-2026-63489: AQL text is assembled from cross-frame f-string
        # fragments (sorting/filter_aliases flow through neighbors()/filter()
        # into o.{field}/o.{alias} positions) — the source model cannot
        # back-trace the identifier interpolation, so this rule reports on
        # sink presence at aql.execute sites (opt out of taint proof).
        self.require_taint = False
        # Fix 53c: presence fires only at AQL execution sites (the source
        # line contains the aql attribute chain, e.g. `._db.aql.execute(`) —
        # classic cursor/requests .execute() keeps full taint semantics.
        self.presence_filter = r'\baql\s*\.\s*execute\b|\baql\.execute\b'

    def main(self, regex_string, sink_args=None):
        """只在查询参数能确认为固定字符串时排除绑定值引入的误报。"""
        if not sink_args or (regex_string and re.search(r'\baql\b', regex_string, re.I)):
            return None
        first = sink_args[0]
        if (first.get('ambiguous_execute') or first.get('sink_type') != 'method_call' or
                first.get('sink_name') not in ('cursor.execute', 'connection.execute',
                                               'conn.execute', 'session.execute',
                                               'engine.execute', 'db.execute')):
            return None
        # 规范器可能将一个列表实参拆成多个同索引节点。不能把首个元素当成完整语句。
        sql = [arg for arg in sink_args if arg.get('arg_index') == '0']
        if len(sql) != 1 or sql[0].get('keyword'):
            return None
        arg = sql[0]
        literal = (arg.get('label') == 'const' and arg.get('type') == 'string'
                   and str(arg.get('name') or '').startswith(("'", '"')))
        if ((literal or arg.get('fixed_query_literal'))
                and any(a.get('arg_index') == '1' and a.get('keyword', '') in
                        ('', 'params', 'parameters') for a in sink_args)):
            return False
        return None
