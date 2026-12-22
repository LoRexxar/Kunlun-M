# -*- coding: utf-8 -*-
from utils.api import *

class CVI_7004(SingleRuleMixin):
    """
    Python SSRF
    覆盖: requests, urllib, http.client, aiohttp, httpx 等

    NOTE: requests/urllib HTTP requests are normal client behavior.
    SSRF requires URL pointing to internal resources, which static
    analysis cannot determine. Filter hardcoded URLs.
    """
    def __init__(self):
        self.svid = 7004
        self.language = "python"
        self.vulnerability = "SSRF"
        self.description = "使用了可能存在SSRF风险的HTTP请求函数"
        self.level = 6
        self.match_mode = "function-param-regex"
        # Method-call sinks matched by bare name on any receiver (Path C):
        # OAuth2 fetch_token sends client_secret to token_url -- if
        # tenant_subdomain redirects token_url, credentials exfiltrate
        # (CVE-2026-89111, SAP cloud-sdk-python).
        # Fix 204 (audit 2026-12-11): `request_token` is NOT a library API --
        # it is a generic business-method name (auth/session helpers) and the
        # bare-name match reported 626 FP rows across 6 projects.  Keep only
        # the oauthlib-specific spellings.
        self.method_sinks = ["fetch_token", "fetch_token_from"]
        # Library-boundary sinks: no framework source exists inside the
        # library for back-trace -- the vuln boundary is the public API
        # parameter (e.g. tenant_subdomain, CVE-2026-89111).  Report on
        # presence + main() filtering instead of taint proof.
        self.require_taint = False
        # Fix 214: presence 只给"请求动作"类 sink，不给客户端构造器。
        # aiohttp.ClientSession / httpx.Client / requests.Session /
        # http.client.HTTPConnection 的参数是 base_url/timeout 等配置，
        # 无污点证据时 presence 报出即 FP（存量 77 条：aiohttp.ClientSession
        # 46、httpx.Client 18、httpx.AsyncClient.get 13）。OAuth2 library
        # 边界（fetch_token/fetch_token_from）与 qualified 请求方法保留
        # presence 权限（Fix 60 的 requests.get 判例不受影响）。
        self.presence_sinks = [
            "fetch_token", "fetch_token_from",
            "requests.get", "requests.post", "requests.put", "requests.delete",
            "requests.head", "requests.patch", "requests.options", "requests.request",
            "requests.Session.send",
            "urllib.request.urlopen", "urllib.request.urlretrieve", "urlopen",
            "httpx.get", "httpx.post", "httpx.request",
            "httpx.Client.send", "httpx.AsyncClient.send",
            "treq.get", "treq.post",
        ]
        # Fix 134 (CVE-2026-64849 MLflow): session-form HTTP sinks.
        # `session = requests.Session(); session.post(tainted_url)` is the
        # same SSRF sink family as module-level requests.post, but the
        # method call only carries a bare 'post' name until the graph
        # analyzer resolves the receiver's constructor/annotation type
        # (graph_analyzer Fix 134 typed-receiver).  Enumerated explicitly
        # (no (?:...) grouping) so parse_sink_names yields clean qualified
        #     without bare 'post'/'get' fragments entering the sink set.
        # Fix 192b (CVE-2026-40114 PraisonAI jobs API SSRF): httpx client
        # INSTANCE methods.  `async with httpx.AsyncClient(timeout=30.0) as
        # client: await client.post(job.webhook_url, ...)` is the same SSRF
        # sink family as module-level httpx.post, but the method call only
        # carries the receiver-qualified 'client.post' until the analyzer
        # types the receiver from the with-binding (Fix 134 typed-receiver
        # over the Fix 192a `<async with>` binding edge).  Both the sync
        # Client and the AsyncClient verb set, enumerated explicitly.
        self.match = r"requests\.get|requests\.post|requests\.put|requests\.delete|requests\.head|requests\.patch|requests\.options|requests\.request|requests\.Session\.get|requests\.Session\.post|requests\.Session\.put|requests\.Session\.delete|requests\.Session\.head|requests\.Session\.patch|requests\.Session\.options|requests\.Session\.request|requests\.Session\.send|urllib\.request\.urlopen|urllib\.request\.urlretrieve|urlopen|http\.client\.HTTPConnection|http\.client\.HTTPSConnection|aiohttp\.ClientSession|httpx\.Client|httpx\.get|httpx\.post|httpx\.request|httpx\.Client\.get|httpx\.Client\.post|httpx\.Client\.put|httpx\.Client\.delete|httpx\.Client\.head|httpx\.Client\.patch|httpx\.Client\.options|httpx\.Client\.request|httpx\.Client\.send|httpx\.AsyncClient\.get|httpx\.AsyncClient\.post|httpx\.AsyncClient\.put|httpx\.AsyncClient\.delete|httpx\.AsyncClient\.head|httpx\.AsyncClient\.patch|httpx\.AsyncClient\.options|httpx\.AsyncClient\.request|httpx\.AsyncClient\.send|treq\.get|treq\.post|fetch_token|fetch_token_from"

    def main(self, regex_string, sink_args=None):
        if sink_args:
            if len(sink_args) >= 1:
                arg0 = sink_args[0]
                if arg0.get('label') == 'const' or arg0.get('type') in ('string', 'constant'):
                    return False
                if arg0.get('resolved_value', ''):
                    return False
                if arg0.get('is_func_return') and arg0.get('return_callee', '').lower() in ('urljoin', 'urlunparse'):
                    return False
            return None

        if not regex_string:
            return None
        m = re.search(r'(?:requests|httpx|urllib)\.\w+\s*\(\s*(.+?)[\),]', regex_string)
        if m:
            arg = m.group(1).strip()
            if re.match(r'^[\'"][^\'"]*[\'"]$', arg):
                return False
        return None
