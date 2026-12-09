# -*- coding: utf-8 -*-

"""
    Java XXE Rule — GeoTools xsd Parser.parse without an EntityResolver
    ~~~~
    GeoTools 的 org.geotools.xsd.Parser（通常以 ``new Parser(new
    WFSConfiguration())`` 之类的 XSD 配置构造）只有在同一个实例上先调用
    ``setEntityResolver(resolver)`` 才会把 resolver 交给底层 SAX reader；
    没有调用就按解析器默认配置解析 —— 外部实体开启。GeoServer 自己的
    catalog ResourcePool 提供统一的 EntityResolver（catalog 里的
    ``getResourcePool().getEntityResolver()``），WFS 存储查询的编译路径
    ``StoredQuery.compile(StoredQueryType)`` 却把它漏了：

        StringBuffer sb = new StringBuffer(qe.getValue());      // 查询模板
        for (ParameterType p : query.getParameter()) {
            sb.replace(i, i + token.length(), p.getValue());     // 参数原样代入
        }
        Parser p = new Parser(new WFSConfiguration());           // 无 resolver
        p.parse(new InputSource(new StringReader(sb.toString())));

    Ground truth: CVE-2026-120705 GeoServer (GHSA-39mw-5chv-jh47,
    GEOS-12199, CVSS 8.6).  WFS 2.0 内置存储查询
    urn:ogc:def:query:OGC-WFS::GetFeatureById 是公开的（未认证）GetFeature
    操作：KVP ``storedquery_id=...&id=<payload>`` 经
    GetFeatureKvpRequestReader.buildStoredQueries:261 原样 setValue 进
    StoredQueryType 参数 → DefaultWebFeatureService.getFeature → GetFeature.run
    → processStoredQueries → expandStoredQueries → StoredQuery.compile(sq) →
    ``${id}`` 被替换成攻击者文本后交给 Parser.parse —— xi:include/外部实体
    注入（任意文件读取 / SSRF）。修复提交 be516f34 (PR #9928, 2.27.7)
    在 compile() 的 ``new Parser`` 之后加
    ``p.setEntityResolver(getEntityResolver())``，并在
    StoredQueryProvider.parseStoredQuery(Resource, Parser) 顶部同款补上。

    判据（接收者修复门，双向证伪）：
      - sink 行 ``<recv>.parse(...)`` 的 arg0 可控 且 同一 recv 在 parse 之前
        没有调用过 setEntityResolver(<非 null>) → 报（漏洞形态）；
      - 同一 recv 在 parse 之前调用过 setEntityResolver(<非 null 表达式>)
        → 不报（修复形态，调用方履行了解析器加固职责）；
      - setEntityResolver(null) 字面量 = 显式置空，仍是漏洞形态 → 报；
      - arg0 为常量字面量 → 不报（硬编码 XML 模板，无外部输入）。
    门按接收者标识符判定，不依赖变量名；限定名 Parser.parse，裸 parse 永不
    匹配，DocumentBuilder/SAXParser 等 JDK 解析器走 CVI 6007。

    接收者类型门（CVE-2026-120705 全树复扫实证，gs-2.27.6 2417 java）：
    scanner 的限定名匹配大小写不敏感（PHP 语义），``ElevationParser parser``
    / ``TimeParser parser`` / ``SAXParser parser`` 的 ``parser.parse`` 都会
    命中 ``Parser.parse``。所以规则自己要求接收者是**本方法体内构造**的
    org.geotools.xsd.Parser 实例（context 中 ``Parser <recv> = new Parser(...)``
    或 ``Parser <recv>;``，``\\bParser`` 词边界排除 SAXParser/ElevationParser
    等同名后缀）；接收者是方法参数（``parseRequest(Parser parser, ...)``）时
    实例与 resolver 都由调用方负责（WfsXmlReader.read 先 setEntityResolver
    再传入），±15 行窗口看不到实例生命周期 → 不是本规则的形态，不报。
    全树复扫 task 9：门加入前 6084 共 5 行（GT StoredQuery:263 + 4 行 FP：
    ElevationKvpParser:35 / TimeKvpParser:38 / ReaderUtils:600（抢绑了原
    6007 SAXParser.parse 行）/ WFSXmlUtils:95（参数接收者））；门加入后
    期望只剩 GT。引擎侧 Fix 176 随后补上 find_sinks 的声明类型否决：接收者
    声明类型与变量名不符（``SAXParser parser``）的模糊提名不再成立，该行
    回到 6007 ``SAXParser.parse``；本门保留为第二道闸（参数接收者形态
    WFSXmlUtils:95 与声明类型未知的接收者仍靠它）。

    :author:    KunLun-M
    :homepage:  https://github.com/LoRexxar/Kunlun-M
    :license:   MIT, see LICENSE for more details.
"""

import re

from utils.api import *


class CVI_6084(SingleRuleMixin):
    """
    rule class
    """

    def __init__(self):
        self.svid = 6084
        self.language = "java"
        self.vulnerability = "XXE (GeoTools Parser.parse without EntityResolver)"
        self.description = "GeoTools org.geotools.xsd.Parser 只有在 parse 之前对同一实例调用 setEntityResolver(非 null) 才会把 EntityResolver 交给底层 SAX 解析器；请求参数等可控输入进入 Parser.parse 且接收者未设置 resolver 时，外部实体按解析器默认配置解析，导致 XXE（任意文件读取/SSRF/xi:include）。应在 new Parser 之后调用 setEntityResolver(catalog ResourcePool 的 EntityResolver)。"
        self.level = 9

        # 部分配置
        self.match_mode = "function-param-regex"
        # 行级形态：<recv>.parse(<arg>)
        self.match = r"\.parse\s*\("

        # for regex
        self.unmatch = []

        # 限定名（org.geotools.xsd.Parser.parse）：调用点接收者由声明类型
        # ``Parser p = new Parser(...)`` 解出（import org.geotools.xsd.Parser），
        # typed-receiver 候选 Parser.parse 按 fullname 精确命中；裸 parse 永不匹配。
        # scanner 的限定名比对大小写不敏感（parser.parse 也命中），接收者
        # 是否真是 org.geotools.xsd.Parser 由 main() 的接收者类型门把关。
        self.vul_function = [
            "Parser.parse",
        ]

    @staticmethod
    def _receiver_is_local_parser(regex_string, context, recv) -> bool:
        """接收者是否是**本方法体内构造**的 org.geotools.xsd.Parser 实例。

        只认 sink 行之前的局部声明 ``Parser <recv> = new Parser(...)`` /
        ``Parser <recv>;``（含 ``final Parser <recv>``、限定名
        ``org.geotools.xsd.Parser <recv>``）或 ``var <recv> = new Parser(...)``。
        ``\\bParser`` 的词边界保证 SAXParser / ElevationParser / TimeParser
        不会被当成 Parser；接收者是方法参数（``Parser <recv>,`` / ``Parser
        <recv>)``）时实例与 resolver 由调用方负责，不算本规则的形态。
        """
        if not recv or not isinstance(context, str) or not isinstance(regex_string, str):
            return False
        before = CVI_6084._text_before_sink(regex_string, context)
        if not before:
            return False
        _r = re.escape(recv)
        if re.search(r"\bParser\s+" + _r + r"\b\s*[=;]", before):
            return True
        if re.search(r"\bvar\s+" + _r + r"\s*=\s*new\s+Parser\s*\(", before):
            return True
        return False

    @staticmethod
    def _text_before_sink(regex_string, context) -> str:
        """context 中 sink 行之前的文本（同一方法体内、±15 行窗口）。"""
        if not isinstance(context, str) or not isinstance(regex_string, str):
            return ""
        first_line = regex_string.strip().splitlines()[0] if regex_string.strip() else ""
        # scanner 的 context = source_lines[idx-15 : idx+16]：未裁剪时 sink 行
        # 固定落在窗口第 16 行（下标 15），其前即「parse 之前」的文本；
        # 窗口被文件首/尾裁剪时退化为文本定位。
        _lines = context.splitlines(keepends=True)
        if (first_line and len(_lines) > 15 and _lines[15].strip()
                and first_line.startswith(_lines[15].strip())):
            return "".join(_lines[:15])
        pos = context.find(first_line) if first_line else -1
        if pos >= 0:
            return context[:pos]
        # 多行调用被 scanner 用空格拼成一行：按首个物理行定位 sink 行。
        for _i, _ln in enumerate(_lines):
            _s = _ln.strip()
            if _s and first_line.startswith(_s):
                return "".join(_lines[:_i])
        return ""

    @staticmethod
    def _receiver_of(regex_string) -> str:
        """sink 行 ``<recv>.parse(`` 的接收者标识符（无则空串）。"""
        if not isinstance(regex_string, str):
            return ""
        m = re.search(r"\b([A-Za-z_$][\w$]*)\s*\.\s*parse\s*\(", regex_string)
        return m.group(1) if m else ""

    @staticmethod
    def _resolver_installed_before(regex_string, context, recv) -> bool:
        """同一接收者在 sink 行之前是否已调用 ``<recv>.setEntityResolver(<非 null>)``。

        只看 context 中 sink 行之前的文本（同一方法体内、±15 行窗口）；
        实参为 null 字面量视为显式置空（漏洞形态），不算加固。
        """
        if not recv or not isinstance(context, str) or not isinstance(regex_string, str):
            return False
        before = CVI_6084._text_before_sink(regex_string, context)
        for m in re.finditer(r"\b" + re.escape(recv) + r"\s*\.\s*setEntityResolver\s*\(", before):
            # 实参可含嵌套括号（entityResolverProvider.getEntityResolver()），
            # 按括号深度截到配对的右括号。
            depth = 1
            j = m.end()
            while j < len(before) and depth > 0:
                ch = before[j]
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                j += 1
            arg = before[m.end():j - 1] if depth == 0 else before[m.end():]
            if arg.strip() != "null":
                return True
        return False

    def main(self, regex_string, sink_args=None, context=None, **kwargs):
        """接收者类型门 + 修复门：本方法体内 new 出来的 Parser，parse 之前没装
        非 null 的 EntityResolver 才报。"""
        recv = self._receiver_of(regex_string)
        # 接收者类型门：变量名 parser 不等于 org.geotools.xsd.Parser（scanner
        # 限定名比对大小写不敏感），只认本方法体内构造的 Parser 实例。
        if not self._receiver_is_local_parser(regex_string, context, recv):
            return False
        if sink_args:
            # arg0 为常量 → 硬编码 XML 输入，无外部输入
            arg0 = sink_args[0]
            if arg0.get('label') == 'const' or arg0.get('type') in ('string', 'constant'):
                return False
            if arg0.get('resolved_value', ''):
                return False
            if self._resolver_installed_before(regex_string, context, recv):
                return False
            return None

        # 正则回退（无结构化实参）：接收者已装 resolver 的调用形态视为已加固
        if not isinstance(regex_string, str):
            regex_string = str(regex_string)
        if self._resolver_installed_before(regex_string, context, recv):
            return False
        return None
