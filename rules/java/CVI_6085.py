# -*- coding: utf-8 -*-

"""
    Java XXE Rule — GeoTools Schemas schema parsing without an EntityResolver
    ~~~~
    GeoTools gt-xsd-core 的 ``org.geotools.xsd.Schemas`` 用 Eclipse XSD（EMF
    ``XSDResourceImpl``，内部走 JAXP）把 schema 位置加载成内存 XSD库。
    CVE-2025-30220（GHSA-826p-4gcg-35vw，CVSS 9.9）之前这些入口**没有**
    EntityResolver 形参，底层按解析器默认配置解析，外部实体全开；而把请求
    XML 交给 ``ParserHandler``（``org.geotools.xsd.Parser`` 的 SAX 处理器）
    的调用方即使 ``parser.setEntityResolver(allowList)`` 也只管住主文档，
    根元素 ``xsi:schemaLocation`` 指向的 schema 仍由 ``Schemas`` 另起加载：

        // ParserHandler.startElement(uri, localName, qName, attributes)
        boolean root = loadSchemas(uri, attributes);                 // :341
        // loadSchemas:
        String[] locations = getSchemaLocations(attributes);          // :529
        //   → attributes.getValue(i).split(" +")  (xsi:schemaLocation)  // :724
        location = locations[i + 1];                                  // :543
        Schemas.validateImportsIncludes(location, locators, resolvers);            // :579
        schemas[i / 2] = Schemas.parse(location, locators, resolvers, uriHandlers); // :587

    修复提交 fb60f28c1b / c384369f0d（GeoTools 33.1 / 32.3 / 31.7 / 28.6.1，
    GeoServer 2.27.1 / 2.26.3 / 2.25.7）给三个入口各加一个 ``EntityResolver``
    形参并一路透传：``Schemas.parse(location, locators, resolvers, uriHandlers,
    entityResolver)`` 内部 ``options.put(XSD_JAXP_CONFIG, new
    DefaultJAXPConfiguration(){ createEntityResolver() → resolver })`` 且先用
    ``entityResolver.resolveEntity(null, uri)`` 预检；``Schemas.findSchemas(
    configuration, entityResolver)`` / ``validateImportsIncludes(location,
    locators, resolvers, entityResolver)`` 同款。ParserHandler.loadSchemas 的
    两处调用改为传入自己持有的 ``entityResolver`` 字段。

    判据（按修复 API 的实参位判定，双向证伪）：
      - sink 为 ``Schemas.parse``（≤4 实参）/ ``Schemas.validateImportsIncludes``
        （≤3）/ ``Schemas.findSchemas``（≤1）= 修复前重载，没有 resolver 可传
        → 位置实参可控即报（漏洞形态）；
      - 修复后重载的 resolver 位（parse 第 5 / validateImportsIncludes 第 4 /
        findSchemas 第 2 个实参）是非 null 表达式 → 不报（修复形态）；该位是
        ``null`` 字面量 = 显式不传，仍按漏洞形态报（``XSD.buildSchema`` 对本地
        schema 传 null，但它的位置是类常量，不可控，自然无行）；
      - arg0 为字符串常量 → 不报（硬编码 schema 位置）。
    三个名字都是 ``Schemas.<static>`` 的限定名，裸 ``parse``/``findSchemas`` 永不
    匹配；JDK ``SAXParser.parse`` / ``DocumentBuilder.parse`` 走 CVI 6007，
    ``org.geotools.xsd.Parser.parse`` 走 CVI 6084。

    源侧：``Attributes``/``char[]`` 是 SAX ``ContentHandler`` 回调实参（请求
    XML 文档内容），由引擎 Fix 177a 的 SAX 回调源注册判可控。

    :author:    KunLun-M
    :homepage:  https://github.com/LoRexxar/Kunlun-M
    :license:   MIT, see LICENSE for more details.
"""

import re

from utils.api import *


class CVI_6085(SingleRuleMixin):
    """
    rule class
    """

    # 修复后 API 里 EntityResolver 形参的 0 基实参位
    _RESOLVER_POS = {
        "parse": 4,                 # parse(location, locators, resolvers, uriHandlers, entityResolver)
        "validateImportsIncludes": 3,  # validateImportsIncludes(location, locators, resolvers, entityResolver)
        "findSchemas": 1,           # findSchemas(configuration, entityResolver)
    }
    _SINK_RE = re.compile(r"\bSchemas\s*\.\s*(parse|validateImportsIncludes|findSchemas)\s*\(")

    def __init__(self):
        self.svid = 6085
        self.language = "java"
        self.vulnerability = "XXE (GeoTools Schemas schema parse without EntityResolver)"
        self.description = "GeoTools org.geotools.xsd.Schemas 的 parse/validateImportsIncludes/findSchemas 在 CVE-2025-30220 之前没有 EntityResolver 形参，xsi:schemaLocation 等可控位置指向的 schema 由 EMF/XSD 按解析器默认配置加载（外部实体全开），ParserHandler.setEntityResolver 配置的 allowList 对这条路径不生效，导致 XXE（任意文件读取/SSRF）。应使用带 EntityResolver 形参的重载并传入 parser 持有的 resolver（修复提交 fb60f28c1b / c384369f0d）。"
        self.level = 9

        # 部分配置
        self.match_mode = "function-param-regex"
        # 行级形态：Schemas.<static>( ...)
        self.match = r"Schemas\s*\.\s*(parse|validateImportsIncludes|findSchemas)\s*\("

        # for regex
        self.unmatch = []

        # 限定名（org.geotools.xsd.Schemas 的静态方法）：调用点写作
        # ``Schemas.parse(...)``，类名字面量限定，直接按 qualified 名精确命中；
        # 裸 parse / findSchemas 永不匹配。
        self.vul_function = [
            "Schemas.parse",
            "Schemas.validateImportsIncludes",
            "Schemas.findSchemas",
        ]

    @classmethod
    def _sink_method(cls, regex_string) -> str:
        if not isinstance(regex_string, str):
            return ""
        m = cls._SINK_RE.search(regex_string)
        return m.group(1) if m else ""

    @staticmethod
    def _call_args(text: str, method: str) -> list[str]:
        """``Schemas.<method>( ...)`` 的顶层实参文本列表（按括号/方括号/花括号
        深度切分，忽略字符串字面量里的逗号）；定位失败返回空列表。"""
        if not isinstance(text, str) or not method:
            return []
        m = re.search(r"\bSchemas\s*\.\s*" + re.escape(method) + r"\s*\(", text)
        if not m:
            return []
        i = m.end()
        depth = 1
        args: list[str] = []
        cur: list[str] = []
        quote = ""
        while i < len(text) and depth > 0:
            ch = text[i]
            if quote:
                cur.append(ch)
                if ch == "\\" and i + 1 < len(text):
                    cur.append(text[i + 1])
                    i += 2
                    continue
                if ch == quote:
                    quote = ""
                i += 1
                continue
            if ch in "\"'":
                quote = ch
                cur.append(ch)
            elif ch in "([{":
                depth += 1
                cur.append(ch)
            elif ch in ")]}":
                depth -= 1
                if depth == 0:
                    break
                cur.append(ch)
            elif ch == "," and depth == 1:
                args.append("".join(cur))
                cur = []
            else:
                cur.append(ch)
            i += 1
        if depth != 0:
            return []
        if cur or args:
            args.append("".join(cur))
        return [a.strip() for a in args]

    @staticmethod
    def _is_null_arg(arg) -> bool:
        """sink_args 条目是否为 ``null`` 字面量（显式不传 resolver）。"""
        if not isinstance(arg, dict):
            return False
        return (str(arg.get("name", "")) == "null"
                or str(arg.get("resolved_value", "")) == "null"
                or (arg.get("label") == "const" and str(arg.get("name", "")).strip() in ("", "null")))

    @staticmethod
    def _is_const_arg(arg) -> bool:
        """sink_args 条目是否为编译期常量（字符串字面量 / 解析出的字符串常量）。

        scanner 给 identifier 实参的 ``resolved_value`` 是上游 3 跳内任意
        const 到达定义：``String location = null;`` 的 null 初始化器也会被
        解析出来，而该变量随后被 ``location = locations[i + 1]`` 覆盖——
        所以只有直接 const 节点或字符串字面量形态的解析值才算硬编码，
        ``null`` 不算。"""
        if not isinstance(arg, dict):
            return False
        if arg.get("label") == "const" or arg.get("type") in ("string", "constant"):
            return True
        rv = str(arg.get("resolved_value", ""))
        return rv.startswith(("\"", "'")) and rv not in ("null",)

    def main(self, regex_string, sink_args=None, context=None, **kwargs):
        """修复门：resolver 位（修复后重载）带非 null 实参 = 已加固，不报；
        修复前重载（实参数不超过 resolver 位）= 漏洞形态，位置实参可控即报。"""
        method = self._sink_method(regex_string)
        if not method:
            return False
        pos = self._RESOLVER_POS[method]
        if not isinstance(regex_string, str):
            regex_string = str(regex_string)
        args_text = self._call_args(regex_string, method)

        resolver_passed = False
        if sink_args and len(sink_args) > pos:
            resolver_passed = not self._is_null_arg(sink_args[pos])
        elif args_text and len(args_text) > pos:
            resolver_passed = args_text[pos] != "null"
        if resolver_passed:
            return False

        # arg0 为常量 → 硬编码 schema 位置，无外部输入
        if sink_args:
            if self._is_const_arg(sink_args[0]):
                return False
        elif args_text and re.match(r"^\"(?:[^\"\\]|\\.)*\"$", args_text[0]):
            return False
        return None
