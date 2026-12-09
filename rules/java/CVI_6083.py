# -*- coding: utf-8 -*-

"""
    Java XXE Rule — GeoServer StyleHandler parse/validate without EntityResolver
    ~~~~
    GeoServer 的样式解析入口 org.geoserver.catalog.StyleHandler 定义了两个
    接收可选 org.xml.sax.EntityResolver 的 XML 解析方法：

        StyledLayerDescriptor parse(Object input, Version version,
                                    ResourceLocator resourceLocator,
                                    EntityResolver entityResolver)
        List<Exception> validate(Object input, Version version,
                                 EntityResolver entityResolver)

    底层 GeoTools SLDParser / gt-xsd Parser 只有在拿到非空 EntityResolver 时
    才会调用 setEntityResolver()，否则按解析器默认配置解析 —— 外部实体开启。
    因此「请求体 Reader + 最后一个实参为 null」就是一条完整的 XXE 链：
    HTTP POST body → XmlRequestReader.read(request, reader, kvp) →
    StyleHandler.parse(reader, version, null, null) → 外部实体解析
    （任意文件读取 / SSRF / DoS）。

    Ground truth: CVE-2025-58360 GeoServer <2.25.6 / 2.26.0-2.26.2
    (GHSA-fjf5-xgmq-5525, GEOS-11682).  修复提交 ebe34ef8 (PR #8192) 把
    src/wms SLDXmlRequestReader.read() 里的
        Styles.handler(...).parse(reader, getMap.styleVersion(), null, null)
    改成传入 wms.getCatalog().getResourcePool().getEntityResolver()。
    同树兄弟 GetMapXmlReader:187 / CapabilitiesXmlReader:52 /
    GetMapKvpRequestReader:1127 早就传了 catalog 的 resolver，只有这一处漏了。

    判据（参数位门，双向证伪）：
      - 最后一个实参是 null 字面量 且 arg0 可控 → 报（漏洞形态）；
      - 最后一个实参是任何非 const 表达式（变量/方法调用）→ 不报（修复形态，
        调用方履行了解析器加固职责）；
      - arg0 为常量字面量 → 不报（硬编码样式模板，无外部输入）。
    两个方法的 EntityResolver 都是最后一个形参，所以门按「末参」判定，
    不依赖方法名/形参个数。

    :author:    KunLun-M
    :homepage:  https://github.com/LoRexxar/Kunlun-M
    :license:   MIT, see LICENSE for more details.
"""

import re

from utils.api import *


class CVI_6083(SingleRuleMixin):
    """
    rule class
    """

    def __init__(self):
        self.svid = 6083
        self.language = "java"
        self.vulnerability = "XXE (StyleHandler parse without EntityResolver)"
        self.description = "GeoServer StyleHandler.parse/validate 只有在最后一个实参 EntityResolver 非空时才给底层 XML 解析器设置 entity resolver；请求体等可控输入进入该方法且末参为 null 时，外部实体按解析器默认配置解析，导致 XXE（任意文件读取/SSRF）。应传入 catalog ResourcePool 的 EntityResolver。"
        self.level = 9

        # 部分配置
        self.match_mode = "function-param-regex"
        # 行级形态：Class.handler(...).parse(a, b, null, null) / .validate(a, b, null)
        self.match = r"\.(parse|validate)\s*\([^;]*\bnull\s*\)"

        # for regex
        self.unmatch = []

        # 限定名（StyleHandler.parse/validate）：调用点 receiver 由
        # Styles.handler(...) 的静态返回类型 StyleHandler 解出，use 边指向
        # 语料内的 StyleHandler 抽象方法（及子类型实现），find_sinks Path B
        # 按 fullname 精确命中；裸 parse/validate 永不匹配。
        self.vul_function = [
            "StyleHandler.parse",
            "StyleHandler.validate",
        ]

    @staticmethod
    def _is_null_literal(arg) -> bool:
        """sink_args 条目是否为 Java `null` 字面量（const 节点）。"""
        if not isinstance(arg, dict):
            return False
        if arg.get('label') != 'const':
            return False
        return str(arg.get('name', '') or '').strip().strip('"\'') == 'null'

    def main(self, regex_string, sink_args=None, context=None, **kwargs):
        """参数位门：EntityResolver 末参为 null 字面量才是漏洞形态。"""
        if sink_args:
            # arg0 为常量 → 硬编码样式输入，无外部输入
            arg0 = sink_args[0]
            if arg0.get('label') == 'const' or arg0.get('type') in ('string', 'constant'):
                return False
            if arg0.get('resolved_value', ''):
                return False
            # 末参（EntityResolver 位）：非 null 字面量 → 调用方已履行解析器加固
            last = sink_args[-1]
            if not self._is_null_literal(last):
                return False
            return None

        # 正则回退（无结构化实参）：末参非 null 的调用形态视为已加固
        if not isinstance(regex_string, str):
            regex_string = str(regex_string)
        _call = regex_string.strip()
        # 取最后一个右括号前的实参文本
        _m = re.search(r",\s*([^,()]*)\)\s*[;)]\s*$", _call)
        if _m:
            _tail = _m.group(1).strip()
            if _tail and _tail != 'null':
                return False
        if re.search(r"\bnull\s*\)", _call):
            return None
        return None
