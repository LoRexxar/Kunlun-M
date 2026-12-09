# -*- coding: utf-8 -*-

"""
    Java OGNL Injection Rule — Struts text lookup of a Bean Validation message (S2-081)
    ~~~~
    Apache Struts 的 ``TextProvider.getText(key)``（``ValidatorContext`` 继承自
    ``TextProvider``，``DelegatingValidatorContext``/``TextProviderSupport``/``ActionSupport``
    同一实现族）把 key 当作资源包键查找；查不到时 **用 key 本身当默认消息**，再对
    消息文本做 ``TextParseUtil.translateVariables(message, valueStack)`` —— 文本里的
    ``${...}`` 被 OGNL 求值（``AbstractLocalizedTextProvider.getDefaultMessage``）：

        TextProviderSupport.getText(key)  → getText(key, key, [])
          → StrutsLocalizedTextProvider.findText(clazz, key, locale, defaultMessage=key, args, stack)
            → bundle 未命中 → getDefaultMessage(...): message = defaultMessage(=key)
              → buildMessageFormat(TextParseUtil.translateVariables(message, valueStack), locale)

    CVE-2026-133637（S2-081，CVSS 8.8）之前 ``struts2-bean-validation-plugin`` 的
    ``BeanValidationInterceptor.addBeanValidationErrors`` 把 Bean Validation provider
    产出的 **约束违反消息**（``ConstraintViolation.getMessage()``——Hibernate Validator
    对 ``@LuhnCheck``/``@Mod10Check``/``@EAN``/``@ISBN`` 等约束的标准消息带
    ``${validatedValue}``，即把**提交值原样插进消息**）直接当作 key 交给
    ``validatorContext.getText(key)``：

        for (ConstraintViolation<Object> constraintViolation : constraintViolations) {
            String key = constraintViolation.getMessage();      // :138 提交值已嵌入消息
            String message = key;
            try {
                message = validatorContext.getText(key);       // :141 查不到 → 默认消息= key → OGNL 求值

    提交值里的 ``${...}``（如 ``#@java.lang.Runtime@getRuntime().exec(...)``）于是被
    当作 OGNL 表达式在 ValueStack 上求值 → RCE。受影响 2.5.0–2.5.33 / 6.0.0–6.12.0 /
    7.0.0–7.4.0（7.x 仅 OGNL allowlist 关闭时）。

    修复 WW-5757（6.13.0 / 7.5.0，提交 a6cc073c02）：``resolveMessage`` 改用
    ``violation.getMessageTemplate()``（provider 键模板，不含提交值）作 key，且仅在
    ``validatorContext.hasKey(key)`` 时才查资源包；provider 消息 ``violation.getMessage()``
    按纯文本展示，不再进入 ``getText``。

    判据：sink 为上述限定名（接收者声明类型为 ``ValidatorContext``/``TextProvider``/…，
    由 Fix 135c 类型化绑定解析，裸 ``getText(...)`` 永不匹配），且 arg0（key 位，
    即会成为默认消息被 OGNL 求值的文本）非常量 → 报。arg0 为字符串字面量 → 不报
    （硬编码键，资源包文本由应用掌控）。``getText(key, args)`` 重载里的 args 位在
    ``translateVariables`` **之后**才做 MessageFormat 替换，不被 OGNL 求值，本规则
    不看 arg1；``getText(key, defaultValue)`` 重载的 defaultValue 位同样会被求值，
    但图上无法与 args 位区分，按已知局限不报。

    源侧：``ConstraintViolation.getMessage()`` 由引擎 Fix 178a 的 Java 内置限定源
    成员注册（接收者声明类型精确为 ``ConstraintViolation`` 才命中，``getMessage``
    裸名永不匹配）；其它请求源（``request.getParameter`` 等）到达同一 sink 同样
    是真实的 OGNL 注入形态。

    同族：S2-001~S2-062 走 CVI_6054–6057 的 struts2-core 版本区间规则；
    SpEL/OGNL ``ExpressionParser.parseExpression`` 走 CVI_6012。

    :author:    KunLun-M
    :homepage:  https://github.com/LoRexxar/Kunlun-M
    :license:   MIT, see LICENSE for more details.
"""

import re

from utils.api import *


class CVI_6086(SingleRuleMixin):
    """
    rule class
    """

    _KEY_RE = re.compile(r"\b\s*\.?\s*getText\s*\(")

    def __init__(self):
        self.svid = 6086
        self.language = "java"
        self.vulnerability = "OGNL Injection (Struts text lookup of a Bean Validation message, S2-081)"
        self.description = "Struts TextProvider.getText(key)（ValidatorContext/DelegatingValidatorContext/TextProviderSupport/ActionSupport 同族）查不到资源键时把 key 本身当默认消息并做 TextParseUtil.translateVariables OGNL 求值；CVE-2026-133637 (S2-081) 前 struts2-bean-validation-plugin 的 BeanValidationInterceptor 把 ConstraintViolation.getMessage()（Hibernate Validator 标准消息带 ${validatedValue}，即含提交值）直接作 key 传入 getText，提交值中的 ${...} 被 OGNL 求值导致 RCE。修复 WW-5757 改用 getMessageTemplate() + hasKey 门。应避免把用户可控文本作为 getText 的 key/默认消息（修复提交 a6cc073c02）。"
        self.level = 8

        # 部分配置
        self.match_mode = "function-param-regex"
        # 行级形态：<recv>.getText(  —— 仅用于定位 sink 行，真正绑定走限定名
        self.match = r"\.getText\s*\("

        # Fix 178b (CVE-2026-133637): 接收者永不是本漏洞的污染方 —— OGNL 求值
        # 发生在 key / 默认消息文本上，TextProvider 句柄是框架基础设施。
        # scanner 据此跳过整节点 receiver 追溯 fallback：修复版 (6.13.0
        # resolveMessage :176) 的 key = getMessageTemplate() 不可控，而
        # receiver validatorContext 经 fluent 回传边 (addActionError(message)
        # → validatorContext) 走 unresolved passthrough 摸到
        # `return violation.getMessage()` 的 source 摘要，曾让修复版误报。
        self.arg_only_taint = True

        # for regex
        self.unmatch = []

        # 限定名：接收者声明类型（Fix 135c 类型化绑定）。ValidatorContext 继承
        # TextProvider，BeanValidationInterceptor 里声明为 ValidatorContext；
        # DelegatingValidatorContext / TextProviderSupport 是其实实现；ActionSupport
        # 是应用侧最常见的 TextProvider。裸 getText 永不匹配。
        self.vul_function = [
            "ValidatorContext.getText",
            "TextProvider.getText",
            "DelegatingValidatorContext.getText",
            "TextProviderSupport.getText",
            "ActionSupport.getText",
        ]

    @staticmethod
    def _is_const_arg(arg) -> bool:
        """sink_args 条目是否为编译期常量（字符串字面量 / 解析出的字符串常量）。

        scanner 给 identifier 实参的 ``resolved_value`` 是上游 3 跳内任意 const
        到达定义：``String key = null;`` 的 null 初始化器也会被解析出来，而该变量
        随后可能被覆盖——所以只有直接 const 节点或字符串字面量形态的解析值才算
        硬编码，``null`` 不算（与 CVI_6085 同款判据）。"""
        if not isinstance(arg, dict):
            return False
        if arg.get("label") == "const" or arg.get("type") in ("string", "constant"):
            return True
        rv = str(arg.get("resolved_value", ""))
        return rv.startswith(("\"", "'")) and rv not in ("null",)

    def main(self, regex_string, sink_args=None, context=None, **kwargs):
        """key 门：arg0（会成为默认消息被 OGNL 求值的文本）为常量 → 不报；
        非常量 → 按污点结论报（扫描器仅在 arg 可控时才调用本函数）。"""
        if sink_args:
            if self._is_const_arg(sink_args[0]):
                return False
            return None
        if not isinstance(regex_string, str):
            regex_string = str(regex_string)
        m = re.search(r"\.getText\s*\(", regex_string)
        if m:
            rest = regex_string[m.end():].lstrip()
            if re.match(r"^\"(?:[^\"\\\\]|\\\\.)*\"\s*[),]", rest):
                return False
        return None
