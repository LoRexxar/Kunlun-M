# -*- coding: utf-8 -*-

"""
    Java Path Traversal Rule (AST-enhanced)
    ~~~~
    :author:    KunLun-M
    :homepage:  https://github.com/LoRexxar/Kunlun-M
    :license:   MIT, see LICENSE for more details.
    :copyright: Copyright (c) 2017 LoRexxar. All rights reserved
"""

import re

from utils.api import *

class CVI_6004(SingleRuleMixin):
    """
    rule class
    """

    def __init__(self):
        self.svid = 6004
        self.language = "java"
        self.vulnerability = "Path Traversal"
        self.description = "通过AST分析检测File/FileInputStream等文件操作构造函数参数是否来自用户可控输入，追踪数据流以发现路径遍历漏洞。建议对文件路径进行normalize和getCanonicalPath校验。"
        self.level = 7

        # 部分配置
        self.match_mode = "function-param-regex"
        self.match = r"new\s+File\(|new\s+FileInputStream\(|new\s+FileOutputStream\(|new\s+FileReader\(|new\s+FileWriter\(|Files\.readAllBytes\(|Files\.readAllLines\(|Files\.lines\(|Files\.write\(|Files\.copy\(|Files\.move\(|new\s+RandomAccessFile\(|FlexibleLocation\.resolveLocation\s*\(|ScreenFactory\.getScreenFromLocation\s*\("

        # for regex
        self.unmatch = [r"normalize\(\)", r"getCanonicalPath"]

        self.vul_function = [
            # 构造函数: 图引擎中callee是短名(无use edge), 保持短名
            "File",
            "FileInputStream",
            "FileOutputStream",
            "FileReader",
            "FileWriter",
            # 静态方法: Files.xxx 是限定类名的半fullname
            "Files.readAllBytes",
            "Files.readAllLines",
            "Files.lines",
            "Files.write",
            "Files.copy",
            "Files.move",
            "RandomAccessFile",
            "File.delete",
            # Fix 201b (CVE-2026-133677 Apache OFBiz 24.09): screen-definition
            # resource resolution.  An attacker-controlled LOCATION string is
            # resolved by FlexibleLocation.resolveLocation (honors file: URLs)
            # and parsed as an XML screen whose embedded Groovy/script
            # expressions execute at render time (CWE-73 → RCE).  Both are
            # static QUALIFIED calls at the vulnerable sites (verbatim op
            # names in the task-10243 graph):
            #   ScreenFactory.getScreensFromLocation:123
            #     FlexibleLocation.resolveLocation(resourceName)
            #   ScreenRenderer.render:122
            #     ScreenFactory.getScreenFromLocation(resourceName, screenName)
            # Bare self-calls (ScreenFactory:106 `.getScreensFromLocation`)
            # are propagation hops, not registered sinks.
            "FlexibleLocation.resolveLocation",
            "ScreenFactory.getScreenFromLocation",
        ]

    def main(self, regex_string, sink_args=None):
        """Graph-based: const path arg is hardcoded (safe).

        For multi-arg sinks like Files.write(path, content), only the
        path argument (arg0) is relevant to path traversal. If arg0 is
        const/hardcoded, the call is safe even if content is tainted.
        """
        if sink_args:
            sn = str(regex_string) if regex_string else ''
            if len(sink_args) >= 1:
                arg0 = sink_args[0]
                if arg0.get('label') == 'const' or arg0.get('type') in ('string', 'constant'):
                    return False
                if arg0.get('resolved_value', ''):
                    return False
            # For Files.write(path, content): when arg0 is a method call
            # that produces a temp file (createTempFile, newFile), the
            # path is system-generated and not user-controlled. Only
            # content (arg1) can be user-controlled, which is not path
            # traversal.
            _SAFE_PATH_CALLEES = ('createTempFile', 'createTempDirectory', 'createFile')
            if len(sink_args) >= 2:
                arg0 = sink_args[0]
                arg0_name = arg0.get('name', '')
                arg0_callee = arg0.get('return_callee', '')
                if any(sc in arg0_name or sc in arg0_callee for sc in _SAFE_PATH_CALLEES):
                    return False
            return None

        # Regex fallback
        if not isinstance(regex_string, str):
            regex_string = str(regex_string)
        if re.search(r'normalize\(\)|getCanonicalPath', regex_string):
            return False
        return None

