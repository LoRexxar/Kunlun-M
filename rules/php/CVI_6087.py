# -*- coding: utf-8 -*-

"""
    auto rule template
    ~~~~
    :author:    LoRexxar <LoRexxar@gmail.com>
    :homepage:  https://github.com/LoRexxar/Kunlun-M
    :license:   MIT, see LICENSE for more details.
    :copyright: Copyright (c) 2017 LoRexxar. All rights reserved
"""

from utils.api import *


class CVI_6087(SingleRuleMixin):
    """
    rule class
    """

    def __init__(self):

        self.svid = 6087
        self.language = "php"
        self.author = "KunLun-M"
        self.vulnerability = "Configuration Injection (daemon config file content)"
        self.description = ("PHP 文件写入 sink（file_put_contents / fwrite / fputs）的目标是守护进程或系统配置文件"
                            "（*.conf / *.ini / *.secret / *.ovpn / *.sh / crontab / sshd_config / fstab 等，判据见"
                            " GraphAnalyzer._php_daemon_config_leaf），且内容参数（arg1）被请求源污染（CWE-74）。"
                            "这类文件由特权守护进程解释（strongswan charon / mpd / php-fpm / cron / sshd），"
                            "用户可控文本即使落在“数据”键上也能重构指令流——pfSense CVE-2026-111223："
                            "vpn_ipsec_mobile.php:435 login_banner 经 config_set_path 存入，ipsec.inc:1844 读回，"
                            "ipsec_strongswan_confgen 以 `key = value` 不加引号输出，:1858 写入 strongswan.conf，"
                            "`}` 即可闭合 attr{} 并植入 charon.start-scripts，charon 重启时以 root popen 执行。"
                            "同族 CVE-2026-111219（mpd.secret 用户名 CR/LF 注入）、CVE-2026-111222（timezone 注入 php.ini）。"
                            "路径参数可控的写入仍走 CVI 1017（路径遍历）；目标为 .php 的内容注入沿用 Fix 77 判据。")
        self.level = 8

        # 部分配置
        self.match_mode = "function-param-regex"
        self.match = r"file_put_contents\s*\(|fwrite\s*\(|fputs\s*\("

        # 与 CVI 1017 共用 sink 名集合；scanner（Fix 187）只在「内容参数命中 +
        # 目标为守护进程配置文件」时把该 sink 绑定到本规则（属性 config_injection），
        # 路径参数命中仍归 1017。
        self.vul_function = ["file_put_contents", "fwrite", "fputs"]
        self.config_injection = True

    def main(self, regex_string, sink_args=None, context=None, **kwargs):
        """
        scanner 仅在内容参数（arg1）污点成立且目标为守护进程配置文件时调用本规则
        （Fix 187 绑定），无需二次筛选。
        """
        return None
