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

class CVI_1010(SingleRuleMixin):
    """
    rule class
    """

    def __init__(self):

        self.svid = 1010
        self.language = "php"
        self.author = "LoRexxar/wufeifei"
        self.vulnerability = "LDAPI"
        self.description = "LDAP注入可能导致ldap的账号信息泄露"
        self.level = 3

        # 部分配置
        self.match_mode = "function-param-regex"
        self.match = r"(ldap_add|ldap_delete|ldap_list|ldap_read|ldap_search|ldap_bind)"

    def main(self, regex_string, sink_args=None):
        # PHP 的全局认证接口只接收连接、绑定标识与凭据，没有过滤器参数。
        # 不把同名对象方法、静态方法或缺少图信息的调用当成该接口。
        if sink_args and len(sink_args) in (1, 2, 3):
            call = sink_args[0]
            if (call.get('sink_type') == 'call'
                    and call.get('sink_name', '').lower() == 'ldap_bind'):
                return False
        return None
