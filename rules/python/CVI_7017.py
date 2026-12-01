# -*- coding: utf-8 -*-
from utils.api import *


class CVI_7017(SingleRuleMixin):
    r"""
    Python 二阶配置注入（外部解释器配置写入）

    覆盖: file.write(json.dumps(...)) / file.write(yaml.dump(...)) 等
    「序列化结构化配置 + 污点成员 → 落盘」形态。

    Fix 142b (CVE-2026-104126 JumpServer <=4.10.16): 网关/资产/账号的
    DB 字段（org 用户经 REST API 存入的二阶污点，Fix 142a overlay 源）
    在 Ansible 自动化管线中被读回，未经转义拼进 inventory：
    - gateway.username/address/password f-string 拼入 ssh ProxyCommand
      命令串（单引号逃逸 → /bin/sh -c 执行）；
    - asset.address / account.secret 未做 jinja 转义写入 ansible_host /
      ansible_password，Ansible 求值 {{ }} 触发 lookup RCE。
    inventory.py write_to_file 的 f.write(json.dumps(data)) 即落盘点
    （修复 commit cc57ba0de5f6 在此处上游加 escape_ansible_jinja +
    shlex.quote + !unsafe 包装）。

    本规则 TAINT-GATED（require_taint 默认 True）：仅在 write 实参为
    序列化调用（json/yaml/pickle.dumps·dump）且参数回溯到 source 时
    报告。main() 用调用行文本过滤纯字符串/日志写（f-string、变量直写
    不构成结构化配置注入面）。语义约束：报告行即配置工件写入点，配置
    由外部解释器（Ansible/SSH/模板引擎）消费求值。
    """
    def __init__(self):
        self.svid = 7017
        self.language = "python"
        self.vulnerability = "配置注入"
        self.description = "用户可控数据经序列化写入外部解释器消费的配置文件（二阶模板/命令注入，可致RCE）"
        self.level = 7
        self.match_mode = "function-param-regex"
        self.match = r"\.write\s*\("
        # Fix 142e: sink admission. ``f.write(...)`` is a method_call whose
        # receiver is a file object returned by open() — no use-edge target
        # def exists, so qualified-name matching (Path A/B) can never hit and
        # find_sinks dropped the sink before any rule ran (mini task7082/7084
        # probes silent). Opt into receiver-agnostic admission (Path C) by
        # listing the bare method name; main()'s serializer filter plus
        # require_taint (default True) keep the FP surface closed.
        self.method_sinks = ['write']

    def main(self, regex_string, sink_args=None):
        if not regex_string:
            return False
        # 写入实参必须是序列化调用：结构化配置落盘形态。
        # 纯 f-string / 变量直写（日志、响应体）不构成本规则语义面。
        if not re.search(
            r'json\.dumps\s*\(|json\.dump\s*\(|yaml\.dump\s*\(|'
            r'yaml\.safe_dump\s*\(|pickle\.dumps\s*\(|pickle\.dump\s*\(',
            regex_string,
        ):
            return False
        return None
