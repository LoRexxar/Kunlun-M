# -*- coding: utf-8 -*-

"""
    const
    ~~~~~

    Implements CONSTS

    :author:    Feei <feei@feei.cn>
    :homepage:  https://github.com/wufeifei/cobra
    :license:   MIT, see LICENSE for more details.
    :copyright: Copyright (c) 2017 Feei. All rights reserved
"""

import os
from dataclasses import dataclass

# Match-Mode
mm_function_param_controllable = 'function-param-regex'  # 函数正则匹配（主路径）
mm_java_function_param_controllable = 'java-function-param-regex'  # LEGACY: all rules migrated to function-param-regex
mm_go_function_param_controllable = 'go-function-param-regex'     # LEGACY: all rules migrated to function-param-regex
mm_c_function_param_controllable = 'c-function-param-regex'      # LEGACY: all rules migrated to function-param-regex
mm_regex_param_controllable = 'vustomize-match'  # LEGACY: no rules use this anymore
mm_regex_only_match = 'only-regex'  # LEGACY: rules using this mode are skipped
mm_regex_return_regex = 'regex-return-regex'  # LEGACY: rules using this mode are skipped
sp_crx_keyword_match = 'special-crx-keyword-match'  # LEGACY: migrated to file-pattern
file_path_regex_match = 'file-path-regex-match'  # LEGACY: migrated to file-pattern
vendor_source_match = 'vendor_source_match'  # sca
mm_framework_dependency = 'framework-dependency'  # 框架依赖版本检测 (pom.xml/build.gradle)
mm_file_pattern = 'file-pattern'  # 文件名+内容双重匹配

match_modes = [
    mm_regex_only_match,
    mm_regex_param_controllable,
    mm_function_param_controllable,
    mm_java_function_param_controllable,
    mm_go_function_param_controllable,
    mm_c_function_param_controllable,
    mm_regex_return_regex,
    sp_crx_keyword_match,
    file_path_regex_match,
    vendor_source_match,
    mm_framework_dependency,
]


TAMPER_TYPE = ["Filter-Function", "Input-Function"]

#
# Function-Param-Controllable
#
# (?:eval|call_function)\s*\((.*)(?:\))
# eval ($test + $test2);
# call_function ($exp);
#
fpc = r'\s*\((.*)(?:\))'

fpc_echo_statement_single = r"[f]\s*['\"]?(.+?)?\$(.+?)?['\"]?(.+?)?;"
fpc_echo_statement_multi = r"(?:[f])\s*['\"]?(.+?)?\$(.+?)?['\"]?(.+?)?;"

fpc_single = '[f]{fpc}'.format(fpc=fpc)
fpc_multi = '(?:[f]){fpc}'.format(fpc=fpc)
fpc_loose = r'(?:(\A|\s|\b)[f])({fpc})?\b'.format(fpc=fpc)

#
# Find All variables
#
# Hallo $var. blabla $var, $iam a var $varvarvar gfg djf jdfgjh fd $variable $_GET['req']
#
fav = r'\$([a-zA-Z_\x7f-\xff][a-zA-Z0-9_\x7f-\xff]*)'

ext_dict = {
    "php": ['.php', '.php3', '.php4', '.php5', '.php7', '.pht', '.phs', '.phtml'],
    "solidity": ['.sol'],
    "javascript": ['.js'],
    "typescript": ['.ts', '.tsx'],
    "chromeext": ['.crx'],
    "html": ['.html', '.vue'],  # Fix 49: .vue collected; pretreatment extracts script + v-html synth
    "python": ['.py'],
    "java": ['.java', '.jar', '.class', '.xml'],
    "go": ['.go'],
    "c": ['.c', '.cpp', '.h', '.hpp', '.cc', '.cxx'],
    "rust": ['.rs'],
    "ruby": ['.rb'],
    "csharp": ['.cs'],
    "kotlin": ['.kt', '.kts'],
    "lua": ['.lua'],
    "base": ['*']
}

ext_comment_dict = {
    "php": ['//', '/*'],
    "javascript": ['//', '/*'],
    "typescript": ['//', '/*'],
    "python": ['#'],
    "go": ['//'],
    "c": ['//', '/*'],
    "rust": ['//', '/*'],
    "ruby": ['#', '=begin'],
    "csharp": ['//', '/*'],
    "kotlin": ['//', '/*'],
    "lua": ['--', '--[['],
}

default_black_list = [
    # 依赖目录
    '.crx_files', 'vendor', 'node_modules', 'bower_components',
    # 第三方/捆绑代码目录（高特异性命名，不会误杀业务代码；
    # 注意：modules/plugins/libs 等通用名不可加入——CMS 业务逻辑常在这些目录）
    'a3rd', '3rdparty', 'third_party', 'thirdparty', 'external_plugins', 'bower',
    # 压缩文件
    '.min.js', '.min.css',
    # 测试目录（减少测试文件误报）
    'test', 'tests', 'spec', 'specs', '__tests__', 'testcases',
    # 示例和文档目录（减少示例代码误报）
    'examples', 'example', 'sample', 'samples', 'demo', 'demos',
    'docs', 'documentation', 'doc',
    # 构建和输出目录
    'build', 'dist', 'out', 'output', 'target',
    # 版本控制
    '.git', '.svn', '.hg',
    # 编辑器和IDE
    '.idea', '.vscode', '.vs', '.eclipse',
    # 二进制和编译产物（保留 .class 用于 Java 反编译）
    '__pycache__', '*.pyc', '*.pyo', '*.o', '*.so', '*.dll',
    # NOTE: 框架源码目录（如 flask/django/spring/express 等）已移除
    # 这些名称会导致业务代码被误过滤（如 com.app.spring 包、echo 目录等）
    # 框架源码应通过 vendor/ 依赖目录过滤，而非框架名称
]
IGNORE_LIST = []

VUL_LEVEL = ['low', 'low', 'low', 'low', 'medium', 'medium', 'medium', 'medium', 'high', 'high', 'critical']

VENDOR_FILE_DICT = {
    "java": ['pom.xml', 'build.gradle'],
    'golang': ['go.mod'],
    'python': ['requirements.txt'],
    'php': ['composer.json'],
    'nodejs': ['package.json'],
}

VENDOR_ECOSYSTEM = {
    "java": {"osv": "Maven", "depsdev": "maven", "murphysec": "java"},
    "golang": {"osv": "Go", "depsdev": "go", "murphysec": "golang"},
    "python": {"osv": "PyPI", "ossindex": "pypi", "murphysec": "python"},
    "php": {"osv": "Packagist", "ossindex": "composer", "murphysec": "php"},
    "nodejs": {"osv": "npm", "depsdev": "npm", "murphysec": "js"},
}

VENDOR_VUL_LEVEL = ['None', 'low', 'low', 'low', 'medium', 'medium', 'medium', 'medium', 'high', 'high', 'high']

VENDOR_CVIID = 9999

# base result class


@dataclass(frozen=True)
class ReceiptDecision:
    """记录入选时的结构化判定，显示用的来源、说明和翻译不参与判定。"""
    code: int | str
    basis: str
    pending: bool

    @classmethod
    def from_analysis(cls, result, *, selected_pending=False):
        if result.code == 3:
            return cls(result.code, 'inconclusive', True)
        if selected_pending:
            return cls(result.code, 'downgraded', True)
        return cls(result.code, 'analysis', False)


class VulnerabilityResult:
    """扫描结果数据模型

    表示一次规则匹配命中的漏洞结果。

    Attributes:
        id: 规则编号（对应 ScanResultTask.cvi_id）
        file_path: 文件绝对路径
        line_number: 行号
        code_content: 命中的代码片段（可能为 bytes 或 str）
        rule_name: 漏洞名称（如 "SSRF"、"Reflected XSS"）
        language: 目标语言（php/javascript/solidity/chromeext）
        analysis: 分析结论/原因（matcher 返回的 reason，对应 ScanResultTask.result_type）
        chain: 污点传播链，list[tuple] 格式 [(node_type, node_content, node_path, node_lineno), ...]
               空结果时为空列表 []
        commit_author: 规则作者
        is_unconfirm: 是否待核，允许手动设置
    """

    def __init__(self):
        self.id = ''
        self.file_path = None
        self.analysis = ''
        self.chain = []           # 默认空列表
        self.rule_name = ''
        self.language = ''
        self.line_number = None
        self.code_content = None
        self.commit_author = 'Unknown'
        self.is_unconfirm = None  # 兼容未提供状态的旧记录
        self.indirect_map = {}    # 间接调用：变量名 -> 实际 sink 函数名

    @property
    def is_unconfirmed(self):
        """缺失时沿用普通记录默认值，不从说明文字猜测。"""
        return bool(self.is_unconfirm)

    def apply_decision(self, decision):
        if self.is_unconfirm is None:
            self.is_unconfirm = decision.pending

    @classmethod
    def from_match(cls, single_match, svid, language, rule_name='', author='Unknown'):
        """工厂方法：从正则匹配元组构造实例

        消除 scanner.parse_match 和 rule_generator.auto_parse_match 的重复逻辑。

        Args:
            single_match: 正则匹配结果元组 (file_path, line_number, code_content)
            svid: 规则编号
            language: 目标语言
            rule_name: 漏洞名称（默认空字符串）
            author: 作者（默认 'Unknown'）

        Returns:
            VulnerabilityResult 实例
        """
        mr = cls()
        try:
            try:
                mr.line_number = int(single_match[1])
            except (ValueError, TypeError):
                mr.line_number = int(float(single_match[1])) if single_match[1] else 0
            mr.code_content = single_match[2]
            mr.file_path = single_match[0]
            # 间接调用：第 4 个元素是 indirect_map
            if len(single_match) > 3 and single_match[3]:
                mr.indirect_map = single_match[3]
        except Exception:
            from utils.log import logger
            logger.warning('[ENGINE] match line parse exception')
            mr.file_path = ''
            mr.code_content = ''
            mr.line_number = 0
        mr.rule_name = rule_name
        mr.id = svid
        mr.language = language
        mr.commit_author = author
        return mr

    def to_db_params(self, target_directory=''):
        """生成保存到 ScanResultTask 所需的参数字典

        统一字段映射，消除 scanner.py 中散落的手写映射。

        Args:
            target_directory: 项目根目录（用于计算相对路径 trigger）

        Returns:
            dict: 包含 cvi_id, language, vulfile_path, source_code, result_type, is_unconfirm
        """
        code = self.code_content or ''
        if isinstance(code, bytes):
            try:
                code = code.decode('utf-8')
            except UnicodeDecodeError:
                code = str(code)
        path = self.file_path or ''
        if target_directory and path:
            root = os.path.normpath(target_directory)
            if os.path.normcase(os.path.normpath(path)) == os.path.normcase(root):
                path = os.path.basename(root)
            elif (path.startswith(target_directory) and
                  (target_directory.endswith(('/', '\\')) or path[len(target_directory):].startswith(('/', '\\')))):
                path = path[len(target_directory):]
        trigger = '{}:{}'.format(path, int(float(self.line_number or 0)))

        return {
            'cvi_id': str(self.id),
            'language': self.language,
            'vulfile_path': trigger,
            'source_code': str(code),
            'result_type': self.analysis,
            'is_unconfirm': self.is_unconfirmed,
        }

    def convert_to_dict(self):
        """转换为字典（保持向后兼容）"""
        return dict(self.__dict__)
