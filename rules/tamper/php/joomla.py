# -*- coding: utf-8 -*-
import os

FRAMEWORK_NAME = 'Joomla'
DEPENDENCIES = {'composer': []}


def detect(project_dir, language='php'):
    """检测是否为 Joomla 项目/扩展（Fix 164, CVE-2026-48939）

    Joomla 扩展语料（com_icagenda: site/ admin/ + <extension> manifest）
    没有 composer.json，唯一通用指纹是每个 Joomla PHP 文件开头的
    _JEXEC 执行守卫（defined('_JEXEC') or die）——CMS 全量树与扩展树
    都带它，而 WP/其他 PHP 框架不带。抽样前 ~40 个 php 文件头部。
    """
    checked = 0
    for root, _dirs, fs in os.walk(project_dir):
        if 'vendor' in root:
            continue
        for f in fs:
            if not f.endswith('.php'):
                continue
            try:
                with open(os.path.join(root, f), 'r', encoding='utf-8',
                          errors='ignore') as fh:
                    head = fh.read(4096)
                if '_JEXEC' in head:
                    return True
            except OSError:
                continue
            checked += 1
            if checked >= 40:
                return False
    return False


# Fix 164 (CVE-2026-48939): Joomla 文件上传执行点。Joomla\CMS\Filesystem\
# File::upload($src, $dest, false)（J4+；J3 拼写 JFile::upload）是框架的
# move_uploaded_file 等价物——CVI_1016 全局 sink 走限定名匹配，这里补
# tamper 侧 EXTRA_SINKS（VirtualRule method_sinks + find_sinks Path B
# 静态类::方法尾匹配，供 FQCN 调用点）。
EXTRA_SINKS = [
    ("File::upload(", [1016]),
    ("JFile::upload(", [1016]),
]

# Joomla 修复函数：MediaHelper::canUpload($file) 是 4.0.8 引入的授权门
# （authz），不是输出消毒器——不进 FILTER_FUNCTIONS/repair 表（防御与
# 攻击面分工：sink 族不进 repair 表）。
FILTER_FUNCTIONS = {}

# 无二阶源（Joomla input 为一阶 web source，已在 source_discovery
# 'joomla' 框架线注册）。
CONTROLLED_SOURCES = []
