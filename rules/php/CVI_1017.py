# -*- coding: utf-8 -*-

"""
    PHP Path Traversal / Arbitrary File Operations
    ~~~~
    Detects file operation functions where the path argument is user-controllable.
    Covers: copy, rename, unlink, mkdir, rmdir, file_put_contents,
    file_get_contents, fopen, readfile, file, move_uploaded_file (superset of CVI_1016),
    touch, chmod, chown, chgrp, link, symlink.
    Fix 161b (CVE-2026-124479): Symfony BinaryFileResponse constructor —
    new BinaryFileResponse($path) reads the file at $path and streams it;
    a tainted path argument is an arbitrary local file read (OpenEMR REST
    document download passes stored document BYTES as the path, GHSA-xgxv-36g2-hq5g).
"""

from utils.api import *


class CVI_1017(SingleRuleMixin):
    """
    PHP Path Traversal / Arbitrary File Operations
    """

    def __init__(self):

        self.svid = 1017
        self.language = "php"
        self.author = "Kunlun-M"
        self.vulnerability = "Path Traversal"
        self.description = "文件操作函数（copy/rename/unlink/mkdir/file_put_contents等）的路径参数包含用户可控数据，可能导致路径遍历或任意文件操作。"
        self.level = 7

        # 部分配置
        self.match_mode = "function-param-regex"
        # Fix 222 (CVE-2025-55343 Quipux 回归): move_uploaded_file 此前只列在
        # 文档行（superset of CVI_1016）却没进 match/vul_function——Fix 191e 的
        # 1016 否决闸（非 $_FILES 起源跳过 1016 提名）生效后，目标路径携带
        # request 数据的任意写（Quipux adm_solicitud_grabar_anexo:128/156/189
        # $codigoCiuAr=limpiar_sql($_GET[codigo])、grabar_usuario:284
        # $_POST[extarch] 扩展名任意，均 CVE-2025-55343 ground truth tp）无规则
        # 接盘→整体沉默。补上 move_uploaded_file：路径面走本规则（_PATH_SINK_INDEX
        # arg1 目标路径），上传面（$_FILES 文件名/扩展名）仍由 CVI_1016 报出。
        self.match = r"copy\s*\(|rename\s*\(|unlink\s*\(|mkdir\s*\(|rmdir\s*\(|file_put_contents\s*\(|file_get_contents\s*\(|fopen\s*\(|fwrite\s*\(|fputs\s*\(|readfile\s*\(|file\s*\(|touch\s*\(|chmod\s*\(|chown\s*\(|link\s*\(|symlink\s*\(|BinaryFileResponse\s*\(|move_uploaded_file\s*\("
        self.vul_function = ["mkdir", "rmdir", "unlink", "rename", "copy", "file_put_contents", "fopen", "fwrite", "fputs", "chmod", "chown", "chgrp", "get_contents", "BinaryFileResponse", "move_uploaded_file"]

    def main(self, regex_string, sink_args=None):
        """
        regex string input
        :regex_string: regex match string
        :return:
        """
        pass
