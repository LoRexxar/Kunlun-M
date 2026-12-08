# -*- coding: utf-8 -*-
from utils.api import *

class CVI_7001(SingleRuleMixin):
    """
    Python 代码执行
    匹配 eval/exec/compile/__import__ 等
    """
    def __init__(self):
        self.svid = 7001
        self.language = "python"
        self.vulnerability = "代码执行"
        self.description = "使用了可能执行动态代码的函数，可能导致代码注入"
        self.level = 8
        self.match_mode = "function-param-regex"
        self.match = r"eval|exec|compile|__import__|ast\.literal_eval|importlib\.import_module"
        # Fix 195a (CVE-2026-10561 Langflow): langchain_experimental's
        # PythonREPL.run is the exec sink behind Langflow's "Python
        # Interpreter" component (``python_repl = PythonREPL(_globals=...)``
        # then ``python_repl.run(self.python_code)``); the engine derives the
        # module-qualified name from the call file's from-import (Fix 134/195a
        # typed receiver).  Qualified-only: a bare ``run`` never binds.
        self.vul_function = [
            "eval", "exec", "compile", "__import__", "import_module",
            "langchain_experimental.utilities.PythonREPL.run",
        ]

    def main(self, regex_string, sink_args=None):
        pass
