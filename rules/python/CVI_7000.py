# -*- coding: utf-8 -*-
from utils.api import *

class CVI_7000(SingleRuleMixin):
    """
    Python 命令注入
    匹配 os.system/os.popen/subprocess.*/commands.* 等
    """
    def __init__(self):
        self.svid = 7000
        self.language = "python"
        self.vulnerability = "命令注入"
        self.description = "使用了可能执行系统命令的函数，可能导致命令注入"
        self.level = 8
        self.match_mode = "function-param-regex"
        self.match = r"os\.system|os\.popen|subprocess\.call|subprocess\.run|subprocess\.Popen|subprocess\.check_output|subprocess\.check_call|subprocess\.getoutput|subprocess\.getstatusoutput|commands\.getoutput|commands\.getstatusoutput|asyncio\.create_subprocess_exec|asyncio\.create_subprocess_shell|anyio\.open_process|anyio\.run_process"
        self.vul_function = [
            "os.system", "os.popen",
            "subprocess.call", "subprocess.run", "subprocess.Popen",
            "subprocess.check_output", "subprocess.check_call",
            "subprocess.getoutput", "subprocess.getstatusoutput",
            "commands.getoutput", "commands.getstatusoutput",
            # Fix 194b (CVE-2026-5366 Prefect <=3.6.24): the async / anyio
            # process-spawn APIs.  Prefect's GitRepository hands a
            # tenant-controlled git argv to run_process -> open_process ->
            # anyio.open_process / asyncio.create_subprocess_exec(*command)
            # (utilities/processutils.py); none of the os/subprocess names
            # above ever appear on that path.  Same exec semantics
            # (argv list; the *_shell variants take a command string).
            "asyncio.create_subprocess_exec", "asyncio.create_subprocess_shell",
            "anyio.open_process", "anyio.run_process",
            # Short names for graph sink matching (Python normalizer uses
            # method short name, not qualified module.method)
            "system", "popen",
        ]

    def main(self, regex_string, sink_args=None):
        """
        Graph-based filtering: filter hardcoded constant string arguments.
        os.system('ls -la') -> False (const)
        os.system(cmd) -> None (variable)
        """
        if sink_args:
            if len(sink_args) >= 1:
                arg0 = sink_args[0]
                # const/string literal → hardcoded command, not dangerous
                if arg0.get('label') == 'const' or arg0.get('type') in ('string', 'constant'):
                    return False
            return None

        # Regex fallback
        if not regex_string:
            return None
        # Fix 194b: async / anyio process-spawn APIs join the regex fallback.
        match = re.search(r'(?:os\.system|os\.popen|subprocess\.[\w]+|commands\.[\w]+|asyncio\.create_subprocess_\w+|anyio\.(?:open|run)_process)\s*\((.*)\)', regex_string, re.I)
        if not match:
            return None
        arg = match.group(1).strip()
        if re.match(r'^[\'\"](.*?)[\'\"]$', arg):
            return False
        if re.match(r'^f[\'\"](.*?)[\'\"]$', arg):
            if '{' not in arg:
                return False
        return None
