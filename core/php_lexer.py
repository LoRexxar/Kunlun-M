"""为每次 PHP 解析或分词创建独立的词法状态栈。"""

from phply.phplex import lexer


class PhpLexerUnderflow(Exception):
    """词法器尝试退出不存在的状态。"""


class _StateStack(list):
    def pop(self, index=-1):
        if not self:
            raise PhpLexerUnderflow("PHP 词法状态栈为空")
        return super().pop(index)


def new_php_lexer():
    # PLY 3.11 浅复制词法器，直接使用 clone 会和其他文件共用状态栈。
    stream = lexer.clone()
    stream.lexer.lexstatestack = _StateStack()
    return stream
