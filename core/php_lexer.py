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


def bind_nullsafe(parser):
    """赋值和拼接右端优先读成员，右括号仍按原语法归约。"""
    token = 'NULLSAFE_OBJECT_OPERATOR'
    shifts = {(row[token], row['OBJECT_OPERATOR']) for row in parser.action.values()
              if (row.get(token) or 0) > 0}
    if len(shifts) != 1:
        raise ValueError('无法确定空安全成员的移进状态')
    shift, ordinary = shifts.pop()
    parser.action = parser.action.copy()
    for state, row in parser.action.items():
        action = row.get(token)
        if action and action < 0:
            rule = parser.productions[-action]
            if rule.name == 'expr' and (rule.str.endswith(' EQUALS expr')
                                        or rule.str == 'expr -> expr CONCAT expr'):
                parser.action[state] = {**row, token: shift, 'OBJECT_OPERATOR': ordinary}


def preserve_short_ternary(parser):
    """解析器会将条件复制到省略的真分支，按产生式还原缺席。"""
    from copy import copy
    parser.productions = list(parser.productions)
    for i, rule in enumerate(parser.productions):
        if " QUESTION COLON " in rule.str:
            def reduce_short(parts, reduce=rule.callable):
                reduce(parts)
                parts[0].iftrue = None
            local = copy(rule)
            local.callable = reduce_short
            parser.productions[i] = local


def bind_array_offsets(parser):
    """仅在当前解析器修正括号容器的下标槽，原归约仍负责容器和行号。"""
    from copy import copy

    parser.productions = list(parser.productions)
    for i, rule in enumerate(parser.productions):
        if rule.str == 'variable -> LPAREN expr RPAREN LBRACKET dim_offset RBRACKET':
            def reduce_group(parts, reduce=rule.callable):
                reduce(parts)
                parts[0].expr = parts[5]
            local = copy(rule)
            local.callable = reduce_group
            parser.productions[i] = local
