"""为每次 PHP 解析或分词创建独立的词法状态栈。"""

import re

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


def quoted_literal(token):
    """从单个原始引号词法单元恢复 PHP 字节串。非 UTF-8 键不猜测。"""
    if token.startswith(('b', 'B')):
        token = token[1:]
    quote = token[0]
    if quote not in ("'", '"') or len(token) < 2 or token[-1] != quote:
        raise ValueError
    return _text_bytes(token[1:-1], quote).decode('utf8')


def _text_bytes(text, quote):
    result = bytearray()
    escapes = {'n': '\n', 'r': '\r', 't': '\t', 'v': '\v', 'e': '\x1b', 'f': '\f', '$': '$'}
    i = 0
    while i < len(text):
        ch = text[i]
        i += 1
        if ch == quote:
            raise ValueError
        if ch != '\\':
            result.extend(ch.encode())
            continue
        if i == len(text):
            raise ValueError
        ch = text[i]
        i += 1
        if ch in (quote, '\\'):
            result.extend(ch.encode())
        elif quote == "'":
            result.extend(('\\' + ch).encode())
        elif ch in escapes:
            result.extend(escapes[ch].encode())
        elif ch == 'u' and text.startswith('{', i):
            end = text.index('}', i)
            digits = text[i + 1:end]
            if not re.fullmatch('[0-9a-fA-F]+', digits):
                raise ValueError
            result.extend(chr(int(digits, 16)).encode())
            i = end + 1
        elif ch in '01234567':
            digits = re.match('[0-7]{1,3}', text[i - 1:i + 2])[0]
            result.append(int(digits, 8) & 255)
            i += len(digits) - 1
        elif ch in 'xX' and (digits := re.match('[0-9a-fA-F]{1,2}', text[i:i + 2])):
            result.append(int(digits[0], 16))
            i += len(digits[0])
        else:
            result.extend(('\\' + ch).encode())
    return bytes(result)


def _double_text(parts, reduce):
    """只接管双引号内的原始文本，保留插值表达式的拼接顺序和位置。"""
    from phply.phpast import BinaryOp

    if not getattr(parts.slice[2], 'double_text', False):
        return reduce(parts)
    try:
        raw = _text_bytes(parts[2], '"')
    except (ValueError, OverflowError):
        # 无效码位不能落入第三方的宽松转义归约。
        parts.lexer.invalid_escape_line = parts.lineno(2)
        parts[0] = ''
        return
    try:
        value = raw.decode('utf8')
    except UnicodeDecodeError:
        value = raw
    if len(parts) == 4 or parts[1] == '':
        parts[0] = value
    else:
        parts[0] = BinaryOp('.', parts[1], value, lineno=parts.lineno(2))


def binary_prefix(prefix, quote):
    """二进制前缀必须与引号在同一原文中紧邻。"""
    return (prefix is not None and prefix.type == 'STRING' and prefix.value in ('b', 'B')
            and quote is not None and quote.type in ('CONSTANT_ENCAPSED_STRING', 'QUOTE')
            and prefix.lexpos + 1 == quote.lexpos)


def bind_literals(parser, stream, source):
    """连续前缀在分词时合并，剩余名字加引号不能走宽松的标量归约。"""
    from copy import copy

    stream.literal_spans = {}
    group_literal_offsets(stream)
    parser.productions = list(parser.productions)
    for i, rule in enumerate(parser.productions):
        # 仅允许取字产生式消费虚拟左括号，真实调用和控制结构必须来自源码。
        symbols = rule.str.split()[2:]
        if 'LPAREN' in symbols and rule.str != 'variable -> LPAREN expr RPAREN LBRACKET dim_offset RBRACKET':
            slots = tuple(j for j, symbol in enumerate(symbols, 1) if symbol == 'LPAREN')

            def reduce_parentheses(parts, reduce=rule.callable, positions=slots):
                for pos in positions:
                    if getattr(parts.slice[pos], 'literal_group', False):
                        stream.invalid_literal_line = parts.lineno(pos)
                reduce(parts)

            local = copy(rule)
            local.callable = reduce_parentheses
            parser.productions[i] = local
            continue
        if rule.str in ('encaps_list -> encaps_list ENCAPSED_AND_WHITESPACE',
                         'static_scalar -> QUOTE ENCAPSED_AND_WHITESPACE QUOTE'):
            local = copy(rule)
            local.callable = lambda parts, reduce=rule.callable: _double_text(parts, reduce)
            parser.productions[i] = local
            continue
        assignment = rule.str == 'expr -> variable EQUALS expr'
        if not assignment and rule.str not in (
                'scalar -> STRING QUOTE encaps_list QUOTE',
                'common_scalar -> STRING CONSTANT_ENCAPSED_STRING'):
            continue

        def reduce_literal(parts, reduce=rule.callable, assign=assignment):
            reduce(parts)
            if not assign:
                stream.invalid_literal_line = parts.lineno(1)
            elif isinstance(parts[3], (str, bytes)):
                span = stream.literal_spans.get(parts.lexpos(3))
                if span:
                    start, end = span
                    parts[0].literal_origin = parts.lineno(3), start, source[start:end]

        local = copy(rule)
        local.callable = reduce_literal
        parser.productions[i] = local


def group_literal_offsets(stream):
    """只给完整引号串的直接下标补语法分组，不改原文或原词法单元。"""
    from copy import copy

    read = stream.token

    def tokens():
        token = read()
        while token is not None:
            prefix = None
            if token.type == 'STRING' and token.value in ('b', 'B'):
                prefix, token = token, read()
                if not binary_prefix(prefix, token):
                    yield prefix
                    continue
            if token.type == 'CONSTANT_ENCAPSED_STRING':
                literal = [token]
                token = read()
            elif token.type == 'QUOTE' and stream.current_state() == 'quoted':
                literal = [token]
                # 引号内的变量与花括号可进入更深的词法状态，内层引号不能结束外层串。
                depth = len(stream.lexer.lexstatestack)
                token = read()
                while token is not None:
                    if token.type == 'ENCAPSED_AND_WHITESPACE' and stream.current_state() == 'quoted':
                        # 同一连续文本需先合并原始字节，不能分段解码多字节字符。
                        last = literal[-1]
                        if getattr(last, 'double_text', False) and last.lexpos + len(last.value) == token.lexpos:
                            last.value += token.value
                            token = read()
                            continue
                        token.double_text = True
                    literal.append(token)
                    if token.type == 'QUOTE' and len(stream.lexer.lexstatestack) < depth:
                        break
                    token = read()
                if token is None:
                    yield from literal
                    return
                token = read()
            else:
                yield token
                token = read()
                continue

            if prefix is not None or literal[0].type == 'QUOTE':
                stream.literal_spans[literal[0].lexpos] = (
                    (prefix or literal[0]).lexpos, literal[-1].lexpos + len(literal[-1].value))
            if token is None or token.type != 'LBRACKET':
                yield from literal
                continue
            left, right = copy(literal[0]), copy(literal[-1])
            left.literal_group = True
            left.type, left.value = 'LPAREN', '('
            right.type, right.value = 'RPAREN', ')'
            right.lexpos += len(literal[-1].value)
            yield left
            yield from literal
            yield right

    grouped = tokens()
    stream.token = lambda: next(grouped, None)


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


class _MemberDimension(tuple):
    """属性链先归约成维度元组，稍后才创建 ArrayOffset。"""


def _bind_member_spans(node, properties):
    # 最后一个属性是树的最外层，各层维度同样逆序展开。
    for _, dims in reversed(properties):
        for dim in reversed(dims):
            if isinstance(dim, _MemberDimension):
                node.offset_span = dim.span
            node = node.node
        node = node.node


def bind_array_literals(parser):
    """本次归约的定界符和逗号只属于本层数组，嵌套表达式另行归约。"""
    from copy import copy
    from phply.phpast import ArrayOffset

    def pair(parts, reduce):
        reduce(parts)
        previous = parts.slice[1]
        commas = getattr(previous, 'array_commas', [])
        for symbol in parts.slice[1:]:
            if symbol.type == 'COMMA':
                commas.append(symbol.lexpos)
        parts.slice[0].array_commas = commas
        entry = parts[0][-1]
        if entry is not None:
            entry.array_index = len(parts[0]) - 1
            entry.arrow_pos = next((s.lexpos for s in parts.slice[1:] if s.type == 'DOUBLE_ARROW'), None)

    def contents(parts, reduce):
        reduce(parts)
        parts.slice[0].array_commas = getattr(parts.slice[1], 'array_commas', [])

    def literal(parts, reduce):
        reduce(parts)
        node = parts[0]
        if isinstance(node, ArrayOffset):
            node = node.node
        opening = 2 if parts.slice[1].type == 'ARRAY' else 1
        node.array_span = (parts.lexpos(1), parts.lexpos(opening), parts.lexpos(opening + 2))
        node.array_commas = tuple(parts.slice[opening + 1].array_commas)
        for entry in node.nodes:
            if entry is not None:
                entry.array_span = node.array_span

    parser.productions = list(parser.productions)
    for i, rule in enumerate(parser.productions):
        if rule.name in ('non_empty_array_pair_list', 'static_non_empty_array_pair_list'):
            handler = pair
        elif rule.name in ('array_pair_list', 'static_array_pair_list'):
            handler = contents
        elif rule.str in (
                'array_literal -> LBRACKET array_pair_list RBRACKET',
                'expr -> ARRAY LPAREN array_pair_list RPAREN',
                'variable -> ARRAY LPAREN array_pair_list RPAREN LBRACKET dim_offset RBRACKET',
                'static_scalar -> ARRAY LPAREN static_array_pair_list RPAREN',
                'static_scalar -> LBRACKET static_array_pair_list RBRACKET'):
            handler = literal
        else:
            continue
        local = copy(rule)
        local.callable = lambda parts, apply=handler, reduce=rule.callable: apply(parts, reduce)
        parser.productions[i] = local


def bind_array_offsets(parser):
    """只包装当前解析器的取键归约，记录左右括号在原文中的位置。"""
    from copy import copy
    from phply.phpast import ArrayOffset

    grouped = 'variable -> LPAREN expr RPAREN LBRACKET dim_offset RBRACKET'
    parser.productions = list(parser.productions)
    for i, rule in enumerate(parser.productions):
        symbols = rule.str.split()[2:]
        direct = 'LBRACKET' in symbols and (
            'dim_offset' in symbols or rule.name == 'encaps_var')
        member = rule.name in ('expr', 'member_chain', 'call_member_chain') and 'object_property' in symbols
        if not direct and not member:
            continue
        bracket = symbols.index('LBRACKET') + 1 if direct else None

        def reduce_offset(parts, reduce=rule.callable, slot=bracket, production=rule.str,
                          has_member=member, chain='variable_properties' in symbols):
            reduce(parts)
            node = parts[0]
            if slot:
                span = (parts.lexpos(slot), parts.lexpos(slot + 2))
                if production.startswith('object_dim_list ->'):
                    dim = _MemberDimension(node[-1])
                    dim.span = span
                    node[-1] = dim
                    return
                if isinstance(node, ArrayOffset):
                    if production == grouped:
                        node.expr = parts[5]
                    node.offset_span = span
                    node = node.node
            if has_member:
                properties = [parts[3]]
                if chain:
                    properties.extend(prop for prop, _ in parts[5])
                _bind_member_spans(node, properties)

        local = copy(rule)
        local.callable = reduce_offset
        parser.productions[i] = local


def bind_call_arguments(parser):
    """只约束本解析器的调用列表，空列表或已带尾逗号的列表不能再接逗号。"""
    from copy import copy

    recursive = 'function_call_parameter_list -> function_call_parameter_list COMMA'
    parser.productions = list(parser.productions)
    for i, rule in enumerate(parser.productions):
        if rule.str not in (recursive, recursive + ' function_call_parameter'):
            continue

        def reduce_arguments(parts, reduce=rule.callable):
            # PLY 会自行捕获归约中的 SyntaxError，交给入口在解析后报告。
            if not parts[1] or getattr(parts.slice[1], 'trailing_comma', False):
                parts.lexer.missing_argument_line = parts.lineno(2)
            reduce(parts)
            parts.slice[0].trailing_comma = len(parts) == 3

        local = copy(rule)
        local.callable = reduce_arguments
        parser.productions[i] = local
