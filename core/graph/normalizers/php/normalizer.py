"""PHP AST Normalizer — maps phply AST nodes to UnifiedNode / UnifiedEdge.

Converts PHP source parsed by phply into the unified intermediate
representation used by the AST graph engine.  Each PHP file produces:
  - 1 file node
  - N class/function/import/dependency nodes (top-level declarations)
  - M operator/branch/return/identifier/const nodes (statement/expression level)
  - edges: own, ast, use, member, crg, frg
"""

from __future__ import annotations

from collections import defaultdict
import hashlib
import json
import os
import re
from typing import Any

from phply.phpparse import make_parser
from phply.phplex import lexer
from phply import phpast

from core.graph.semantic_contract import array_operand
from core.graph.node_edge_schema import (
    NodeLabel,
    EdgeLabel,
    UnifiedNode,
    UnifiedEdge,
    ClassType,
    FunctionType,
    OperatorType,
    BranchType,
    ImportType,
    IdentifierType,
    ConstType,
    CgCallType,
    AstRole,
    MemberAccessType,
    CrgType,
    FrgType,
)

__all__ = ["Normalizer"]


# ---------------------------------------------------------------------------
# phply node type → unified label mapping
# ---------------------------------------------------------------------------

_CLASS_NODES = {
    "Class", "Interface", "Trait", "Enum",
}

_FUNCTION_NODES = {
    "Function", "Method", "Closure", "ArrowFunction",
}

_CALL_NODES = {
    "FunctionCall", "MethodCall", "StaticMethodCall",
    "NullsafeMethodCall",
}

_BRANCH_NODES = {
    "If", "ElseIf", "Else", "TernaryOp",
    "For", "While", "Foreach", "DoWhile",
    "Switch", "Case", "Default",
    "Try", "Catch", "Finally",
    "Match",
}

_IMPORT_NODES = {
    "Include", "Require", "UseDeclaration", "UseDeclarations",
}

_OPERATOR_NODES = {
    "Assignment", "AssignOp",
    "BinaryOp", "UnaryOp", "PostIncDecOp", "PreIncDecOp",
    "New", "Cast", "Throw", "Yield",
    "Break", "Continue",
    "Echo", "Print",
    "Eval", "Silence", "IsSet", "Empty", "Unset",
    "Clone", "Exit",
    "ListAssignment",
}


# ---------------------------------------------------------------------------
# Normalizer
# ---------------------------------------------------------------------------

_OUTPUT_SLOT = re.compile(r'%%|%(?:([1-9]\d{0,2})\$)?([ds])', re.ASCII)


def _trim_literal(value, literal):
    """只认单参直接调用。变量值须由紧邻的同块赋值提供。"""
    if (not isinstance(value, phpast.FunctionCall) or value.name != 'trim'
            or len(value.params) != 1 or not isinstance(value.params[0], phpast.Parameter)
            or value.params[0].is_ref):
        return False
    arg = value.params[0].node
    return isinstance(arg, str) or (literal is not None and isinstance(arg, phpast.Variable)
                                    and arg.name == literal)


def _literal_predecessors(statements):
    for prev, stmt in zip(statements, statements[1:]):
        if (not isinstance(prev, phpast.Assignment) or prev.is_ref
                or not isinstance(prev.expr, str) or not isinstance(prev.node, phpast.Variable)
                or not isinstance(prev.node.name, str)):
            continue
        if isinstance(stmt, phpast.Echo) and len(stmt.nodes) == 1:
            yield id(stmt.nodes[0]), prev.node.name
        elif isinstance(stmt, phpast.Print):
            yield id(stmt.node), prev.node.name


def _plain_properties(cls, classes):
    """沿本文件的父类声明核对普通公开属性。缺失父类和生命周期方法均不作证明。"""
    fields = set()
    seen = set()
    while cls:
        if cls.name in seen or cls.type or cls.implements or cls.traits:
            return None
        seen.add(cls.name)
        for group in cls.nodes:
            if isinstance(group, phpast.Method):
                # 未调用的普通方法和公开属性读取时不会触发的 __get 不影响值。
                name = group.name.lower()
                if name == cls.name.lower() or (name.startswith('__') and name != '__get'):
                    return None
                continue
            if (not isinstance(group, phpast.ClassVariables) or group.modifiers != ['public']
                    or group.property_type or group.hooks):
                return None
            for field in group.nodes:
                if field.initial is not None and not isinstance(field.initial, str):
                    return None
                fields.add(field.name)
        if not cls.extends:
            return fields
        cls = classes.get(cls.extends)
    return None


_RESERVED_VARIABLES = {'$this', '$GLOBALS', '$_GET', '$_POST', '$_REQUEST', '$_COOKIE',
                       '$_FILES', '$_SERVER', '$_ENV', '$_SESSION'}


def _fixed_display(expr, selector, fixed_member=None):
    """只允许无改写的选择及固定文字组合。检查每个显示位置，选择条件不充当文字。"""
    pending = [expr]
    seen_member = False
    while pending:
        part = pending.pop()
        if isinstance(part, str):
            continue
        if fixed_member and fixed_member(part):
            seen_member = True
            continue
        if isinstance(part, phpast.BinaryOp) and part.op == '.':
            pending.extend((part.left, part.right))
        elif (isinstance(part, phpast.TernaryOp) and part.iftrue is not None
              and part.iftrue is not part.expr and selector(part.expr)):
            pending.extend((part.iftrue, part.iffalse))
        elif (isinstance(part, phpast.FunctionCall) and _sprintf_slots(part, check_format=True)
              and '\\' not in part.params[0].node):
            pending.extend(p.node for p in part.params[1:])
        else:
            return False
    return fixed_member is None or seen_member


def _simple_selector(expr):
    return ((isinstance(expr, phpast.Variable) and isinstance(expr.name, str))
            or (isinstance(expr, phpast.ArrayOffset) and isinstance(expr.expr, str)
                and isinstance(expr.node, phpast.Variable) and expr.node.name in ('$_GET', '$_POST')))


def _local_caption_calls(nodes):
    """仅核对全局直接声明、单一返回的小函数。全图重名由读取证明时排除。"""
    captions = {}
    for fn in nodes:
        if (not isinstance(fn, phpast.Function) or fn.is_ref or not fn.name.isascii()
                or len(fn.nodes) not in (1, 2) or not isinstance(fn.nodes[-1], phpast.Return)
                or any(p.is_ref for p in fn.params)):
            continue
        names = {p.name for p in fn.params}

        def parameter(v):
            return isinstance(v, phpast.Variable) and isinstance(v.name, str) and v.name in names

        value = fn.nodes[-1].node
        if len(fn.nodes) == 2:
            # 只接受先存新局部量再原样返回；不跨语句推演调用、引用或改写。
            prev = fn.nodes[0]
            if not (isinstance(prev, phpast.Assignment) and not prev.is_ref
                    and isinstance(value, phpast.Variable) and isinstance(value.name, str)
                    and value.name not in names and value.name not in _RESERVED_VARIABLES
                    and isinstance(prev.node, phpast.Variable) and prev.node.name == value.name):
                continue
            value = prev.expr
        if _fixed_display(value, parameter):
            captions[fn.name.lower()] = len(fn.params)

    def caption(call):
        if not isinstance(call, phpast.FunctionCall) or not isinstance(call.name, str):
            return None
        name = call.name.removeprefix('\\').lower()
        if (call.name.isascii() and captions.get(name) == len(call.params)
                and all(isinstance(p, phpast.Parameter) and not p.is_ref for p in call.params)):
            return name

    outputs = {}
    if captions:
        for block in [nodes] + [fn.nodes for fn in nodes if isinstance(fn, phpast.Function)]:
            for i, stmt in enumerate(block):
                if isinstance(stmt, phpast.Echo) and len(stmt.nodes) == 1:
                    value = stmt.nodes[0]
                elif isinstance(stmt, phpast.Print):
                    value = stmt.node
                else:
                    continue
                assigned = None
                if i:
                    prev = block[i - 1]
                    if (isinstance(prev, phpast.Assignment) and not prev.is_ref
                            and isinstance(prev.node, phpast.Variable) and isinstance(prev.node.name, str)
                            and prev.node.name not in _RESERVED_VARIABLES):
                        if isinstance(value, phpast.Variable) and value.name == prev.node.name:
                            value = prev.expr
                        elif caption(prev.expr):
                            # 整体显示仍须逐槽核对，其他变量不能借用这个返回值。
                            assigned = prev.node.name
                names = set()

                def fixed_call(part):
                    stored = assigned and isinstance(part, phpast.Variable) and part.name == assigned
                    name = caption(prev.expr if stored else part)
                    if name:
                        # 另一次调用的实参可能改写暂存变量，不能组合两种证明。
                        names.add((name, bool(stored)))
                        return True

                # 整个显示表达式只依赖一种可在图上核对唯一性的本地函数。
                if _fixed_display(value, _simple_selector, fixed_call) and len(names) == 1:
                    outputs[id(stmt)] = names.pop()[0]
    return outputs


def _isolated_property_labels(statements, classes, empty_functions, params=()):
    """仅适用于独立入口或无引用参数的局部作用域。"""
    reserved = set(_RESERVED_VARIABLES)
    reserved.update(p.name for p in params)
    objects = {}
    strings = {}
    unused = set()
    writes = {}
    labels = set()

    def member(prop):
        if (isinstance(prop, phpast.ObjectProperty) and isinstance(prop.node, phpast.Variable)
                and isinstance(prop.node.name, str)):
            name = prop.name
            if isinstance(name, phpast.Variable) and isinstance(name.name, str):
                name = strings.get(name.name)
            instance = objects.get(prop.node.name)
            if instance and isinstance(name, str) and '$' + name in instance[1]:
                return instance[0], name

    def fixed_member(part):
        key = member(part)
        return key and writes.get(key, True)

    def simple_input(value):
        if isinstance(value, phpast.ArrayOffset) and isinstance(value.expr, str):
            value = value.node
        return (isinstance(value, phpast.Variable) and isinstance(value.name, str)
                and value.name not in objects and value.name not in unused)

    for stmt in statements:
        if (isinstance(stmt, phpast.FunctionCall) and isinstance(stmt.name, str)
                and stmt.name.isascii() and empty_functions.get(stmt.name.lower()) == len(stmt.params)
                and all(isinstance(p, phpast.Parameter) and not p.is_ref
                        and isinstance(p.node, phpast.Variable) and isinstance(p.node.name, str)
                        and p.node.name in objects for p in stmt.params)):
            continue
        if isinstance(stmt, phpast.If) and simple_input(stmt.expr) and not stmt.elseifs and not stmt.else_:
            # 仅允许把已固定的属性切换为字面量，两个出口仍为固定文案。
            body = stmt.node.nodes if isinstance(stmt.node, phpast.Block) else [stmt.node]
            for write in body:
                if (not isinstance(write, phpast.Assignment) or write.is_ref
                        or not isinstance(write.expr, str) or not member(write.node)
                        or not writes.get(member(write.node), True)):
                    return set()
            continue
        if isinstance(stmt, phpast.Assignment):
            target, value = stmt.node, stmt.expr
            if isinstance(target, phpast.Variable):
                if (not isinstance(target.name, str) or target.name in reserved
                        or target.name in unused or target.name in strings):
                    return set()
                if isinstance(value, phpast.New) and not stmt.is_ref:
                    if value.params or not isinstance(value.name, str) or not classes.get(value.name):
                        return set()
                    # 普通对象赋值共享实例；再次 new 只替换当前变量所指的实例。
                    objects[target.name] = (id(value), classes[value.name])
                elif (not stmt.is_ref and isinstance(value, phpast.Variable)
                      and isinstance(value.name, str) and value.name in objects):
                    objects[target.name] = objects[value.name]
                elif target.name in objects:
                    return set()
                elif isinstance(value, str) and not stmt.is_ref:
                    strings[target.name] = value
                elif (member(value) if stmt.is_ref else _simple_selector(value)):
                    # 无关输入或属性引用只能赋给未使用的新局部名，后续改写仍退出。
                    unused.add(target.name)
                else:
                    return set()
                continue
            if stmt.is_ref:
                return set()
            key = member(target)
            # 未绑定的局部字段名只写入字面量。无论命中哪个公开属性，
            # 已知固定的值仍固定，原先的动态值则不能据此改判。
            if (not key and isinstance(value, str) and isinstance(target, phpast.ObjectProperty)
                    and isinstance(target.node, phpast.Variable) and isinstance(target.node.name, str)
                    and target.node.name in objects and isinstance(target.name, phpast.Variable)
                    and isinstance(target.name.name, str) and target.name.name not in reserved
                    and target.name.name not in objects and target.name.name not in unused
                    and target.name.name not in strings):
                continue
            if not key:
                return set()
            # 普通变量或直接下标只作为非固定值保留，不推导来源，也不允许转交对象。
            if not isinstance(value, str) and not simple_input(value):
                return set()
            writes[key] = isinstance(value, str)
            continue
        if isinstance(stmt, phpast.Echo) and len(stmt.nodes) == 1:
            value = stmt.nodes[0]
        elif isinstance(stmt, phpast.Print):
            value = stmt.node
        else:
            return set()
        if _fixed_display(value, _simple_selector, fixed_member):
            labels.add(id(stmt))
        elif not isinstance(value, str) and not member(value):
            return set()
    return labels


def _top_level_property_labels(nodes, classes):
    """顶层变量可能共享引用。只认普通属性写入字面量后紧接的同一属性读取。"""
    objects = set()
    common = None
    last = None
    labels = set()

    def member(expr):
        if (isinstance(expr, phpast.ObjectProperty) and isinstance(expr.node, phpast.Variable)
                and isinstance(expr.node.name, str) and expr.node.name in objects
                and isinstance(expr.name, str) and '$' + expr.name in common):
            return expr.node.name, expr.name

    for stmt in nodes:
        previous, last = last, None
        if isinstance(stmt, (phpast.Class, phpast.Function)):
            continue
        if isinstance(stmt, phpast.Assignment) and not stmt.is_ref:
            target, value = stmt.node, stmt.expr
            if isinstance(target, phpast.Variable) and isinstance(value, phpast.New):
                if (not isinstance(target.name, str) or target.name in _RESERVED_VARIABLES
                        or value.params or not isinstance(value.name, str) or not classes.get(value.name)):
                    break
                objects.add(target.name)
                # 任一新建赋值都可能替换先前变量，只接受所有候选类共有的公开属性。
                fields = classes[value.name]
                common = fields if common is None else common & fields
                continue
            key = member(target)
            if not key:
                break
            if isinstance(value, str):
                last = key
            elif not (isinstance(value, phpast.ArrayOffset) and isinstance(value.expr, str)
                      and isinstance(value.node, phpast.Variable) and value.node.name in ('$_GET', '$_POST')):
                break
            continue
        if isinstance(stmt, phpast.Echo) and len(stmt.nodes) == 1:
            value = stmt.nodes[0]
        elif isinstance(stmt, phpast.Print):
            value = stmt.node
        else:
            break
        if previous and _fixed_display(value, _simple_selector, lambda part: member(part) == previous):
            labels.add(id(stmt))
        # 其他输出可能触发对象转换，不再假设接下来的变量状态。
        else:
            break
    return labels


def _literal_method_labels(block, classes):
    """只认新建普通对象后紧接的单次调用，方法本身必须直接返回字面量。"""
    for previous, stmt in zip(block, block[1:]):
        if isinstance(stmt, phpast.Echo) and len(stmt.nodes) == 1:
            call = stmt.nodes[0]
        elif isinstance(stmt, phpast.Print):
            call = stmt.node
        else:
            continue
        if not (isinstance(call, phpast.MethodCall) and isinstance(call.name, str)
                and isinstance(call.node, phpast.Variable) and isinstance(call.node.name, str)
                and call.node.name not in _RESERVED_VARIABLES
                and isinstance(previous, phpast.Assignment) and not previous.is_ref
                and isinstance(previous.node, phpast.Variable) and previous.node.name == call.node.name
                and isinstance(previous.expr, phpast.New) and not previous.expr.params
                and isinstance(previous.expr.name, str)):
            continue
        cls = classes.get(previous.expr.name)
        if not cls or cls.extends or _plain_properties(cls, classes) is None:
            continue
        for method in cls.nodes:
            if (isinstance(method, phpast.Method) and method.name == call.name
                    and method.modifiers in ([], ['public']) and not method.is_ref
                    and len(method.params) == len(call.params) and not any(p.is_ref for p in method.params)
                    and method.nodes and len(method.nodes) == 1 and isinstance(method.nodes[0], phpast.Return)
                    and isinstance(method.nodes[0].node, str)):
                yield id(stmt)


def _local_property_labels(nodes):
    """顶层共享引用与函数内新建变量分别核验。"""
    classes = {}
    for node in nodes:
        if isinstance(node, phpast.Class):
            classes[node.name] = None if node.name in classes else node
    labels, entry_labels = set(), set()
    if classes:
        labels.update(_literal_method_labels(nodes, classes))
        classes = {name: _plain_properties(cls, classes) for name, cls in classes.items()}
        empty_functions = {fn.name.lower(): len(fn.params) for fn in nodes
                           if isinstance(fn, phpast.Function) and fn.name.isascii() and not fn.nodes
                           and not fn.is_ref and not any(p.is_ref for p in fn.params)}
        labels.update(_top_level_property_labels(nodes, classes))
        executable = (n for n in nodes if not isinstance(n, (phpast.Class, phpast.Function)))
        entry_labels = _isolated_property_labels(executable, classes, empty_functions)
        for node in nodes:
            if isinstance(node, phpast.Function) and not node.is_ref and not any(p.is_ref for p in node.params):
                labels.update(_isolated_property_labels(node.nodes, classes, empty_functions, node.params))
    return labels, entry_labels


def _choice_output_kind(expr, *, formatted=False):
    """检查所有可显示的分支。条件只负责选择，简写条件本身也会显示。"""
    def integer(value):
        return (type(value) is int
                or (isinstance(value, phpast.UnaryOp) and value.op in ('+', '-')
                    and type(value.expr) is int)
                or (isinstance(value, phpast.Cast) and value.type in ('int', 'integer')))

    def numeric_branch(value):
        # 只证明一层双整数运算。溢出时结果可为浮点数，仍然是数值。
        return integer(value) or (
            isinstance(value, phpast.BinaryOp) and value.op in ('+', '-', '*')
            and integer(value.left) and integer(value.right))

    pending = [(expr, False)]
    text = number = boolean = shorthand = False
    while pending:
        part, in_choice = pending.pop()
        if isinstance(part, str):
            text |= in_choice
        elif ((isinstance(part, phpast.UnaryOp) and part.op == '!')
              or (isinstance(part, phpast.BinaryOp) and part.op == '===')
              or (isinstance(part, phpast.Cast) and part.type == 'bool')):
            # 布尔值转为字符串时只可能显示空串或 1。
            boolean = True
        elif isinstance(part, phpast.BinaryOp) and part.op == '.':
            # 拼接结果是文字。数值证明只用于三元分支本身，不能借给任意拼接项。
            text |= in_choice
            pending.extend(((part.left, False), (part.right, False)))
        elif isinstance(part, phpast.TernaryOp):
            if part.iftrue is None:
                return None
            # 部分解析器复用条件节点表示简写，保留原有数值和文案判断。
            shorthand |= isinstance(part.expr, phpast.Node) and part.iftrue is part.expr
            pending.extend(((part.iftrue, True), (part.iffalse, True)))
        elif in_choice and numeric_branch(part):
            number = True
        else:
            return None
    if shorthand and (boolean or formatted):
        return None
    if text or boolean:
        return 'mixed' if number else 'text'
    return 'numeric' if number else None


def _sprintf_slots(node, literal=None, *, complete_output=False, check_format=False):
    """仅核格式时返回全部实参，供调用方逐个验证。其余情况完整解析转换位。未知格式不下结论，空元组表示没有待追溯的字符串位。"""
    if (not isinstance(node, phpast.FunctionCall) or node.name != 'sprintf'
            or not node.params or any(not isinstance(p, phpast.Parameter) or p.is_ref
                                      for p in node.params)):
        return None
    fmt, *values = [p.node for p in node.params]
    if not isinstance(fmt, str) or not values:
        return None
    # 其他实参求值可能改写先前赋值，包括引用和有副作用的嵌套调用。
    if literal and not all(isinstance(v, (str, int, float))
                           or (isinstance(v, phpast.Variable) and isinstance(v.name, str))
                           or _trim_literal(v, literal) for v in values):
        literal = None
    used = set()
    unresolved = set()
    has_integer = False
    offset = implicit = 0
    while (offset := fmt.find('%', offset)) >= 0:
        match = _OUTPUT_SLOT.match(fmt, offset)
        if not match:
            return None
        offset = match.end()
        if match[0] == '%%':
            continue
        if match[1]:
            index = int(match[1]) - 1
        else:
            index = implicit
            implicit += 1
        if index >= len(values):
            return None
        used.add(index)
        has_integer |= match[2] == 'd'
        val = values[index]
        if match[2] == 's' and not isinstance(val, str) and not _trim_literal(val, literal):
            if not (isinstance(val, phpast.TernaryOp) and isinstance(val.iftrue, str)
                    and isinstance(val.iffalse, str)):
                unresolved.add(index + 1)
    if len(used) != len(values) or implicit not in (0, len(values)):
        return None
    if check_format:
        return tuple(values)
    # 只对整个输出复用分支证明。混合输出保留原来的全部待核位置。
    if complete_output:
        if (unresolved and '\\' not in fmt
                and all(_choice_output_kind(values[i - 1], formatted=True) for i in unresolved)):
            return ()
        return None
    if unresolved and not has_integer:
        return None
    return tuple(sorted(unresolved))


def _formatted_display(expr):
    """仅为混合格式输出补充直接可见的文字和布尔转换，不改原始回执链。"""
    parts = [expr]
    text, flags = [], []
    formatted = False
    while parts:
        part = parts.pop()
        if isinstance(part, phpast.BinaryOp) and part.op == '.':
            parts.extend((part.right, part.left))
            continue
        if isinstance(part, phpast.FunctionCall):
            slots = _sprintf_slots(part)
            if slots is None or '\\' in part.params[0].node:
                return None
            formatted = True
            parts.extend(part.params[i].node for i in reversed(slots))
            continue
        if isinstance(part, str):
            continue
        negate = isinstance(part, phpast.UnaryOp) and part.op == '!'
        value = part.expr if negate else part
        if (not isinstance(value, phpast.ArrayOffset) or not isinstance(value.node, phpast.Variable)
                or value.node.name not in ('$_GET', '$_POST') or not isinstance(value.expr, str)
                or not re.fullmatch(r'[a-zA-Z_][a-zA-Z_0-9]*', value.expr)):
            return None
        (flags if negate else text).append(f'{value.node.name}[{value.expr}]')
    if formatted and flags and text:
        note = f"直接显示文字来自 {'、'.join(text)}，{'、'.join(flags)} 取反后作为布尔值显示"
        if len(note) <= 100:
            return note


def _quoted_span(tokens, start, end, source):
    """只接受一个引号字面量及包围它的成对括号。词法器已跳过外部注释。"""
    while end - start >= 2 and tokens[start].type == 'LPAREN' and tokens[end - 1].type == 'RPAREN':
        start += 1
        end -= 1
    if start >= end:
        return None
    first, last = tokens[start], tokens[end - 1]
    if end == start + 1 and first.type == 'CONSTANT_ENCAPSED_STRING':
        stop = first.lexpos + len(first.value)
    elif (end - start >= 2 and first.type == last.type == 'QUOTE'
          and all(tokens[i].type == 'ENCAPSED_AND_WHITESPACE' for i in range(start + 1, end - 1))):
        stop = last.lexpos + 1
    else:
        return None
    return first.lexpos, source[first.lexpos:stop]


def _offset_ranges(roots, source):
    """按左括号出现顺序配对，先访问容器，再登记本层，最后访问下标。"""
    from core.php_lexer import new_php_lexer

    offsets = []

    def collect(node):
        if isinstance(node, list):
            for child in node:
                collect(child)
        elif isinstance(node, phpast.ArrayOffset):
            collect(node.node)
            offsets.append(node)
            collect(node.expr)
        elif isinstance(node, phpast.Node):
            fields = ('params', 'nodes') if isinstance(node, phpast.AnonymousClass) else node.fields
            for field in fields:
                collect(getattr(node, field))

    if not source or '[' not in source:
        return {}
    collect(roots)
    if not offsets:
        return {}
    lexer = new_php_lexer()
    lexer.input(source)
    tokens = list(iter(lexer.token, None))
    # 先配对分隔符。右括号前可能是调用、控制条件或数组声明，
    # 不能把它们和真正的连续访问放进同一个位置队列。
    closing = {'RPAREN': 'LPAREN', 'RBRACKET': 'LBRACKET', 'RBRACE': 'LBRACE'}
    stack, pairs = [], {}
    for i, tok in enumerate(tokens):
        if tok.type in closing.values():
            stack.append(i)
        elif tok.type in closing and stack and tokens[stack[-1]].type == closing[tok.type]:
            start = stack.pop()
            pairs[start] = i
            pairs[i] = start

    def lexical_base(end):
        if end < 0:
            return None
        token = tokens[end]
        if token.type == 'VARIABLE':
            return 'variable', token.value
        if token.type == 'STRING':
            if end and tokens[end - 1].type in ('OBJECT_OPERATOR', 'NULLSAFE_OBJECT_OPERATOR'):
                return 'property', ''
            return 'constant', token.value
        if end not in pairs or not pairs[end]:
            return None
        before = tokens[pairs[end] - 1]
        if token.type == 'RBRACE' and before.type in ('OBJECT_OPERATOR', 'NULLSAFE_OBJECT_OPERATOR'):
            return 'property', ''
        if token.type == 'RPAREN':
            if before.type == 'ARRAY':
                return 'array', ''
            if before.type in ('STRING', 'VARIABLE'):
                return 'call', before.value
        return None

    def native_base(base):
        if isinstance(base, phpast.Variable) and isinstance(base.name, str):
            return 'variable', base.name
        if isinstance(base, phpast.Constant) and isinstance(base.name, str):
            return 'constant', base.name.rsplit('\\', 1)[-1]
        if isinstance(base, phpast.StaticProperty) and isinstance(base.name, str):
            return 'variable', base.name
        if isinstance(base, phpast.Array):
            return 'array', ''
        if type(base).__name__ in ('ObjectProperty', 'NullsafeProperty'):
            return 'property', ''
        if type(base).__name__ in ('FunctionCall', 'MethodCall', 'StaticMethodCall', 'NullsafeMethodCall'):
            name = base.name
            if isinstance(name, phpast.Variable):
                name = name.name
            if isinstance(name, str):
                return 'call', name.rsplit('\\', 1)[-1]
        return None

    # 左括号行、容器形态和连续取键层次共同限定局部位置。
    # 同一容器的重复出现按原生遍历次序消费，局部歧义不波及其他组。
    lexical, native, chains = defaultdict(list), defaultdict(list), {}
    for i, tok in enumerate(tokens):
        if tok.type != 'LBRACKET' or i not in pairs:
            continue
        end = i - 1
        # 仅跳过表达式分组，保留调用和控制条件本身的右括号。
        while end in pairs and tokens[end].type == 'RPAREN':
            opening = pairs[end]
            if opening and tokens[opening - 1].type not in (
                    'LBRACKET', 'LPAREN', 'EQUALS', 'COMMA', 'RETURN', 'SEMI'):
                break
            end -= 1
        if end >= 0 and tokens[end].type == 'RBRACKET':
            base, level = chains.get(end, (('array', ''), -1))
            level += 1
        else:
            base, level = lexical_base(end), 0
        if base is not None:
            chains[pairs[i]] = base, level
            lexical[tok.lineno, base, level].append(tokens[i + 1:pairs[i]])
    for node in offsets:
        root, level = node.node, 0
        while isinstance(root, phpast.ArrayOffset):
            root, level = root.node, level + 1
        base = native_base(root)
        if base is not None:
            native[node.lineno, base, level].append(node)
    result = {}
    for key, nodes in native.items():
        spans = lexical.get(key, ())
        if len(nodes) == len(spans):
            result.update((id(node), span) for node, span in zip(nodes, spans))
    return result


def _offset_base(tokens, key):
    """从本层右括号回溯，核对原生下标位置后保留容器的全部词法证据。"""
    while tokens and tokens[0].type == 'LPAREN' and tokens[-1].type == 'RPAREN':
        tokens = tokens[1:-1]
    if not tokens or tokens[-1].type != 'RBRACKET':
        return []
    depth = 0
    for i in range(len(tokens) - 1, -1, -1):
        if tokens[i].type == 'RBRACKET':
            depth += 1
        elif tokens[i].type == 'LBRACKET':
            depth -= 1
            if depth == 0:
                return tokens[:i] if tokens[i + 1:-1] == key else []
    return []


def _argument_ranges(tokens):
    """只在本层参数分隔符处分割，字符串中的逗号属于词法单元。"""
    while tokens and tokens[0].type == 'LPAREN' and tokens[-1].type == 'RPAREN':
        tokens = tokens[1:-1]
    if not tokens or tokens[-1].type != 'RPAREN':
        return []
    start = next((i + 1 for i, t in enumerate(tokens) if t.type == 'LPAREN'), None)
    if start is None:
        return []
    depth = 0
    ranges = []
    for i in range(start, len(tokens) - 1):
        kind = tokens[i].type
        if kind in ('LPAREN', 'LBRACKET', 'LBRACE'):
            depth += 1
        elif kind in ('RPAREN', 'RBRACKET', 'RBRACE'):
            depth -= 1
        elif kind == 'COMMA' and depth == 0:
            ranges.append(tokens[start:i])
            start = i + 1
    if start < len(tokens) - 1:
        ranges.append(tokens[start:-1])
    return ranges


def _offset_expr(expr, tokens, source, ranges):
    if expr is None:
        return dict(kind='missing')
    if isinstance(expr, phpast.Variable) and isinstance(expr.name, str):
        return dict(kind='variable', value=expr.name)
    if isinstance(expr, phpast.FunctionCall) and isinstance(expr.name, str):
        spans = _argument_ranges(tokens)
        if len(spans) != len(expr.params):
            spans = [[] for _ in expr.params]
        args = [_offset_expr(param.node, part, source, ranges)
                if isinstance(param, phpast.Parameter) and not param.is_ref else dict(kind='unknown')
                for param, part in zip(expr.params, spans)]
        return dict(kind='call', name=expr.name, args=args)
    if isinstance(expr, phpast.ArrayOffset):
        key = ranges.get(id(expr), [])
        base = _offset_base(tokens, key)
        return dict(kind='offset', base=_offset_expr(expr.node, base, source, ranges),
                    index=_offset_expr(expr.expr, key, source, ranges))
    if type(expr) is int:
        return dict(kind='int', value=expr)
    if isinstance(expr, str):
        span = _quoted_span(tokens, 0, len(tokens), source)
        if span:
            try:
                return dict(kind='string', value=_quoted_literal(span[1]))
            except ValueError:
                pass
    return dict(kind='unknown')


def _array_heads(roots, source):
    """先按完整语法树路径对位，再由原生节点身份读取。默认值也占用自己的区间。"""
    from core.php_lexer import new_php_lexer

    if not source:
        return {}

    # 路径由外层数组、所在项序号和该项内的数组序号组成。不能用归一化访问
    # 次序代替原生结构，某些子树（例如形参默认值）并不生成图节点。
    native = {}
    counts = defaultdict(int)

    def collect(node, parent=()):
        if isinstance(node, list):
            for child in node:
                collect(child, parent)
        elif isinstance(node, phpast.Array):
            path = parent + (counts[parent],)
            counts[parent] += 1
            native[path] = node
            for index, entry in enumerate(node.nodes):
                collect(entry, path + (index,))
        elif isinstance(node, phpast.Node):
            fields = node.fields
            if isinstance(node, phpast.AnonymousClass):
                fields = ('params', 'nodes')
            for field in fields:
                collect(getattr(node, field), parent)

    collect(roots)
    if not native:
        return {}

    # lphply 将 & 和 ... 都存为 is_ref，只有词法首项能消除这个歧义。
    stream = new_php_lexer()
    stream.input(source)
    frames = []
    active = []
    lexical = {}
    occurrences = defaultdict(int)
    previous = None
    previous_line = None
    tokens = []
    for token in iter(stream.token, None):
        kind = token.type
        current = len(tokens)
        tokens.append(token)
        if frames and frames[-1] is not None:
            heads = lexical[frames[-1]][1]
            head = heads[-1]
            if kind in ('COMMA', 'RBRACKET', 'RPAREN', 'DOUBLE_ARROW'):
                if head:
                    span = _quoted_span(tokens, head[4], current, source)
                    if kind == 'DOUBLE_ARROW':
                        if span:
                            head[2:4] = span
                        head[4] = current + 1
                    else:
                        head[4:6] = span or (None, None)
                if kind == 'COMMA':
                    heads.append(None)
            elif head is None:
                heads[-1] = [token.lineno, kind, token.lexpos, None, current, None]
        if kind in ('LBRACKET', 'LPAREN', 'LBRACE'):
            if (kind == 'LPAREN' and previous == 'ARRAY') or (
                    kind == 'LBRACKET' and previous not in ('VARIABLE', 'RBRACKET', 'RPAREN', 'STRING')):
                parent = ()
                if active:
                    outer = active[-1]
                    parent = outer + (len(lexical[outer][1]) - 1,)
                path = parent + (occurrences[parent],)
                occurrences[parent] += 1
                lexical[path] = (previous_line if kind == "LPAREN" else token.lineno, [None])
                frames.append(path)
                active.append(path)
            else:
                frames.append(None)
        elif frames and kind in ('RBRACKET', 'RPAREN', 'RBRACE'):
            if frames.pop() is not None:
                active.pop()
        previous, previous_line = kind, token.lineno

    matched = {}
    for path, node in native.items():
        if len(path) > 1 and id(native[path[:-2]]) not in matched:
            continue
        if path not in lexical or counts[path[:-1]] != occurrences[path[:-1]]:
            continue
        line, heads = lexical[path]
        if heads[-1] is None:
            heads.pop()
        size = len(node.nodes) - int(bool(node.nodes) and node.nodes[-1] is None)
        if node.lineno != line or size != len(heads):
            continue
        # 无键项的引用标志必须与首词相符，结构有歧义时不借用其他项的位置。
        if any(bool(entry.is_ref) != (head[1] in ('AND', 'ELLIPSIS'))
               for entry, head in zip(node.nodes, heads)
               if entry is not None and entry.key is None and head):
            continue
        matched[id(node)] = heads
    return matched


def _import_kinds(source):
    """解析器丢弃导入类别，按词法顺序排除闭包捕获及类内混入。"""
    from core.php_lexer import new_php_lexer
    lexer = new_php_lexer()
    lexer.input(source)
    tokens = iter(lexer.token, None)
    depth = 0
    namespace = False
    level = 0
    for token in tokens:
        if token.type == "NAMESPACE":
            namespace = True
        elif token.type == "SEMI":
            namespace = False
        elif token.type == "LBRACE":
            depth += 1
            if namespace:
                level = depth
                namespace = False
        elif token.type == "RBRACE":
            depth -= 1
            level = min(depth, level)
        elif token.type == "USE" and depth == level:
            kind = getattr(next(tokens, None), 'type', None)
            if kind != "LPAREN":
                yield kind


def _quoted_literal(token):
    """从单个原始引号词法单元恢复 PHP 字节串。非 UTF-8 键不猜测。"""
    quote = token[0]
    if quote not in ("'", '"') or len(token) < 2 or token[-1] != quote:
        raise ValueError
    text = token[1:-1]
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
    return result.decode('utf8')


def _literal(expr):
    if type(expr) in (str, int, float, bool):
        return type(expr).__name__, expr
    if isinstance(expr, phpast.Constant):
        name = expr.name.lower()
        if name in ('null', 'true', 'false'):
            return name, {'null': None, 'true': True, 'false': False}[name]
    if isinstance(expr, phpast.Array):
        return 'array', None
    return 'dynamic', None


def _php_value(expr):
    """保留运行时类型。动态表达式没有字面值凭据。"""
    kind, value = _literal(expr)
    if kind in ('dynamic', 'array'):
        return {"php_kind": kind}
    kind = {"str": "string", "true": "bool", "false": "bool"}.get(kind, kind)
    return {"php_kind": kind, "php_value": value}


class Normalizer:
    """Converts phply AST output into UnifiedNode / UnifiedEdge lists.

    Usage::

        norm = Normalizer()
        file_node, nodes, edges = norm.normalize(
            ast_nodes=ast.parse(tokens),
            file_path="/path/to/file.php",
            source_content="<?php ...",
        )
    """

    language = "php"

    def normalize(
        self,
        ast_nodes: list,
        file_path: str,
        source_content: str | None = None,
    ) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
        """Convert phply AST nodes to unified graph data.

        Args:
            ast_nodes: List of top-level phply AST nodes (from ``phpast.parse()``).
            file_path: Absolute path to the PHP file.
            source_content: Optional source text for content_hash.

        Returns:
            A 3-tuple:
            - file_node dict (label, name, lineno, language, attrs)
            - nodes list (non-file node dicts)
            - edges list (label, source, target, attrs)
        """
        # File node
        self._namespace = ""
        self._function_aliases = {}
        self._imports = iter(_import_kinds(source_content or "") if "use" in (source_content or "").lower() else ())
        self._offset_ranges = _offset_ranges(ast_nodes, source_content)
        self._offset_source = source_content
        self._array_heads = _array_heads(ast_nodes, source_content)
        self._array_operands = {}
        self._array_occurrence = 0
        self._array_serial = 0
        self._global_functions = not any(
            type(n).__name__ in ('Namespace', 'UseDeclaration', 'UseDeclarations')
            for n in ast_nodes)
        self._output_literals = dict(_literal_predecessors(ast_nodes))
        self._caption_calls = _local_caption_calls(ast_nodes) if self._global_functions else {}
        self._local_labels, self._entry_labels = (
            _local_property_labels(ast_nodes) if self._global_functions else (set(), set()))
        content_hash = ""
        if source_content:
            content_hash = hashlib.md5(source_content.encode("utf-8", errors="surrogateescape")).hexdigest()

        file_node: dict[str, Any] = {
            "label": NodeLabel.FILE.value,
            "name": os.path.basename(file_path),
            "lineno": 0,
            "language": self.language,
            "attrs": {
                "location": file_path,
                "content_hash": content_hash,
            },
        }

        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []

        # Index: maps id → position in nodes list (0-based)
        # file node is always index 0
        node_index: dict[int, int] = {}
        idx_counter = [0]  # mutable counter for closures

        def _add_node(node_dict: dict[str, Any]) -> int:
            pos = len(nodes)
            nodes.append(node_dict)
            return pos

        def _add_edge(edge_dict: dict[str, Any]) -> None:
            attrs = edge_dict.get('attrs', {})
            if 'offset_data' in attrs:
                # 文件内序号不依赖合图后的顶点编号。边同时固定容器、出现位置与下标内容。
                owner, slot = edge_dict['source'], edge_dict['target']
                data = attrs.pop('offset_data')
                nodes[owner]['attrs']['offset_owner'] = owner
                nodes[slot]['attrs'].update(offset_slot=slot, offset_data=data)
                attrs.update(offset_owner=owner, offset_slot=slot,
                             offset_digest=hashlib.sha256(data.encode()).hexdigest())
            edges.append(edge_dict)

        # file_node 作为位置 0 加入 nodes 列表（用于 ctx_stack 的 own 边锚点）
        file_pos = _add_node(file_node)

        # Context stack for tracking current class/function/branch
        # Each entry: (node_position, node_label)
        ctx_stack: list[tuple[int, str]] = [(file_pos, NodeLabel.FILE.value)]

        # Class name stack for fullname resolution (ClassName.MethodName)
        self._class_stack: list[str] = []

        # 递归深度保护：链式方法调用等深度嵌套结构避免 RecursionError
        self._walk_depth = 0

        def current_ctx() -> tuple[int, str] | None:
            return ctx_stack[-1] if ctx_stack else None

        # -- walk top-level AST nodes ----------------------------------------

        top_idx = 0
        for ast_node in ast_nodes:
            self._walk_node(
                ast_node=ast_node,
                add_node=_add_node,
                add_edge=_add_edge,
                ctx_stack=ctx_stack,
                file_path=file_path,
                depth=top_idx,
            )
            top_idx += 1

        # file_node 在 nodes[0]，提取后返回（nodes 不再包含 file_node）
        for target, evidence in self._array_operands.items():
            nodes[target].setdefault("attrs", {})["array_operand"] = evidence
        assert nodes[0] is file_node
        return file_node, nodes[1:], edges

    # -- internal walkers -----------------------------------------------------

    # -- Main node walker (defined below, after member-access handlers) ----
    # The canonical _walk_node lives after _walk_node_base; it handles
    # member-access nodes directly and delegates everything else to
    # _walk_node_base.

    # -- Class ----------------------------------------------------------------

    def _walk_class(self, node, node_type_name, add_node, add_edge, ctx_stack, file_path, depth) -> int:
        name = getattr(node, "name", "")
        extends = getattr(node, "extends", None)
        implements = getattr(node, "implements", [])
        traits = getattr(node, "traits", None)
        cls_nodes = getattr(node, "nodes", [])

        # Determine unified class type
        cls_type_map = {
            "Class": ClassType.CLASS,
            "Interface": ClassType.INTERFACE,
            "Enum": ClassType.ENUM,
        }
        # Trait is stored as class type in the unified schema
        unified_type = cls_type_map.get(node_type_name, ClassType.CLASS)

        pos = add_node({
            "label": NodeLabel.CLASS.value,
            "name": name,
            "lineno": getattr(node, "lineno", 0),
            "end_lineno": getattr(node, "end_lineno", 0),
            "language": self.language,
            "attrs": {
                "fullname": name,
                "type": unified_type.value,
                "inherits_from": extends if isinstance(extends, str) else "",
                "raw_type": node_type_name,
            },
        })

        # own edge from context
        ctx = ctx_stack[-1] if ctx_stack else None
        if ctx:
            add_edge({"label": EdgeLabel.OWN.value, "source": ctx[0], "target": pos,
                       "attrs": {"index": depth}})

        # crg edges for extends
        if extends and isinstance(extends, str) and extends:
            # Create a placeholder class node for the parent (if not already exists)
            parent_pos = add_node({
                "label": NodeLabel.CLASS.value,
                "name": extends,
                "lineno": 0,
                "language": self.language,
                "attrs": {
                    "fullname": extends,
                    "type": ClassType.CLASS.value,
                    "is_external": True,
                },
            })
            add_edge({"label": EdgeLabel.CRG.value, "source": pos, "target": parent_pos,
                       "attrs": {"type": CrgType.EXTENDS.value}})

        # Walk child nodes (methods, properties, etc.)
        self._class_stack.append(name)
        ctx_stack.append((pos, NodeLabel.CLASS.value))
        if cls_nodes:
            for child in cls_nodes:
                self._walk_node(child, add_node, add_edge, ctx_stack, file_path, 0)
        ctx_stack.pop()
        self._class_stack.pop()

        return pos

    # -- Function / Method / Closure -----------------------------------------

    def _walk_function(self, node, node_type_name, add_node, add_edge, ctx_stack, file_path, depth) -> int:
        name = getattr(node, "name", "")
        params = getattr(node, "params", []) or []
        stmt_nodes = getattr(node, "nodes", [])
        is_ref = getattr(node, "is_ref", False)
        return_type = getattr(node, "return_type", None)

        # Determine function type
        func_type_map = {
            "Function": FunctionType.FUNCTION,
            "Method": FunctionType.METHOD,
            "Closure": FunctionType.LAMBDA,
            "ArrowFunction": FunctionType.LAMBDA,
        }
        func_type = func_type_map.get(node_type_name, FunctionType.FUNCTION)

        # Detect constructor/destructor by name
        if func_type == FunctionType.METHOD and name in ("__construct", "__destruct"):
            if name == "__construct":
                func_type = FunctionType.CONSTRUCTOR
            else:
                func_type = FunctionType.DESTRUCTOR

        # For closures/arrows, generate a synthetic name
        if node_type_name in ("Closure", "ArrowFunction"):
            name = f"<{node_type_name}>"

        # Build signature string
        param_strs = []
        for p in params:
            pname = getattr(p, "name", "")
            ptype = getattr(p, "type", None)
            p_default = getattr(p, "default", None)
            s = ""
            if ptype:
                s += f"{ptype} "
            s += pname
            if p_default is not None:
                s += " = ..."
            param_strs.append(s)
        if is_ref:
            signature = f"&{name}({', '.join(param_strs)})"
        else:
            signature = f"{name}({', '.join(param_strs)})"
        if return_type:
            signature += f": {return_type}"

        # Modifiers (only for Method)
        modifiers = ""
        if node_type_name == "Method":
            mods = getattr(node, "modifiers", []) or []
            modifiers = " ".join(mods)

        lineno = getattr(node, "lineno", 0)
        end_lineno = getattr(node, "end_lineno", 0)

        # 构造 fullname: ClassName.methodName（如果函数在类中）
        fn_fullname = name
        if node_type_name == "Function" and self._namespace:
            fn_fullname = self._namespace + chr(92) + name
        if self._class_stack:
            fn_fullname = f"{self._class_stack[-1]}.{name}"

        pos = add_node({
            "label": NodeLabel.FUNCTION.value,
            "name": name,
            "lineno": lineno,
            "end_lineno": end_lineno,
            "language": self.language,
            "attrs": {
                "fullname": fn_fullname,
                "namespace": self._namespace,
                "type": func_type.value,
                "signature": signature,
                "modifiers": modifiers,
                "file_path": file_path,
                "raw_type": node_type_name,
            },
        })

        # own edge from context
        ctx = ctx_stack[-1] if ctx_stack else None
        if ctx:
            add_edge({"label": EdgeLabel.OWN.value, "source": ctx[0], "target": pos,
                       "attrs": {"index": depth}})

        # Push context and walk body
        ctx_stack.append((pos, NodeLabel.FUNCTION.value))

        # Parameters
        for idx, p in enumerate(params):
            p_pos = self._walk_parameter(p, add_node, file_path)
            if p_pos is not None:
                add_edge({"label": EdgeLabel.OWN.value, "source": pos, "target": p_pos,
                           "attrs": {"index": idx}})

        # Body statements — own index 从参数数量之后开始，避免与 parameter index 冲突
        body_offset = len(params)
        if stmt_nodes:
            self._output_literals.update(_literal_predecessors(stmt_nodes))
            for child_idx, child in enumerate(stmt_nodes):
                self._walk_node(child, add_node, add_edge, ctx_stack, file_path, body_offset + child_idx)

        # ArrowFunction: expr instead of nodes
        if node_type_name == "ArrowFunction":
            expr = getattr(node, "expr", None)
            if expr is not None:
                self._walk_node(expr, add_node, add_edge, ctx_stack, file_path, 0)

        ctx_stack.pop()
        return pos

    # -- Parameter ------------------------------------------------------------

    def _walk_parameter(self, param_node, add_node, file_path) -> int | None:
        name = getattr(param_node, "name", "")
        if not name:
            return None
        # Fix 57 (shape contract): Parameter.name must be a plain string.
        # lphply 2.2.4 once emitted a Constant AST node here (grammar fix
        # changed the AST shape silently); the normalizer then built a
        # poisoned graph node whose name was an object repr, breaking the
        # scanner far away from the root cause. Fail loud at the boundary
        # instead of producing a corrupt graph.
        if not isinstance(name, str):
            raise TypeError(
                f"phply Parameter.name must be str, got {type(name).__name__} "
                f"({name!r:.60}) — parser/normalizer AST shape mismatch; "
                "refusing to emit a corrupt parameter node")
        lineno = getattr(param_node, "lineno", 0)
        type_hint = getattr(param_node, "type", None) or ""
        default = getattr(param_node, "default", None)
        is_ref = getattr(param_node, "is_ref", False)

        # Fix 157d (CVE-2026-124444): PHP 8 constructor promotion —
        # lphply Fix 157c records the promotion modifier on the
        # FormalParameter (`promoted`, None for plain params).  Flattened
        # onto the vertex so DataFlowBuilder Fix 157e can see which ctor
        # params are implicit property writes (`private $_sql` ⇒
        # `$this->_sql = $_sql`), without which ctor-arg taint dies
        # before every promoted-property read (Phreeze DataSet).
        promoted = getattr(param_node, "promoted", None)

        attrs: dict[str, Any] = {
            "type_hint": str(type_hint) if type_hint else "",
            "default_value": repr(default)[:80] if default is not None else "",
            **(_php_value(default) if default is not None else {"php_kind": "missing"}),
        }
        if is_ref:
            attrs["is_reference"] = True
        if promoted:
            attrs["promoted"] = promoted

        pos = add_node({
            "label": NodeLabel.PARAMETER.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": attrs,
        })
        return pos

    # -- Import / Include / Require / Use ------------------------------------

    def _walk_import(self, node, node_type_name, add_node, add_edge, ctx_stack, file_path, depth) -> int:
        lineno = getattr(node, "lineno", 0)
        attrs: dict[str, Any] = {}
        frg_type = None

        # UseDeclarations is a wrapper — walk its inner UseDeclaration nodes
        if node_type_name == "UseDeclarations":
            if next(self._imports, None) == 'FUNCTION':
                for item in node.nodes:
                    self._function_aliases[(item.alias or item.name.split(chr(92))[-1]).lower()] = item.name.lstrip(chr(92))
            inner_nodes = getattr(node, "nodes", []) or []
            for idx, child in enumerate(inner_nodes):
                self._walk_node(child, add_node, add_edge, ctx_stack, file_path, depth + idx)
            # Return a dummy position (caller doesn't use it for wrapper nodes)
            return add_node({
                "label": NodeLabel.IMPORT.value,
                "name": "<use_declarations>",
                "lineno": lineno,
                "language": self.language,
                "attrs": {"type": ImportType.USE.value},
            })

        if node_type_name in ("Include", "Require"):
            expr = getattr(node, "expr", None)
            once = getattr(node, "once", False)

            # Extract name from expr
            name = ""
            if expr is not None:
                if isinstance(expr, phpast.Constant):
                    name = expr.name
                elif isinstance(expr, phpast.Variable):
                    name = f"${expr.name}"
                else:
                    name = str(expr)

            imp_type = ImportType.INCLUDE if node_type_name == "Include" else ImportType.REQUIRE
            if once:
                imp_type = ImportType.INCLUDE_ONCE if node_type_name == "Include" else ImportType.REQUIRE_ONCE
            frg_type = FrgType.INCLUDE

            attrs = {
                "type": imp_type.value,
                "fullname": name,
                "alias": "",
            }

        elif node_type_name == "UseDeclaration":
            expr = None
            name = getattr(node, "name", "")
            alias = getattr(node, "alias", None) or ""
            frg_type = FrgType.USE
            attrs = {
                "type": ImportType.USE.value,
                "fullname": name,
                "alias": alias,
            }
        else:
            expr = None

        pos = add_node({
            "label": NodeLabel.IMPORT.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": attrs,
        })

        # own edge from context (file or namespace)
        ctx = ctx_stack[-1] if ctx_stack else None
        if ctx:
            add_edge({"label": EdgeLabel.OWN.value, "source": ctx[0], "target": pos,
                       "attrs": {"index": depth}})

        # For Include/Require: walk expr as ast child so find_sinks can
        # discover the argument vid (e.g., include($file) → arg=$file vid)
        if expr is not None:
            expr_pos = self._walk_node(expr, add_node, add_edge, ctx_stack,
                                      file_path, depth + 1)
            if expr_pos is not None:
                add_edge({"label": EdgeLabel.AST.value, "source": pos,
                          "target": expr_pos, "attrs": {"role": "arg"}})

        # DEPENDENCY node: link import to its resolved dependency
        if name:
            dep_pos = add_node({
                "label": NodeLabel.DEPENDENCY.value,
                "name": name,
                "lineno": lineno,
                "language": self.language,
                "attrs": {"source": name},
            })
            add_edge({
                "label": EdgeLabel.FRG.value,
                "source": pos,
                "target": dep_pos,
                "attrs": {"type": frg_type.value if frg_type else FrgType.IMPORT.value},
            })

        return pos

    # -- Branch nodes ---------------------------------------------------------

    def _walk_branch(self, node, node_type_name, add_node, add_edge, ctx_stack, file_path, depth) -> int | None:
        lineno = getattr(node, "lineno", 0)
        end_lineno = getattr(node, "end_lineno", 0)

        branch_type_map = {
            "If": BranchType.IF,
            "ElseIf": BranchType.ELIF,
            "Else": BranchType.ELSE,
            "TernaryOp": BranchType.TERNARY,
            "For": BranchType.FOR,
            "While": BranchType.WHILE,
            "Foreach": BranchType.FOREACH,
            "DoWhile": BranchType.WHILE,
            "Switch": BranchType.SWITCH,
            "Case": BranchType.CASE,
            "Default": BranchType.DEFAULT,
            "Try": BranchType.TRY,
            "Catch": BranchType.CATCH,
            "Finally": BranchType.FINALLY,
            "Match": BranchType.MATCH,
        }
        btype = branch_type_map.get(node_type_name, BranchType.IF)

        # Extract condition
        condition = ""
        if node_type_name == "If":
            expr = getattr(node, "expr", None)
            condition = self._expr_text(expr) if expr is not None else ""
        elif node_type_name == "ElseIf":
            expr = getattr(node, "expr", None)
            condition = self._expr_text(expr) if expr is not None else ""
        elif node_type_name == "TernaryOp":
            expr = getattr(node, "expr", None)
            condition = self._expr_text(expr) if expr is not None else ""
        elif node_type_name == "While":
            expr = getattr(node, "expr", None)
            condition = self._expr_text(expr) if expr is not None else ""
        elif node_type_name == "Switch":
            expr = getattr(node, "expr", None)
            condition = self._expr_text(expr) if expr is not None else ""
        elif node_type_name == "Case":
            expr = getattr(node, "expr", None)
            condition = self._expr_text(expr) if expr is not None else ""
        elif node_type_name == "Match":
            expr = getattr(node, "expr", None)
            condition = self._expr_text(expr) if expr is not None else ""
        elif node_type_name == "Foreach":
            expr = getattr(node, "expr", None)
            condition = self._expr_text(expr) if expr is not None else ""

        # Get current function name from context
        func_name = ""
        for ctx_pos, ctx_label in reversed(ctx_stack):
            if ctx_label == NodeLabel.FUNCTION.value:
                if ctx_pos < len([n for n in []]):  # can't access here, skip
                    pass
                break

        pos = add_node({
            "label": NodeLabel.BRANCH.value,
            "name": condition or f"<{node_type_name}>",
            "lineno": lineno,
            "end_lineno": end_lineno,
            "language": self.language,
            "attrs": {
                "type": btype.value,
                "condition": condition,
                "raw_type": node_type_name,
                **({"shorthand_ternary": "yes"} if node_type_name == "TernaryOp"
                   and node.iftrue is None else {}),
            },
        })

        # own edge from context
        ctx = ctx_stack[-1] if ctx_stack else None
        if ctx:
            add_edge({"label": EdgeLabel.OWN.value, "source": ctx[0], "target": pos,
                       "attrs": {"index": depth}})

        # Walk condition expression into graph (ast[role=condition])
        _COND_EXPR_NODES = {
            "If", "ElseIf", "TernaryOp", "While", "DoWhile",
            "Switch", "Case", "Match", "Foreach",
        }
        if node_type_name in _COND_EXPR_NODES:
            expr = getattr(node, "expr", None)
            if expr is not None:
                cond_pos = self._walk_node(expr, add_node, add_edge, ctx_stack, file_path, 0)
                if cond_pos is not None:
                    add_edge({
                        "label": EdgeLabel.AST.value, "source": pos, "target": cond_pos,
                        "attrs": {"role": AstRole.CONDITION.value},
                    })
                elif isinstance(expr, (str, int, float, bool)):
                    # phply Case/Switch expr can be raw Python types
                    cond_pos = add_node({
                        "label": NodeLabel.CONST.value,
                        "name": repr(expr),
                        "lineno": getattr(node, "lineno", 0),
                        "language": self.language,
                        "attrs": {"type": "literal"},
                    })
                    add_edge({
                        "label": EdgeLabel.AST.value, "source": pos, "target": cond_pos,
                        "attrs": {"role": AstRole.CONDITION.value},
                    })

        # Walk body children
        ctx_stack.append((pos, NodeLabel.BRANCH.value))

        body_attr_map = {
            "If": "node",
            "ElseIf": "node",
            "Else": "node",
            "While": "node",
            "DoWhile": "node",
            "Try": "nodes",
            "Catch": "nodes",
            "Finally": "nodes",
            "Switch": "nodes",
            "Case": "nodes",
            "Default": "nodes",
            "Foreach": "node",
        }

        if node_type_name in body_attr_map:
            body = getattr(node, body_attr_map[node_type_name], None)
            if body:
                if isinstance(body, list):
                    for idx, child in enumerate(body):
                        child_pos = self._walk_node(child, add_node, add_edge, ctx_stack, file_path, idx)
                        if child_pos is not None:
                            add_edge({
                                "label": EdgeLabel.AST.value, "source": pos, "target": child_pos,
                                "attrs": {"role": "body"},
                            })
                else:
                    child_pos = self._walk_node(body, add_node, add_edge, ctx_stack, file_path, 0)
                    if child_pos is not None:
                        add_edge({
                            "label": EdgeLabel.AST.value, "source": pos, "target": child_pos,
                            "attrs": {"role": "body"},
                        })

        # If node: also walk elseif and else
        if node_type_name == "If":
            for elif_node in (getattr(node, "elseifs", []) or []):
                self._walk_node(elif_node, add_node, add_edge, ctx_stack, file_path, depth + 1)
            else_node = getattr(node, "else_", None)
            if else_node:
                self._walk_node(else_node, add_node, add_edge, ctx_stack, file_path, depth + 1)

        # Try: walk catches and finally
        if node_type_name == "Try":
            for catch_node in (getattr(node, "catches", []) or []):
                self._walk_node(catch_node, add_node, add_edge, ctx_stack, file_path, 0)
            finally_node = getattr(node, "finally", None)
            if finally_node:
                self._walk_node(finally_node, add_node, add_edge, ctx_stack, file_path, 0)

        # Switch: cases already walked by body_attr_map above; skip duplicate
        # (body_attr_map["Switch"] = "nodes" at L587 already iterates Switch.nodes)

        # Match: walk arms.  Fix 89 (CVE-2026-126491): MatchArm /
        # MatchDefaultArm are in NONE of the _*_NODES sets and phply nodes
        # have no children() method, so delegating arms to _walk_node()
        # silently dropped every arm body — all calls inside PHP 8 match
        # arms were invisible (no call node → no cg edge → dead-code gate
        # killed functions only reachable via match).  Walk arm conditions
        # and bodies explicitly, attached to the match branch node.
        if node_type_name == "Match":
            arms = getattr(node, "arms", []) or []
            for idx, arm in enumerate(arms):
                if arm is None:
                    continue
                for cond in (getattr(arm, "conditions", None) or []):
                    cond_pos = self._walk_node(cond, add_node, add_edge, ctx_stack, file_path, idx)
                    if cond_pos is not None:
                        add_edge({
                            "label": EdgeLabel.AST.value, "source": pos, "target": cond_pos,
                            "attrs": {"role": "condition"},
                        })
                body = getattr(arm, "body", None)
                if body is not None:
                    body_pos = self._walk_node(body, add_node, add_edge, ctx_stack, file_path, idx)
                    if body_pos is not None:
                        add_edge({
                            "label": EdgeLabel.AST.value, "source": pos, "target": body_pos,
                            "attrs": {"role": "body"},
                        })

        # For: walk start, test, count, body
        if node_type_name == "For":
            for attr in ("start", "test", "count"):
                val = getattr(node, attr, None)
                if val:
                    self._walk_node(val, add_node, add_edge, ctx_stack, file_path, 0)
            body = getattr(node, "node", None)
            if body:
                self._walk_node(body, add_node, add_edge, ctx_stack, file_path, 0)

        # TernaryOp: walk iftrue and iffalse, connect via ast[role=iftrue/iffalse]
        if node_type_name == "TernaryOp":
            for branch_attr, role_name in [("iftrue", "iftrue"), ("iffalse", "iffalse")]:
                branch_val = getattr(node, branch_attr, None)
                if branch_val is not None:
                    val_pos = self._walk_node(branch_val, add_node, add_edge, ctx_stack, file_path, 0)
                    if val_pos is not None:
                        add_edge({
                            "label": EdgeLabel.AST.value, "source": pos, "target": val_pos,
                            "attrs": {"role": role_name},
                        })

        # Foreach: walk keyvar, valvar
        if node_type_name == "Foreach":
            for attr in ("keyvar", "valvar"):
                val = getattr(node, attr, None)
                if val:
                    var_pos = self._walk_node(val, add_node, add_edge, ctx_stack, file_path, 0)
                    # Fix 21c: link the walked var to the branch — without
                    # this edge the key/val vars are orphan nodes and the
                    # DFG builder cannot connect array -> elements.
                    if var_pos is not None:
                        add_edge({
                            "label": EdgeLabel.AST.value, "source": pos, "target": var_pos,
                            "attrs": {"role": attr},
                        })

        ctx_stack.pop()
        return pos

    # -- Call nodes (FunctionCall / MethodCall / StaticMethodCall) -------------

    def _walk_call(self, node, node_type_name, add_node, add_edge, ctx_stack, file_path, depth) -> int:
        lineno = getattr(node, "lineno", 0)
        end_lineno = getattr(node, "end_lineno", 0)
        params = getattr(node, "params", []) or []

        callee_name = ""
        call_type = CgCallType.DIRECT
        call_class_name = ""  # 用于构造 fullname

        if node_type_name == "FunctionCall":
            callee_name = getattr(node, "name", "")
            if not isinstance(callee_name, str):
                callee_name = self._expr_text(callee_name) if callee_name else ""
        elif node_type_name in ("MethodCall", "NullsafeMethodCall"):
            callee_name = getattr(node, "name", "")
            call_type = CgCallType.METHOD
            # 尝试获取类名：$this->method → 当前类，$obj->method → 未知
            obj_node = getattr(node, "node", None)
            if obj_node and isinstance(obj_node, phpast.Variable):
                obj_name = getattr(obj_node, "name", "")
                if isinstance(obj_name, phpast.Variable) and obj_name.name == "this":
                    call_class_name = self._class_stack[-1] if self._class_stack else ""
                elif isinstance(obj_name, str) and obj_name == "this":
                    call_class_name = self._class_stack[-1] if self._class_stack else ""
        elif node_type_name == "StaticMethodCall":
            callee_name = getattr(node, "name", "")
            call_type = CgCallType.STATIC
            # 从 AST 节点获取类名
            class_node = getattr(node, "class_", None)
            if class_node:
                # phply parses `Format::input` with class_ as a *plain string*
                # ('Format'), not an Identifier node — probe1f. Handle that
                # form first so the qualified fullname survives (Fix 21h).
                if isinstance(class_node, str):
                    call_class_name = class_node
                else:
                    cn = getattr(class_node, "name", "")
                    if isinstance(cn, str):
                        call_class_name = cn
                    elif isinstance(cn, phpast.Variable):
                        call_class_name = cn.name

        slot_attrs = {}
        if self._global_functions and callee_name == 'sprintf':
            slots = _sprintf_slots(node, self._output_literals.get(id(node)))
            if slots == ():
                slot_attrs['fixed_output_slots'] = 'fixed'
            elif slots:
                slot_attrs['string_output_slots'] = ','.join(map(str, slots))
        if node_type_name == "FunctionCall" and isinstance(node.name, str):
            raw = node.name
            alias = self._function_aliases.get(raw.lower())
            form = ("absolute" if raw.startswith("\\") else "alias" if alias else
                    "relative" if raw.lower().startswith("namespace\\") else
                    "qualified" if "\\" in raw else "bare")
            local = raw.partition("\\")[2] if form == "relative" else raw
            qualified = alias or (raw[1:] if form == "absolute" else
                                  "\\".join(filter(None, (self._namespace, local))))
            slot_attrs.update(namespace=self._namespace, php_name_form=form,
                              php_function_key=qualified.lower())
        # Determine operator type based on call kind
        if node_type_name == "FunctionCall":
            op_type = OperatorType.CALL
        elif node_type_name in ("MethodCall", "NullsafeMethodCall"):
            op_type = OperatorType.METHOD_CALL
        elif node_type_name == "StaticMethodCall":
            op_type = OperatorType.STATIC_CALL
        else:
            op_type = OperatorType.CALL

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": callee_name,
            "lineno": lineno,
            "end_lineno": end_lineno,
            "language": self.language,
            "attrs": {
                "type": op_type.value,
                "callee": callee_name,
                "raw_type": node_type_name,
                "fullname": f"{call_class_name}.{callee_name}" if call_class_name else callee_name,
                **slot_attrs,
            },
        })

        # own edge from context
        ctx = ctx_stack[-1] if ctx_stack else None
        if ctx:
            add_edge({"label": EdgeLabel.OWN.value, "source": ctx[0], "target": pos,
                       "attrs": {"index": depth}})

        # NOTE: use edge generation moved to UseEdgeBuilder (phase 2).

        # ast[callee] edge for plain FunctionCall (e.g. strlen, array_key_exists)
        if node_type_name == "FunctionCall" and isinstance(callee_name, str) and callee_name:
            callee_pos = self._emit_identifier(
                add_node, name=callee_name, lineno=lineno,
                id_type=IdentifierType.VARIABLE, file_path=file_path,
            )
            self._ast_edge(add_edge, pos, callee_pos, AstRole.CALLEE.value)

        # member + ast[callee] edge for MethodCall / NullsafeMethodCall
        if node_type_name in ("MethodCall", "NullsafeMethodCall"):
            obj_node = getattr(node, "node", None)
            if obj_node:
                obj_pos = self._walk_node(obj_node, add_node, add_edge, ctx_stack, file_path, 0)
                if obj_pos is not None:
                    member_pos = self._emit_identifier(
                        add_node, name=callee_name, lineno=lineno,
                        id_type=IdentifierType.PROPERTY, file_path=file_path,
                    )
                    add_edge({"label": EdgeLabel.MEMBER.value, "source": obj_pos, "target": member_pos,
                               "attrs": {"access_type": MemberAccessType.PROPERTY.value, "nullsafe": node_type_name == "NullsafeMethodCall"}})
                    self._ast_edge(add_edge, pos, member_pos, AstRole.CALLEE.value)

        # ast[callee] edge for StaticMethodCall (ClassName::method)
        if node_type_name == "StaticMethodCall" and isinstance(callee_name, str) and callee_name:
            callee_pos = self._emit_identifier(
                add_node, name=callee_name, lineno=lineno,
                id_type=IdentifierType.PROPERTY, file_path=file_path,
            )
            self._ast_edge(add_edge, pos, callee_pos, AstRole.CALLEE.value)

        # ast edges for parameters
        for idx, param in enumerate(params):
            param_pos = self._walk_node(param, add_node, add_edge, ctx_stack, file_path, idx)
            if param_pos is not None:
                add_edge({"label": EdgeLabel.AST.value, "source": pos, "target": param_pos,
                           "attrs": {"role": AstRole.ARG.value, "arg_index": idx}})

        return pos

    # -- Operator nodes -------------------------------------------------------

    def _walk_operator(self, node, node_type_name, add_node, add_edge, ctx_stack, file_path, depth) -> int:
        lineno = getattr(node, "lineno", 0)
        end_lineno = getattr(node, "end_lineno", 0)

        op_type = OperatorType.CALL  # fallback
        op_name = ""
        op_symbol = ""

        if node_type_name == "Assignment":
            op_type = OperatorType.ASSIGN
            target_node = getattr(node, "node", None)
            op_name = self._expr_text(target_node) if target_node else ""
        elif node_type_name == "AssignOp":
            op_type = OperatorType.AUG_ASSIGN
            op_symbol = getattr(node, "op", "")
            target_node = getattr(node, "left", None)
            op_name = self._expr_text(target_node) if target_node else ""
        elif node_type_name in ("BinaryOp",):
            op_type = OperatorType.BINARY_OP
            op_symbol = getattr(node, "op", "")
            op_name = op_symbol
        elif node_type_name in ("UnaryOp", "PostIncDecOp", "PreIncDecOp"):
            op_type = OperatorType.UNARY_OP
            op_symbol = getattr(node, "op", "")
            op_name = op_symbol
        elif node_type_name == "New":
            op_type = OperatorType.NEW
            op_name = self._expr_text(getattr(node, "name", None)) or ""
        elif node_type_name == "Cast":
            op_type = OperatorType.TYPE_CAST
            op_name = getattr(node, "type", "") or ""
        elif node_type_name == "Throw":
            op_type = OperatorType.THROW
        elif node_type_name == "Yield":
            op_type = OperatorType.YIELD
        elif node_type_name == "Break":
            op_type = OperatorType.BREAK
        elif node_type_name == "Continue":
            op_type = OperatorType.CONTINUE
        elif node_type_name == "Echo":
            op_type = OperatorType.CALL
            op_name = "echo"
        elif node_type_name == "Print":
            op_type = OperatorType.CALL
            op_name = "print"
        elif node_type_name == "Eval":
            op_type = OperatorType.CALL
            op_name = "eval"
        elif node_type_name == "Clone":
            op_type = OperatorType.CALL
            op_name = "clone"
        elif node_type_name == "Exit":
            op_type = OperatorType.CALL
            op_name = "exit"
        elif node_type_name == "Silence":
            op_type = OperatorType.UNARY_OP
            op_symbol = "@"
            op_name = "@"
        elif node_type_name == "IsSet":
            op_type = OperatorType.CALL
            op_name = "isset"
        elif node_type_name == "Empty":
            op_type = OperatorType.CALL
            op_name = "empty"
        elif node_type_name == "ListAssignment":
            op_type = OperatorType.ASSIGN

        output_attrs = {}
        if node_type_name == "Echo":
            output_attrs["output_count"] = len(node.nodes)
        if node_type_name == "Print" or (node_type_name == "Echo" and len(node.nodes) == 1):
            value = node.node if node_type_name == "Print" else node.nodes[0]
            if self._global_functions:
                note = _formatted_display(value)
                if note:
                    output_attrs["formatted_display"] = note
            kind = _choice_output_kind(value)
            if (self._global_functions and isinstance(value, phpast.FunctionCall)
                    and _sprintf_slots(value, complete_output=True) == ()):
                kind = "text"
            if kind == "numeric":
                output_attrs["integer_choice_output"] = "yes"
            elif kind:
                output_attrs["label_choice_output"] = kind
            elif id(node) in self._caption_calls:
                output_attrs["local_caption"] = self._caption_calls[id(node)]
            elif id(node) in self._local_labels:
                output_attrs["label_choice_output"] = "text"
            elif id(node) in self._entry_labels:
                output_attrs["entry_label_output"] = "yes"

        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": op_name,
            "lineno": lineno,
            "end_lineno": end_lineno,
            "language": self.language,
            "attrs": {
                "type": op_type.value,
                "operator": op_symbol,
                "raw_type": node_type_name,
                **output_attrs,
            },
        })

        # own edge from context
        ctx = ctx_stack[-1] if ctx_stack else None
        if ctx:
            add_edge({"label": EdgeLabel.OWN.value, "source": ctx[0], "target": pos,
                       "attrs": {"index": depth}})

        # Walk children based on node type
        if node_type_name == "Assignment":
            target = getattr(node, "node", None)
            expr = getattr(node, "expr", None)
            if target:
                t_pos = self._walk_node(target, add_node, add_edge, ctx_stack, file_path, 0)
                if t_pos is not None:
                    add_edge({"label": EdgeLabel.AST.value, "source": pos, "target": t_pos,
                               "attrs": {"role": AstRole.LHS.value}})
            if expr is not None:
                e_pos = self._walk_node(expr, add_node, add_edge, ctx_stack, file_path, 0)
                if e_pos is not None:
                    add_edge({"label": EdgeLabel.AST.value, "source": pos, "target": e_pos,
                               "attrs": {"role": AstRole.RHS.value}})

        elif node_type_name == "AssignOp":
            left = getattr(node, "left", None)
            right = getattr(node, "right", None)
            if left is not None:
                l_pos = self._walk_node(left, add_node, add_edge, ctx_stack, file_path, 0)
                if l_pos is not None:
                    add_edge({"label": EdgeLabel.AST.value, "source": pos, "target": l_pos,
                               "attrs": {"role": AstRole.LHS.value}})
            if right is not None:
                r_pos = self._walk_node(right, add_node, add_edge, ctx_stack, file_path, 0)
                if r_pos is not None:
                    add_edge({"label": EdgeLabel.AST.value, "source": pos, "target": r_pos,
                               "attrs": {"role": AstRole.RHS.value}})

        elif node_type_name == "BinaryOp":
            left = getattr(node, "left", None)
            right = getattr(node, "right", None)
            # PHP string interpolation: phply converts "$var" and heredoc
            # interpolation into BinaryOp('.', str_part, Variable/expr).
            # We create DFG edges from interpolated expression children to
            # the BinaryOp operator node so taint tracking can trace through.
            # e.g., "Hello $name" → BinaryOp('.', 'Hello ', Variable('$name'))
            #   → dfg(Variable('$name') → BinaryOp)
            is_concat = getattr(node, "op", "") == "."
            l_pos = None
            r_pos = None
            if left is not None:
                l_pos = self._walk_node(left, add_node, add_edge, ctx_stack, file_path, 0)
                if l_pos is not None:
                    add_edge({"label": EdgeLabel.AST.value, "source": pos, "target": l_pos,
                               "attrs": {"role": AstRole.LEFT.value}})
                elif isinstance(left, (str, int, float, bool)):
                    # phply string/number literals are raw Python types, not AST nodes
                    l_pos = add_node({
                        "label": NodeLabel.CONST.value,
                        "name": repr(left),
                        "lineno": getattr(node, "lineno", 0),
                        "language": self.language,
                        "attrs": {"type": "literal"},
                    })
                    add_edge({"label": EdgeLabel.AST.value, "source": pos, "target": l_pos,
                               "attrs": {"role": AstRole.LEFT.value}})
            if right is not None:
                r_pos = self._walk_node(right, add_node, add_edge, ctx_stack, file_path, 0)
                if r_pos is not None:
                    add_edge({"label": EdgeLabel.AST.value, "source": pos, "target": r_pos,
                               "attrs": {"role": AstRole.RIGHT.value}})
                elif isinstance(right, (str, int, float, bool)):
                    # phply string/number literals are raw Python types, not AST nodes
                    r_pos = add_node({
                        "label": NodeLabel.CONST.value,
                        "name": repr(right),
                        "lineno": getattr(node, "lineno", 0),
                        "language": self.language,
                        "attrs": {"type": "literal"},
                    })
                    add_edge({"label": EdgeLabel.AST.value, "source": pos, "target": r_pos,
                               "attrs": {"role": AstRole.RIGHT.value}})
            # DFG edges for string concatenation (interpolation):
            # Data flows from non-literal operands into the concat result.
            if is_concat:
                for child_pos in (l_pos, r_pos):
                    if child_pos is not None:
                        add_edge({
                            "label": "dfg",
                            "source": child_pos,
                            "target": pos,
                        })

        elif node_type_name in ("UnaryOp",):
            expr = getattr(node, "expr", None)
            if expr is not None:
                e_pos = self._walk_node(expr, add_node, add_edge, ctx_stack, file_path, 0)
                if e_pos is not None:
                    add_edge({"label": EdgeLabel.AST.value, "source": pos, "target": e_pos,
                               "attrs": {"role": AstRole.OPERAND.value}})

        elif node_type_name in ("PostIncDecOp", "PreIncDecOp"):
            expr = getattr(node, "node", None)
            if expr is not None:
                e_pos = self._walk_node(expr, add_node, add_edge, ctx_stack, file_path, 0)
                if e_pos is not None:
                    add_edge({"label": EdgeLabel.AST.value, "source": pos, "target": e_pos,
                               "attrs": {"role": AstRole.OPERAND.value}})

        elif node_type_name == "New":
            new_name = getattr(node, "name", None)
            if new_name:
                n_pos = self._walk_node(new_name, add_node, add_edge, ctx_stack, file_path, 0)
                if n_pos is not None:
                    add_edge({"label": EdgeLabel.AST.value, "source": pos, "target": n_pos,
                               "attrs": {"role": AstRole.CALLEE.value}})
            for idx, param in enumerate(node.params if hasattr(node, "params") else []):
                p_pos = self._walk_node(param, add_node, add_edge, ctx_stack, file_path, idx)
                if p_pos is not None:
                    add_edge({"label": EdgeLabel.AST.value, "source": pos, "target": p_pos,
                               "attrs": {"role": AstRole.ARG.value, "arg_index": idx}})

        elif node_type_name == "Cast":
            expr = getattr(node, "expr", None)
            if expr is not None:
                e_pos = self._walk_node(expr, add_node, add_edge, ctx_stack, file_path, 0)
                if e_pos is not None:
                    add_edge({"label": EdgeLabel.AST.value, "source": pos, "target": e_pos,
                               "attrs": {"role": AstRole.OPERAND.value}})

        elif node_type_name in ("Throw",):
            expr = getattr(node, "node", None)
            if expr is not None:
                e_pos = self._walk_node(expr, add_node, add_edge, ctx_stack, file_path, 0)
                if e_pos is not None:
                    add_edge({"label": EdgeLabel.AST.value, "source": pos, "target": e_pos,
                               "attrs": {"role": AstRole.VALUE.value}})

        elif node_type_name == "Silence":
            expr = getattr(node, "expr", None)
            if expr is not None:
                e_pos = self._walk_node(expr, add_node, add_edge, ctx_stack, file_path, 0)
                if e_pos is not None:
                    add_edge({"label": EdgeLabel.AST.value, "source": pos, "target": e_pos,
                               "attrs": {"role": AstRole.OPERAND.value}})

        elif node_type_name == "Echo":
            # Echo uses `nodes` (list of expressions)
            echo_nodes = getattr(node, "nodes", []) or []
            for idx, en in enumerate(echo_nodes):
                e_pos = self._walk_node(en, add_node, add_edge, ctx_stack, file_path, idx)
                if e_pos is not None:
                    add_edge({"label": EdgeLabel.AST.value, "source": pos, "target": e_pos,
                               "attrs": {"role": AstRole.ARG.value, "arg_index": idx}})

        elif node_type_name == "Eval":
            # Eval uses `expr` attribute for its single argument
            eval_expr = getattr(node, "expr", None)
            if eval_expr:
                e_pos = self._walk_node(eval_expr, add_node, add_edge, ctx_stack, file_path, 0)
                if e_pos is not None:
                    add_edge({"label": EdgeLabel.AST.value, "source": pos, "target": e_pos,
                               "attrs": {"role": AstRole.ARG.value, "arg_index": 0}})

        elif node_type_name == "Print":
            # Print has a single child via `node`, not `nodes`
            echo_expr = getattr(node, "node", None)
            if echo_expr:
                e_pos = self._walk_node(echo_expr, add_node, add_edge, ctx_stack, file_path, 0)
                if e_pos is not None:
                    add_edge({"label": EdgeLabel.AST.value, "source": pos, "target": e_pos,
                              "attrs": {"role": AstRole.ARG.value, "arg_index": 0}})

        elif node_type_name == "IsSet":
            # IsSet.nodes is a list of variables
            check_nodes = getattr(node, "nodes", []) or []
            for idx, cn in enumerate(check_nodes):
                c_pos = self._walk_node(cn, add_node, add_edge, ctx_stack, file_path, idx)
                if c_pos is not None:
                    add_edge({"label": EdgeLabel.AST.value, "source": pos, "target": c_pos,
                              "attrs": {"role": AstRole.ARG.value, "arg_index": idx}})

        elif node_type_name == "Empty":
            # Empty.expr is a single variable (not a list)
            expr = getattr(node, "expr", None)
            if expr is not None:
                e_pos = self._walk_node(expr, add_node, add_edge, ctx_stack, file_path, 0)
                if e_pos is not None:
                    add_edge({"label": EdgeLabel.AST.value, "source": pos, "target": e_pos,
                              "attrs": {"role": AstRole.ARG.value, "arg_index": 0}})

        elif node_type_name == "ListAssignment":
            list_nodes = getattr(node, "nodes", []) or []
            expr = getattr(node, "expr", None)
            for idx, ln in enumerate(list_nodes):
                l_pos = self._walk_node(ln, add_node, add_edge, ctx_stack, file_path, idx)
                if l_pos is not None:
                    add_edge({"label": EdgeLabel.AST.value, "source": pos, "target": l_pos,
                               "attrs": {"role": AstRole.LHS.value, "arg_index": idx}})
            if expr is not None:
                e_pos = self._walk_node(expr, add_node, add_edge, ctx_stack, file_path, 0)
                if e_pos is not None:
                    add_edge({"label": EdgeLabel.AST.value, "source": pos, "target": e_pos,
                               "attrs": {"role": AstRole.RHS.value}})

        elif node_type_name == "Yield":
            expr = getattr(node, "node", None)
            if expr is not None:
                e_pos = self._walk_node(expr, add_node, add_edge, ctx_stack, file_path, 0)
                if e_pos is not None:
                    add_edge({"label": EdgeLabel.AST.value, "source": pos, "target": e_pos,
                               "attrs": {"role": AstRole.VALUE.value}})

        # Fallback: walk any remaining children
        elif hasattr(node, "children"):
            idx = 0
            for attr_name, child in node.children():
                if child is not None:
                    self._walk_node(child, add_node, add_edge, ctx_stack, file_path, idx)
                    idx += 1

        return pos

    # -- Return ---------------------------------------------------------------

    def _walk_array_literal(self, node, add_node, add_edge, ctx_stack, file_path, depth) -> int:
        """Map PHP array() literal to an operator/call node.

        phply's ``Array`` node has children of type ``ArrayElement`` (each with
        optional ``key`` and ``value``).  We treat ``array()`` as a function
        call so that DFG builder's assignment-propagation logic (step #0)
        automatically creates dfg(array_call → lhs_identifier).
        """
        lineno = getattr(node, "lineno", 0)

        # 原生解析器可能为尾逗号保留一个空槽。
        children = list(node.nodes)
        if children and children[-1] is None:
            children.pop()
        origin = f"{lineno}:{self._array_serial}"
        self._array_serial += 1
        pos = add_node({
            "label": NodeLabel.OPERATOR.value,
            "name": "array",
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": OperatorType.CALL.value,
                "callee": "array",
                "raw_type": "Array", "syntax_origin": origin, "array_data": "items", "item_count": len(children),
            },
        })

        # own edge to enclosing function/class
        if ctx_stack:
            ctx = ctx_stack[-1]
            add_edge({"label": EdgeLabel.OWN.value, "source": ctx[0], "target": pos,
                       "attrs": {"index": depth}})

        heads = self._array_heads.get(id(node), [None] * len(children))

        for index, (entry, head) in enumerate(zip(children, heads)):
            key = getattr(entry, "key", None)
            value = getattr(entry, "value", None)
            line = head[0] if head else getattr(entry, "lineno", 0)
            form = "item"
            if entry is None:
                form = "hole"
            elif entry.is_ref:
                if key is not None or (head and head[1] == "AND"):
                    form = "reference"
                elif head and head[1] == "ELLIPSIS":
                    form = "spread"
                else:
                    form = "ambiguous_reference"
            key_type, key_value = _literal(key)
            key_kind = "implicit" if key is None else {
                "str": "string", "int": "integer", "null": "null", "dynamic": "dynamic",
            }.get(key_type, "conversion")
            token = head[3] if head else None
            if key_type == "str":
                try:
                    if not token:
                        raise ValueError
                    key = key_value = _quoted_literal(token)
                except (ValueError, OverflowError):
                    key_kind, key_value = "unresolved", None
            value_kind, literal = _literal(value)
            raw_value = head[5] if head and value_kind == "str" else None
            if value_kind == "str":
                try:
                    if not raw_value:
                        raise ValueError
                    literal = value = _quoted_literal(raw_value)
                except (ValueError, OverflowError):
                    value_kind, literal = "unresolved", None
            occurrence = self._array_occurrence
            self._array_occurrence += 1
            item = add_node({
                "label": NodeLabel.ARRAY_ITEM.value, "name": "", "lineno": line,
                "language": self.language,
                "attrs": {"raw_type": "ArrayElement", "array_occurrence": occurrence,
                          "syntax_slot": f"{origin}:{index}:{line}:{head[2] if head else ''}:{occurrence}", "source_offset": head[2] if head else "",
                          "value_offset": head[4] if raw_value else "",
                          "value_token": raw_value or "", "key_token": token or "",
                          "key_quote": token[0] if token else "", "key_end": head[2] + len(token) if token else "",
                          "array_data": json.dumps(
                    [form, key_kind, key_value, value_kind, literal], ensure_ascii=False)},
            })
            add_edge({"label": EdgeLabel.AST.value, "source": pos, "target": item,
                      "attrs": {"role": AstRole.ITEM.value, "index": index}})
            for role, expr in ((AstRole.KEY, key), (AstRole.VALUE, value)):
                if expr is None:
                    continue
                unknown = (key_kind if role == AstRole.KEY else value_kind) == "unresolved"
                target = None if unknown else self._walk_node(expr, add_node, add_edge, ctx_stack, file_path, 0)
                if target is None:
                    target = add_node({"label": NodeLabel.UNKNOWN_EXPRESSION.value, "name": "",
                                       "lineno": line, "language": self.language,
                                       "attrs": {"raw_type": type(expr).__name__}})
                fact = (key_kind, key_value) if role == AstRole.KEY else (value_kind, literal)
                self._array_operands[target] = array_operand(occurrence, role.value, *fact)
                add_edge({"label": EdgeLabel.AST.value, "source": item, "target": target,
                          "attrs": {"role": role.value}})
        return pos

    def _walk_return(self, node, add_node, add_edge, ctx_stack, file_path, depth) -> int:
        lineno = getattr(node, "lineno", 0)

        pos = add_node({
            "label": NodeLabel.RETURN.value,
            "name": "",
            "lineno": lineno,
            "language": self.language,
            "attrs": {"has_value": node.node is not None},
        })

        # own edge from context
        ctx = ctx_stack[-1] if ctx_stack else None
        if ctx:
            add_edge({"label": EdgeLabel.OWN.value, "source": ctx[0], "target": pos,
                       "attrs": {"index": depth}})

        expr = getattr(node, "node", None)
        if expr is not None:
            e_pos = self._walk_node(expr, add_node, add_edge, ctx_stack, file_path, 0)
            if e_pos is None:
                e_pos = add_node({"label": NodeLabel.UNKNOWN_EXPRESSION.value, "name": "",
                                  "language": self.language, "lineno": lineno,
                                  "attrs": {"raw_type": type(expr).__name__}})
            if e_pos is not None:
                add_edge({"label": EdgeLabel.AST.value, "source": pos, "target": e_pos,
                           "attrs": {"role": AstRole.VALUE.value}})

        return pos

    # -- Identifier / Const helpers -------------------------------------------

    def _ast_edge(self, add_edge, source, target, role: str, extra=None):
        attrs = {"role": role}
        if extra:
            attrs.update(extra)
        add_edge({"label": EdgeLabel.AST.value, "source": source,
                   "target": target, "attrs": attrs})

    def _emit_identifier(self, add_node, name: str, lineno: int, id_type, file_path: str) -> int:
        pos = add_node({
            "label": NodeLabel.IDENTIFIER.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": id_type.value,
                "file_path": file_path,
            },
        })
        return pos

    def _emit_const(self, add_node, name: str, lineno: int, const_type, literal=None) -> int:
        pos = add_node({
            "label": NodeLabel.CONST.value,
            "name": name,
            "lineno": lineno,
            "language": self.language,
            "attrs": {
                "type": const_type.value,
                **(_php_value(literal) if literal is not None else {}),
            },
        })
        return pos

    # -- ObjectProperty / ArrayOffset / StaticProperty → member edges ----------

    def _walk_node(self, ast_node, add_node, add_edge, ctx_stack, file_path, depth) -> int | None:
        """Override the main _walk_node to handle member access patterns."""
        if ast_node is None:
            return None

        if isinstance(ast_node, list):
            for child in ast_node:
                self._walk_node(child, add_node, add_edge, ctx_stack, file_path, depth)
            return None

        # 递归深度保护：链式方法调用等深度嵌套结构避免 RecursionError
        if self._walk_depth > 500:
            return None
        self._walk_depth += 1
        try:
            # Python primitive types from phply (string/int/float/bool literals)
            if isinstance(ast_node, bool):
                return self._emit_const(add_node, name="true" if ast_node else "false",
                                        lineno=0, literal=ast_node, const_type=ConstType.BOOLEAN)
            if isinstance(ast_node, (int, float)):
                return self._emit_const(add_node, name=repr(ast_node),
                                        lineno=0, literal=ast_node, const_type=ConstType.NUMBER)
            if isinstance(ast_node, str):
                return self._emit_const(add_node, name=repr(ast_node),
                                        lineno=0, literal=ast_node, const_type=ConstType.STRING)

            node_type_name = type(ast_node).__name__
            lineno = getattr(ast_node, "lineno", 0)

            # -- ObjectProperty → member edge -------------------------------------
            if node_type_name == "ObjectProperty":
                obj = getattr(ast_node, "node", None)
                prop_name = getattr(ast_node, "name", "")
                if obj:
                    obj_pos = self._walk_node(obj, add_node, add_edge, ctx_stack, file_path, 0)
                    member_pos = self._emit_identifier(
                        add_node, name=prop_name, lineno=lineno,
                        id_type=IdentifierType.PROPERTY, file_path=file_path,
                    )
                    if obj_pos is not None:
                        add_edge({"label": EdgeLabel.MEMBER.value, "source": obj_pos, "target": member_pos,
                                   "attrs": {"access_type": MemberAccessType.PROPERTY.value}})
                    return member_pos
                return self._emit_identifier(add_node, name=prop_name, lineno=lineno,
                                            id_type=IdentifierType.PROPERTY, file_path=file_path)

            # -- NullsafeProperty → member edge -----------------------------------
            if node_type_name == "NullsafeProperty":
                obj = getattr(ast_node, "node", None)
                prop_name = getattr(ast_node, "name", "")
                if obj:
                    obj_pos = self._walk_node(obj, add_node, add_edge, ctx_stack, file_path, 0)
                    member_pos = self._emit_identifier(
                        add_node, name=prop_name, lineno=lineno,
                        id_type=IdentifierType.PROPERTY, file_path=file_path,
                    )
                    if obj_pos is not None:
                        add_edge({"label": EdgeLabel.MEMBER.value, "source": obj_pos, "target": member_pos,
                                   "attrs": {"access_type": MemberAccessType.PROPERTY.value, "nullsafe": True}})
                    return member_pos

            # -- ArrayOffset → member edge ----------------------------------------
            if node_type_name == "ArrayOffset":
                arr = getattr(ast_node, "node", None)
                idx_expr = getattr(ast_node, "expr", None)
                if arr:
                    arr_pos = self._walk_node(arr, add_node, add_edge, ctx_stack, file_path, 0)
                    # The index expression becomes the member
                    idx_name = (str(idx_expr) if type(idx_expr) is int else
                                self._expr_text(idx_expr) if idx_expr is not None else "?")
                    member_pos = self._emit_identifier(
                        add_node, name=idx_name, lineno=lineno,
                        id_type=IdentifierType.PROPERTY, file_path=file_path,
                    )
                    if arr_pos is not None:
                        base, level = arr, 0
                        while isinstance(base, phpast.ArrayOffset):
                            base, level = base.node, level + 1
                        expr = _offset_expr(idx_expr, self._offset_ranges.get(id(ast_node), []),
                                            self._offset_source, self._offset_ranges)
                        data = json.dumps(dict(depth=level, index=expr), separators=(',', ':'))
                        add_edge({"label": EdgeLabel.MEMBER.value, "source": arr_pos, "target": member_pos,
                                   "attrs": {"access_type": MemberAccessType.ARRAY_OFFSET.value,
                                             "offset_data": data}})

                    # Decide what to return as the expression's value.
                    # For superglobals like $_GET['x'], $_POST['y'] we keep the
                    # old behaviour (return member_pos = the key node) because
                    # each key access must be tracked independently — sanitising
                    # $_GET['a'] must NOT mark $_GET['b'] as safe.
                    # For regular arrays like $catOpts[$_GET['x']] we return
                    # arr_pos (the array container) because the *value* comes
                    # from the array, not from the index expression.  This
                    # prevents taint on the key from leaking to the value.
                    _arr_name = self._expr_text(arr) if arr else ""
                    _SUPERGLOBALS = {"$_GET", "$_POST", "$_REQUEST", "$_COOKIE",
                                     "$_FILES", "$_SERVER", "$_ENV", "$_SESSION"}
                    if _arr_name.strip() in _SUPERGLOBALS:
                        return member_pos          # keep per-key tracking
                    return arr_pos if arr_pos is not None else member_pos

            # -- StaticProperty → member edge -------------------------------------
            if node_type_name == "StaticProperty":
                cls_ref = getattr(ast_node, "node", None)
                prop_name = getattr(ast_node, "name", "")
                if cls_ref:
                    cls_pos = self._walk_node(cls_ref, add_node, add_edge, ctx_stack, file_path, 0)
                    member_pos = self._emit_identifier(
                        add_node, name=prop_name, lineno=lineno,
                        id_type=IdentifierType.STATIC, file_path=file_path,
                    )
                    if cls_pos is not None:
                        add_edge({"label": EdgeLabel.MEMBER.value, "source": cls_pos, "target": member_pos,
                                   "attrs": {"access_type": MemberAccessType.STATIC_PROPERTY.value}})
                    return member_pos

            # -- StringOffset → member edge ---------------------------------------
            if node_type_name == "StringOffset":
                obj = getattr(ast_node, "node", None)
                idx_expr = getattr(ast_node, "expr", None)
                if obj:
                    obj_pos = self._walk_node(obj, add_node, add_edge, ctx_stack, file_path, 0)
                    idx_name = self._expr_text(idx_expr) if idx_expr else "?"
                    member_pos = self._emit_const(add_node, name=idx_name, lineno=lineno,
                                                  const_type=ConstType.STRING)
                    if obj_pos is not None:
                        add_edge({"label": EdgeLabel.MEMBER.value, "source": obj_pos, "target": member_pos,
                                   "attrs": {"access_type": MemberAccessType.ARRAY_OFFSET.value}})
                    return member_pos

            # -- ForeachVariable --------------------------------------------------
            if node_type_name == "ForeachVariable":
                # Fix 21c: lphply >= 2.0 stores the wrapped Variable in
                # `.name`; stock phply used `.node`.  Try both — getting
                # this wrong silently drops the foreach valvar, leaving
                # element reads with no data-flow ancestry (FN risk).
                var = getattr(ast_node, "name", None) or getattr(ast_node, "node", None)
                if var:
                    return self._walk_node(var, add_node, add_edge, ctx_stack, file_path, depth)
                return None

            # -- ClassVariable / StaticVariable → identifier -------------------------
            if node_type_name in ("ClassVariable", "StaticVariable"):
                var_name = getattr(ast_node, "name", "")
                id_type = IdentifierType.STATIC if node_type_name == "StaticVariable" else IdentifierType.PROPERTY
                pos = self._emit_identifier(add_node, name=var_name, lineno=lineno,
                                             id_type=id_type, file_path=file_path)
                initial = getattr(ast_node, "initial", None)
                if initial:
                    init_pos = self._walk_node(initial, add_node, add_edge, ctx_stack, file_path, 0)
                return pos

            # -- ClassConstant → const --------------------------------------------
            if node_type_name == "ClassConstant":
                const_name = getattr(ast_node, "name", "")
                return self._emit_const(add_node, name=const_name, lineno=lineno,
                                        const_type=ConstType.CONSTANT)

            # -- MagicConstant (e.g. __FILE__, __LINE__) → const -------------------
            if node_type_name == "MagicConstant":
                const_name = getattr(ast_node, "name", "")
                return self._emit_const(add_node, name=const_name, lineno=lineno,
                                        const_type=ConstType.CONSTANT)

            # -- Global / LexicalVariable → identifier -----------------------------
            # Fix 116a (CVE-2026-126481): phply's Global statement carries the
            # declared variables in ``nodes`` (Variable objects whose .name
            # includes the ``$``) — the old single-name read silently dropped
            # the whole statement, so `global $eraname;` left no trace in the
            # graph and cross-scope PHP variable sharing was invisible.
            # Emit ONE marker identifier (type=global) per declared variable;
            # the DFG builder's Fix 116b capture pass keys on them.
            if node_type_name == "Global":
                emitted = None
                ctx = ctx_stack[-1] if ctx_stack else None
                for child in getattr(ast_node, "nodes", []) or []:
                    var_name = getattr(child, "name", "") or ""
                    if var_name:
                        emitted = self._emit_identifier(
                            add_node, name=var_name, lineno=lineno,
                            id_type=IdentifierType.GLOBAL, file_path=file_path)
                        # attach the marker under the enclosing scope so the
                        # Fix 116b capture pass can find the declaring
                        # function (orphan markers have no scope ancestry).
                        if ctx is not None:
                            add_edge({"label": EdgeLabel.OWN.value,
                                      "source": ctx[0], "target": emitted,
                                      "attrs": {"index": depth}})
                return emitted

            if node_type_name == "LexicalVariable":
                var_name = getattr(ast_node, "name", "")
                if var_name:
                    return self._emit_identifier(add_node, name=var_name, lineno=lineno,
                                                  id_type=IdentifierType.VARIABLE, file_path=file_path)
                return None

            # -- Parameter (function call argument wrapper in phply) ---------------
            if node_type_name == "Parameter":
                # phply wraps FunctionCall/MethodCall arguments in Parameter nodes.
                # The actual expression is in the `node` attribute.
                expr_node = getattr(ast_node, "node", None)
                if expr_node:
                    return self._walk_node(expr_node, add_node, add_edge, ctx_stack, file_path, depth)
                return None

            # -- NamedParameter → identifier ---------------------------------------
            if node_type_name == "NamedParameter":
                param_name = getattr(ast_node, "name", "")
                if param_name:
                    return self._emit_identifier(add_node, name=param_name, lineno=lineno,
                                                  id_type=IdentifierType.VARIABLE, file_path=file_path)
                return None

            # -- FirstClassCallable (PHP 8.1+ `func(...)` syntax) -------------------
            # array_map(hsc(...), $d) → the callable's inner expression name
            # is in the `name` attribute (e.g. 'hsc'). We emit it as a
            # FunctionCall operator so taint analysis can see the function
            # name and determine safety via builtin_knowledge.
            if node_type_name == "FirstClassCallable":
                inner_name = getattr(ast_node, "name", None)
                if inner_name is not None:
                    # Synthesize a FunctionCall so _walk_call emits it as
                    # a proper operator node with callee + arg structure.
                    import phply.phpast as _phpast
                    if isinstance(inner_name, str):
                        fc = _phpast.FunctionCall(inner_name, [])
                        return self._walk_node(fc, add_node, add_edge, ctx_stack, file_path, depth)
                    # If name is itself an AST node (MethodCall etc.), walk it.
                    return self._walk_node(inner_name, add_node, add_edge, ctx_stack, file_path, depth)
                return None

            # Delegate to the main walk for all other node types
            return self._walk_node_base(ast_node, add_node, add_edge, ctx_stack, file_path, depth)
        finally:
            self._walk_depth -= 1


    def _walk_node_base(self, ast_node, add_node, add_edge, ctx_stack, file_path, depth) -> int | None:
        """The original walk logic for non-member nodes."""
        if ast_node is None:
            return None

        if isinstance(ast_node, list):
            for child in ast_node:
                self._walk_node_base(child, add_node, add_edge, ctx_stack, file_path, depth)
            return None

        node_type_name = type(ast_node).__name__
        lineno = getattr(ast_node, "lineno", 0)

        if node_type_name in _CLASS_NODES:
            return self._walk_class(ast_node, node_type_name, add_node, add_edge, ctx_stack, file_path, depth)
        if node_type_name in _FUNCTION_NODES:
            return self._walk_function(ast_node, node_type_name, add_node, add_edge, ctx_stack, file_path, depth)
        if node_type_name in _IMPORT_NODES:
            return self._walk_import(ast_node, node_type_name, add_node, add_edge, ctx_stack, file_path, depth)
        if node_type_name in _BRANCH_NODES:
            return self._walk_branch(ast_node, node_type_name, add_node, add_edge, ctx_stack, file_path, depth)
        if node_type_name in _CALL_NODES:
            return self._walk_call(ast_node, node_type_name, add_node, add_edge, ctx_stack, file_path, depth)
        if node_type_name in _OPERATOR_NODES:
            return self._walk_operator(ast_node, node_type_name, add_node, add_edge, ctx_stack, file_path, depth)
        if node_type_name == "Variable":
            name = getattr(ast_node, "name", "")
            # PHP $this / $self → IdentifierType.THIS
            id_type = IdentifierType.THIS if name in ("$this", "$self") else IdentifierType.VARIABLE
            return self._emit_identifier(add_node, name=name, lineno=lineno,
                                          id_type=id_type, file_path=file_path)
        if node_type_name == "Array":
            return self._walk_array_literal(ast_node, add_node, add_edge, ctx_stack, file_path, depth)
        if node_type_name == "Constant":
            name = getattr(ast_node, "name", "")
            # 细分: true/false → BOOLEAN, null → NULL, 其余 → CONSTANT
            _const_name_lower = name.lower()
            if _const_name_lower in ("true", "false"):
                const_type = ConstType.BOOLEAN
            elif _const_name_lower == "null":
                const_type = ConstType.NULL
            else:
                const_type = ConstType.CONSTANT
            return self._emit_const(add_node, name=name, lineno=lineno,
                                    const_type=const_type, literal=ast_node)
        if node_type_name == "Return":
            return self._walk_return(ast_node, add_node, add_edge, ctx_stack, file_path, depth)
        if node_type_name == "Namespace":
            self._namespace = ast_node.name or ""
            self._function_aliases = {}
            child_nodes = getattr(ast_node, "nodes", [])
            if child_nodes:
                for child in child_nodes:
                    self._walk_node(child, add_node, add_edge, ctx_stack, file_path, depth)
            return None

        # Block: transparent wrapper, walk its nodes directly
        if node_type_name == "Block":
            block_nodes = getattr(ast_node, "nodes", []) or []
            for idx, child in enumerate(block_nodes):
                self._walk_node(child, add_node, add_edge, ctx_stack, file_path, idx)
            return None

        # Fallback: walk children
        if hasattr(ast_node, "children"):
            for attr_name, child in ast_node.children():
                if child is not None:
                    self._walk_node(child, add_node, add_edge, ctx_stack, file_path, depth)
            return None

        return None

    # -- Utility: extract text representation of an expression ----------------

    def _expr_text(self, node) -> str:
        """Best-effort extraction of a text representation from an AST node."""
        if node is None:
            return ""
        if isinstance(node, str):
            return node
        if isinstance(node, phpast.Variable):
            return str(node.name) if node.name else ""
        if isinstance(node, phpast.Constant):
            return str(node.name) if node.name else ""
        if isinstance(node, phpast.ObjectProperty):
            obj_text = self._expr_text(node.node)
            return f"{obj_text}->{node.name}"
        if isinstance(node, phpast.ArrayOffset):
            arr_text = self._expr_text(node.node)
            idx_text = self._expr_text(node.expr)
            return f"{arr_text}[{idx_text}]"
        if isinstance(node, phpast.StaticProperty):
            cls_text = self._expr_text(node.node)
            return f"{cls_text}::{node.name}"
        if isinstance(node, phpast.FunctionCall):
            return f"{self._expr_text(node.name)}()"
        if isinstance(node, phpast.MethodCall):
            return f"{self._expr_text(node.node)}->{node.name}()"
        if isinstance(node, phpast.StaticMethodCall):
            cls_text = self._expr_text(node.class_)
            return f"{cls_text}::{node.name}()"
        if isinstance(node, phpast.BinaryOp):
            return f"{self._expr_text(node.left)} {node.op} {self._expr_text(node.right)}"
        if isinstance(node, phpast.Assignment):
            return f"{self._expr_text(node.node)} = {self._expr_text(node.expr)}"
        if isinstance(node, phpast.Cast):
            return f"({node.type}){self._expr_text(node.expr)}"
        name_val = getattr(node, "name", "")
        return str(name_val) if name_val else type(node).__name__
