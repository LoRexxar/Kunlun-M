"""真实参数的复合运算、原文字节和拒绝恢复边界。"""
import pytest

from tests.test_js_semantics import pipeline
from tests.test_ts_scope import build, origins


@pytest.mark.parametrize("op", "+= -= *= /= %= **= <<= >>= >>>= &= |= ^= &&= ||= ??=".split())
def test_compound(tmp_path, op):
    code = f"function read(undefined:number=7){{undefined {op} 3;return undefined}} read()"
    g = build(tmp_path, code)
    param, = g.vs.select(label="parameter", name="undefined")
    action, = g.vs.select(raw_type="augmented_assignment_expression", name=op)
    left, = g.es.select(label="ast", role="operand", _source=action.index)
    right, = g.es.select(label="ast", role="rhs", _source=action.index)
    assert origins(g, left.target) == [param.index]
    assert g.vs[right.target]["name"] == "3"
    result, = g.es.select(label="ast", role="value")
    assert origins(g, result.target) == [action.index]


@pytest.mark.parametrize("ext", [".ts", ".tsx"])
def test_original_bytes(tmp_path, ext):
    code = ('/*中文 undefined-=4*/ const $00000000="undefined-=4"; const r=/undefined/;'
            'function read(undefined:number){undefined-=4;'
            '{let undefined=8;undefined+=2;}return undefined}')
    if ext == ".tsx":
        code += "const view=<div/>;"
    path = tmp_path / ("Shelf" + ext)
    data = code.encode()
    path.write_bytes(data)
    files = [(ext, dict(list=[str(path)], count=1))]
    from core.pretreatment import Pretreatment
    pre = Pretreatment()
    pre.init_pre(str(tmp_path), files)
    try:
        pre.pre_ast_all(["typescript"])
        for tree in [pre.pre_result[str(path)]["ast_nodes"], pipeline._parse_source(str(path), "typescript")]:
            root = tree.root_node
            assert not root.has_error and root.text == data
            for needle in (b"undefined-=4", b"undefined+=2"):
                start = data.rindex(needle)
                expr = root.descendant_for_byte_range(start, start + len(needle))
                assert expr.type == "augmented_assignment_expression"
                assert expr.child_by_field_name("left").text == b"undefined"
                assert expr.text == needle
        assert path.read_bytes() == data
        assert pre.parse_context.snapshot(str(path)).text == code
    finally:
        pre.close()


@pytest.mark.parametrize("source,error", [
    ("function f(pages:number){pages+=1}", False),
    ("function f(undefined:number){undefined=1}", False),
    ("const obj={undefined:5};obj.undefined+=1;", False),
    ("type Fn=(undefined:number)=>void;undefined+=2;", True),
    ("undefined+=2;", True),
    ("function f(undefined:number){undefined +=;}", True),
    ("function f(undefined:number){undefined + = 3}", True),
    ("function f(undefined:number){undefined+=3} const bad=;", True),
])
def test_boundary(tmp_path, source, error):
    path = tmp_path / "book.ts"
    path.write_text(source, encoding="utf8")
    root = pipeline._parse_source(str(path), "typescript").root_node
    assert root.has_error == error
    assert root.text == source.encode()
