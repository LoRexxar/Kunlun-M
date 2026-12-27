"""手写语法的图关系对照。"""
import pytest
from tests.test_language_shapes import build, child, targets, _expanded_pick, _check_exit_lines


def java(tmp_path, body):
    return build(tmp_path, 'java', 'java', 'class Book {int pages(){\n' + body + '\n}}')


@pytest.mark.parametrize('arg', ["+'A'", "-'A'", '+x', '-(short)3'])
def test_J5(tmp_path, arg):
    narrow = 'short' if 'short' in arg else 'char'
    g, _, found = _expanded_pick(tmp_path, 'class Book {int pick(int x){return 1;} int pick(' +
        narrow + " x){return 2;} int pages(){char x='A';return pick(" + arg + ');}}')
    assert found == ['int pick(int x)']
    assert [v['operator'] for v in g.vs if v['type']=='unary_op'] == [arg[0]]
