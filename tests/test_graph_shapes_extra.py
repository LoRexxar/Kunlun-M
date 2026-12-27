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


@pytest.mark.parametrize('arg,decl,formal,expected', [
    ('null','','String Object','String'), ('null','','String Integer',None),
    ('"book"','','CharSequence Object','CharSequence'),
    ('x','int[][] x={{1}};','Object[] Object','Object[]'),
    ('x','int[] x={1};','Object[] Object','Object'),
    ('x','String[] x={};','CharSequence[] Object[]','CharSequence[]'),
    ('x','Leaf x=new Leaf();','Page Object','Page'),
])
def test_J6(tmp_path,arg,decl,formal,expected):
    code = 'interface Page {} class Leaf implements Page {} class Book {' + ''.join(
        f'int pick({s} x){{return 1;}}' for s in formal.split()) + 'int pages(){'+decl+'return pick('+arg+');}}'
    _, _, actual = _expanded_pick(tmp_path,code)
    assert actual == ([f'int pick({expected} x)'] if expected else [])
