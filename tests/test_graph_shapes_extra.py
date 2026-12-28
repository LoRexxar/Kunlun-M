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


@pytest.mark.parametrize('pattern,expected', [('a',[4]),('_',[2]),('3 as a',[4]),('_ as a',[4])])
def test_P1_capture(tmp_path,pattern,expected):
    _check_exit_lines(tmp_path, f'def pages():\n    a=8\n    match 3:\n        case {pattern}: pass\n    return a',expected)


def test_P1_structure(tmp_path):
    g=build(tmp_path,'python','py','def pages(x):\n    match x:\n        case {"k":[1|2,*tail],**rest} if tail: return rest')
    assert {'MatchMapping','MatchSequence','MatchOr','MatchStar'} <= set(g.vs['raw_type'])
    assert sorted(child(g,v,'lhs')['name'] for v in g.vs if v['type']=='assign') == ['rest','tail']


@pytest.mark.parametrize('catch,op,line', [('except* ValueError','raise',7),
    ('except* ExceptionGroup','pass',8), ('except ValueError','raise',9),
    ('except* ValueError','raise TypeError()',8)])
def test_P2(tmp_path,catch,op,line):
    _check_exit_lines(tmp_path, f'def pages():\n    a=8\n    try:\n        try:\n            raise ValueError()\n        {catch}: {op}\n    except ExceptionGroup: a=3\n    except TypeError: a=5\n    except ValueError: a=4\n    return a',[line])


@pytest.mark.parametrize('expr,catch,line', [('OSError(2,"book")','FileNotFoundError',4),
    ('OSError(13,"book")','PermissionError',4),('OSError()','FileNotFoundError',5),
    ('UnicodeDecodeError()','TypeError',4)])
def test_P3(tmp_path,expr,catch,line):
    _check_exit_lines(tmp_path, f'def pages():\n    try:\n        raise {expr}\n    except {catch}: a=3\n    except Exception: a=4\n    return a',[line])


@pytest.mark.parametrize('op,label,line',[('break','outer',2),('continue','inner',3),('break','',3)])
def test_J1(tmp_path,op,label,line):
    g=java(tmp_path,'outer: for(;;){\ninner: for(;;){\n'+op+' '+label+';\n}}')
    jump,=g.vs.select(raw_type_eq=op.capitalize()+'Statement')
    target,=targets(g,jump,'use')
    assert int(target['lineno'])==line and int(jump['lineno'])==4
    assert target['statement_label']==(label or 'inner')


@pytest.mark.parametrize('init',['int i=1,j=2','i=1,j=2'])
def test_J2(tmp_path,init):
    g=java(tmp_path,('' if init.startswith('int') else 'int i,j;')+'for('+init+';i<4;i++,j++){ }\nreturn 3;')
    loop,=g.vs.select(raw_type_eq='ForStatement')
    def parts(role):
        return sorted((int(e['index']),g.vs[e.target]) for e in g.es.select(_source=loop.index)
                      if e['label']=='ast' and e['role']==role)
    assert [(i,child(g,v,'lhs')['name'],child(g,v,'rhs')['name']) for i,v in parts('init')]==[(0,'i','1'),(1,'j','2')]
    assert [i for i,_ in parts('update')]==[0,1]


@pytest.mark.parametrize('op',['+=','-=','<<=','>>=','='])
def test_J3(tmp_path,op):
    g=java(tmp_path,'int n=8;\nn '+op+' 1;\nreturn n;')
    a,=g.vs.select(raw_type_eq='Assignment')
    assert a['operator']==op
    lhs=child(g,a,'lhs')
    old=child(g,g.vs.select(raw_type_eq='LocalVariableDeclaration')[0],'lhs')
    assert (lhs in targets(g,old,'dfg')) == (op!='=')
    assert child(g,g.vs.select(label_eq='return')[0],'value') in targets(g,lhs,'dfg')


@pytest.mark.parametrize('param',['x','(int x)'])
def test_J4(tmp_path,param):
    g=java(tmp_path,'int a=1;\njava.util.function.IntUnaryOperator f='+param+' -> x+a;\nreturn f.applyAsInt(7);')
    fn,=g.vs.select(name_eq='<lambda>')
    root=child(g,fn,'expression_body')
    assert root['operator']=='+'
    assert [v['name'] for v in targets(g,fn,'own') if v['label']=='parameter']==['x']
    assert [v['name'] for v in targets(g,fn,'use')]==['a']


@pytest.mark.parametrize('stmt,lines',[('b=a',[6]),('a',[6]),('b=-1',[6]),('if 0: raise ValueError()',[6]),
    ('if 1: raise ValueError()',[5]),('raise ValueError() from None',[5]),
    ('raise ValueError() from TypeError()',[5]),('b=work()',[5,6]),('b=-work()',[5,6])])
def test_P4(tmp_path,stmt,lines):
    _check_exit_lines(tmp_path,f'def pages(work):\n    a=8\n    try:\n        {stmt}\n    except ValueError: a=3\n    else: a=4\n    return a',lines)


@pytest.mark.parametrize('expr,root,inner', [
    ('-(short)3','int','short'), ('+((short)3)','int','short'),
    ('-(true?3:8)','int','int'), ('(short)-3','short','int')])
def test_J5_type(tmp_path,expr,root,inner):
    g=java(tmp_path,'return '+expr+';')
    value=child(g,g.vs.select(label_eq='return')[0],'value')
    assert value['java_type']==root
    assert child(g,value,'right' if value['type']=='type_cast' else 'operand')['java_type']==inner


@pytest.mark.parametrize('decl,expected', [
    ('interface Page {} interface Edition extends Page {} class Leaf implements Edition {}',['int pick(Page x)']),
    ('interface Page {}',[]),
])
def test_J6_external(tmp_path,decl,expected):
    _,_,actual=_expanded_pick(tmp_path,decl+' class Book {int pick(Page x){return 1;} int pick(Object x){return 2;} int pages(Leaf x){return pick(x);}}')
    assert actual==expected


@pytest.mark.parametrize('subject,pattern,value',[('[3,4]','[a,_]','3'),('[3,4]','[_,a]','4'),('{"k":3}','{"k":a}','3')])
def test_P1_nested(tmp_path,subject,pattern,value):
    src=f'def pages():\n    a=8\n    match {subject}:\n        case {pattern} if a: pass\n    return a'
    g=build(tmp_path,'python','py',src)
    write,=g.vs.select(raw_type_eq='PatternBinding')
    assert child(g,write,'rhs')['name']==value
    guard=child(g,g.vs.select(raw_type_eq='match_case')[0],'guard')
    for read in (guard,child(g,g.vs.select(label_eq='return')[0],'value')):
        assert [e.source for e in g.es.select(_target=read.index) if e['label']=='dfg']==[child(g,write,'lhs').index]


def test_J2_scope(tmp_path):
    g=java(tmp_path,'for(int i=0;i<1;i++){}\njava.util.function.IntSupplier f=()->i;\nreturn f.getAsInt();\n}\nint i=3;\nint other(){return i;')
    fn,=g.vs.select(name_eq='<lambda>')
    assert not [v for v in targets(g,fn,'use') if v['raw_type']=='VariableDeclarator']


def test_J3_index(tmp_path):
    g=java(tmp_path,'int[] books={3}; books[next()] += 1;\nreturn books[0];\n}\nint next(){return 0;')
    a,=g.vs.select(raw_type_eq='Assignment')
    assert a['operator']=='+='
    call,=g.vs.select(raw_type_eq='MethodInvocation')
    assert child(g,child(g,a,'lhs'),'operand')==call


def test_J4_void(tmp_path):
    g=java(tmp_path,'java.util.function.IntConsumer f=x -> System.out.println(x);\nreturn 1;')
    fn,=g.vs.select(name_eq='<lambda>')
    assert child(g,fn,'expression_body')['raw_type']=='MethodInvocation'
    assert not [v for v in targets(g,fn,'own') if v['label']=='return']


@pytest.mark.parametrize('pattern,values', [
    ('[0,a] | [a,0]', ['3']), ('[a,_] | [_,a]', ['0']),
    ('[a,0] | [0,a]', ['3']), ('[a,1] | [1,a]', ['8'])])
def test_R1(tmp_path, pattern, values):
    g = build(tmp_path,'python','py',f'def pages():\n    a=8\n    match [0,3]:\n        case {pattern} if a: pass\n    return a')
    read = child(g,g.vs.select(label_eq='return')[0],'value')
    def sources(v):
        return [child(g,w,'rhs')['name'] for w in g.vs if w['type']=='assign'
                and v in targets(g,child(g,w,'lhs'),'dfg')]
    assert sources(read)==values
    assert len(g.vs.select(raw_type_eq='PatternBinding'))==2
    if values!=['8']:
        assert sources(child(g,g.vs.select(raw_type_eq='match_case')[0],'guard'))==values


@pytest.mark.parametrize('subject,pattern,guard,lines', [
    ('1//0','_','True',[8]), ('3','_','1//0',[8]), ('3','2','1//0',[6]),
    ('3','_','work()',[5,6,8]), ('work()','_','True',[5,8])])
def test_R2(tmp_path,subject,pattern,guard,lines):
    _check_exit_lines(tmp_path, f'def pages(work):\n    a=8\n    try:\n        match {subject}:\n            case {pattern} if {guard}: a=3\n            case _: a=4\n    except ZeroDivisionError:\n        a=5\n    return a',lines)


def test_R2_bound(tmp_path):
    _check_exit_lines(tmp_path,'def pages():\n    a=8\n    try:\n        match 3:\n            case a if 1//0: pass\n    except ZeroDivisionError:\n        return a',[5])


@pytest.mark.parametrize('exc,action,line', [
    ('SystemExit','raise',7),('KeyboardInterrupt','raise',7),
    ('ValueError','raise',6),('SystemExit','raise ValueError()',8)])
def test_R3(tmp_path,exc,action,line):
    _check_exit_lines(tmp_path,f'def pages():\n    try:\n        try:\n            raise {exc}()\n        except* {exc}: {action}\n    except ExceptionGroup: a=3\n    except BaseExceptionGroup: a=4\n    except ValueError: a=5\n    return a',[line])


@pytest.mark.parametrize('items,line', [
    ('ValueError(), UnicodeDecodeError()',4), ('UnicodeEncodeError(), ValueError()',4),
    ('UnicodeTranslateError()',4), ('TypeError()',5), ('ValueError(), TypeError()',5)])
def test_R4(tmp_path,items,line):
    src=f'def pages():\n    try:\n        raise ExceptionGroup("books",[{items}])\n    except TypeError: a=3\n    except ExceptionGroup: a=4\n    return a'
    _check_exit_lines(tmp_path,src,[line])
    g=build(tmp_path,'python','py',src)
    assert [v['reachable'] for v in g.vs.select(raw_type_eq='ExceptHandler')]==(
        ['always','never'] if line==4 else ['never','always'])


@pytest.mark.parametrize('decl,typ,setup,arg,expected', [
    ('','Cloneable','int[] x={1};','x','Cloneable'),
    ('interface Cloneable {}','Cloneable','int[] x={1};','x','Object'),
    ('','java.io.Serializable','','"abc"','java.io.Serializable'),
    ('','java.io.Serializable','Integer n=7;','n','java.io.Serializable'),
    ('class Integer {}','java.io.Serializable','Integer n=new Integer();','n','Object'),
    ('','java.io.Serializable','String[] x={};','x','java.io.Serializable'),
])
def test_R5(tmp_path,decl,typ,setup,arg,expected):
    _,_,found=_expanded_pick(tmp_path,decl+' class Book {int pick(Object x){return 1;} int pick('+
        typ+' x){return 2;} int pages(){'+setup+'return pick('+arg+');}}')
    assert found==['int pick('+expected+' x)']


@pytest.mark.parametrize('arg,want',[('!true','boolean'),('!!flag','boolean'),('flag','Boolean'),('missing()',None)])
def test_R6(tmp_path,arg,want):
    _,_,found=_expanded_pick(tmp_path,'class Book {int pick(Boolean x){return 1;} int pick(boolean x){return 2;} int pages(Boolean flag){return pick('+arg+');}}')
    assert found==(['int pick('+want+' x)'] if want else [])


@pytest.mark.parametrize('expr,names', [
    ('title.length()+title.length()',['title']),('title.trim().length()',['title']),
    ('items.length',['items']),('b.n',['b']),('Math.abs(-3)',[]),('this.n',[]),('n',[]),
])
def test_R7(tmp_path,expr,names):
    g=build(tmp_path,'java','java','class Book {int n; int pages(String title){int[] items={1}; Book b=this; java.util.function.IntSupplier f=()->'+expr+';return f.getAsInt();}}')
    fn,=g.vs.select(name_eq='<lambda>')
    assert [v['name'] for v in targets(g,fn,'use')]==names
    assert child(g,fn,'expression_body') is not None


def test_R7_param(tmp_path):
    g=java(tmp_path,'java.util.function.ToIntFunction<String> f=title->title.length(); return f.applyAsInt("book");')
    fn,=g.vs.select(name_eq='<lambda>')
    assert targets(g,fn,'use')==[]


@pytest.mark.parametrize('exc',['ValueError()', 'ExceptionGroup("book",[ValueError()])'])
@pytest.mark.parametrize('first,second,line,flags',[
    ('ValueError','(KeyError,ExceptionGroup)',5,['always','never']),
    ('ValueError','KeyError',8,['always','never']),
    ('BaseExceptionGroup','ValueError',2,['never','never'])])
def test_R8(tmp_path,exc,first,second,line,flags):
    source=(f'def pages():\n    a=8\n    try:\n        try: raise {exc}\n'
            f'        except* {first}: a=1\n        except* {second}: a=2\n'
            '    except TypeError: pass\n    else: a=3\n    return a')
    _check_exit_lines(tmp_path,source,[line])
    g=build(tmp_path,'python','py',source)
    assert [v['reachable'] for v in g.vs.select(raw_type_eq='ExceptHandler')][:2]==flags


@pytest.mark.parametrize('header,want', [
    ('import java.io.Serializable;','Serializable'), ('import java.io.*;','Serializable'),
    ('import java.io.*; interface Serializable {}','Object'),
    ('interface Serializable {}','Object')])
def test_R9(tmp_path,header,want):
    _,_,actual=_expanded_pick(tmp_path,header+' class Book {int pick(Serializable x){return 3;} int pick(Object x){return 4;} int pages(){return pick("a");}}')
    assert actual==['int pick('+want+' x)']


def test_R9_units(tmp_path):
    from core.graph import graph_pipeline
    files=[]
    for cls,header in [('Book','import java.io.Serializable;'),('Shelf','interface Serializable {}')]:
        path=tmp_path/(cls+'.java')
        path.write_text(header+' class '+cls+' {int pick(Serializable[] x){return 3;} int pick(Object x){return 4;} int pages(){String[] x={};return pick(x);}}',encoding='utf8')
        files.append(str(path))
    g=graph_pipeline.build_ast_graph(files=[('.java',{'list':files})],language=['java'],target_directory=str(tmp_path))
    assert not graph_pipeline.graph_build_issue(g)
    found={v['fullname']:[w['signature'] for w in targets(g,v,'cg')] for v in g.vs.select(name_eq='pages')}
    assert found=={'Book.pages':['int pick(Serializable[] x)'],'Shelf.pages':['int pick(Object x)']}


@pytest.mark.parametrize('subject,guard,lines', [
    ('{"n":3}', 'True', [5]), ('[3,1//0]', 'True', [7]),
    ('(1//0,3)', 'True', [7]), ('{1//0:3}', 'True', [7]),
    ('3','False and 1//0',[6]), ('3','True or 1//0',[5]),
    ('3','True and 1//0',[7]), ('3','work() and 1//0',[6,7]),
    ('3','work()',[5,6,7])])
def test_R10(tmp_path, subject, guard, lines):
    _check_exit_lines(tmp_path, f'def pages(work):\n    a=8\n    try:\n        match {subject}:\n            case _ if {guard}: a=3\n            case _: a=4\n    except ZeroDivisionError: a=5\n    return a', lines)


@pytest.mark.parametrize('subject,pattern,value', [
    ('[3,4]', '{"n":a} | [a,4]', '3'), ('{"n":3}', '[0,a] | {"n":a}', '3'),
    ('[3,4]', '[-1,a] | [a,4]', '3'), ('[-1,4]', '[-1,a] | [a,4]', '4'),
    ('[[3,4]]', '[[3,a] | [a,4]]', '4')])
def test_R11(tmp_path, subject, pattern, value):
    g=build(tmp_path,'python','py',f'def pages():\n    a=8\n    match {subject}:\n        case {pattern}: pass\n    return a')
    read=child(g,g.vs.select(label_eq='return')[0],'value')
    assert [child(g,w,'rhs')['name'] for w in g.vs if w['type']=='assign'
            and read in targets(g,child(g,w,'lhs'),'dfg')]==[value]
    assert len(g.vs.select(raw_type_eq='PatternBinding'))==2


@pytest.mark.parametrize('items,line', [
    ('',5), ('ValueError(), TypeError',5), ('3',5),
    ('TypeError, UnicodeDecodeError()',4), ('ValueError()',6)])
def test_R12(tmp_path,items,line):
    src=f'def pages():\n    try:\n        raise ExceptionGroup("books",[{items}])\n    except TypeError: a=3\n    except ValueError: a=5\n    except ExceptionGroup: a=4\n    return a'
    _check_exit_lines(tmp_path,src,[line])
    g=build(tmp_path,'python','py',src)
    assert [v['reachable'] for v in g.vs.select(raw_type_eq='ExceptHandler')]==[
        'always' if n==line else 'never' for n in (4,5,6)]


@pytest.mark.parametrize('reverse',[False,True])
@pytest.mark.parametrize('typ,package,imp,want',[
    ('Serializable','other','java.io.*','Serializable'),
    ('Serializable','library','java.io.*','Object'),
    ('Serializable','library','java.io.Serializable','Serializable'),
    ('Cloneable','other','','Cloneable'),('Cloneable','library','','Object')])
def test_R13(tmp_path,reverse,typ,package,imp,want):
    from core.graph import graph_pipeline
    files=[]
    header='import '+imp+';' if imp else ''
    for folder,cls,src in [
        ('shelves','Book',f'package library; {header} class Book {{int pick({typ} x){{return 3;}} int pick(Object x){{return 8;}} int pages(){{int[] x={{1}};return pick(x);}}}}'),
        ('books',typ,f'package {package}; public interface {typ} {{}}')]:
        path=tmp_path/folder/(cls+'.java')
        path.parent.mkdir()
        path.write_text(src,encoding='utf8')
        files.append(str(path))
    if reverse:
        files.reverse()
    g=graph_pipeline.build_ast_graph(files=[('.java',{'list':files})],language=['java'],target_directory=str(tmp_path))
    call,=g.vs.select(name_eq='.pick')
    fn,=targets(g,call,'use')
    assert fn['signature']==f'int pick({want} x)'
    assert targets(g,g.vs.select(name_eq='pages')[0],'cg')==[fn]
    assert [v for v in targets(g,child(g,call,'arg'),'dfg') if v['label']=='parameter']==[
        v for v in targets(g,fn,'own') if v['label']=='parameter']


def test_R13_same_class(tmp_path):
    from core.graph import graph_pipeline
    files=[]
    for folder,pkg,extra in [('x','library',''),('y','other','interface Serializable {}')]:
        path=tmp_path/folder/'Book.java'
        path.parent.mkdir()
        path.write_text(f'package {pkg}; import java.io.*; {extra} class Book {{int pick(Serializable x){{return 3;}} int pick(Object x){{return 8;}} int pages(){{return pick("a");}}}}',encoding='utf8')
        files.append(str(path))
    g=graph_pipeline.build_ast_graph(files=[('.java',{'list':files})],language=['java'],target_directory=str(tmp_path))
    assert len(g.vs.select(name_eq='pages'))==2
    for call in g.vs.select(name_eq='.pick'):
        fn,=targets(g,call,'use')
        assert fn['file_path']==call['file_path']
        assert fn['signature']==('int pick(Serializable x)' if 'x/Book.java' in call['file_path'].replace('\\','/') else 'int pick(Object x)')


@pytest.mark.parametrize('subject,pattern,expected',[
    ('{-1:3}','{-1:a}',['3']), ('{-1:3}','{1:a}',['8']),
    ('{-1:3,1:4}','{1:a}|{-1:a}',['4']), ('{-1:3,-1.0:7}','{-1:a}',['7']),
    ('{0:3,-0:7}','{0:a}',['7']), ('{None:6}','{None:a}',['6']),
    ('{n:3}','{-1:a}',['8','MatchAs']), ('{**n}','{-1:a}',['8','MatchAs'])])
def test_R14(tmp_path,subject,pattern,expected):
    g=build(tmp_path,'python','py',f'def pages(n):\n    a=8\n    match {subject}:\n        case {pattern}: pass\n    return a')
    read=child(g,g.vs.select(label_eq='return')[0],'value')
    assert [child(g,w,'rhs')['name'] for w in g.vs if w['type']=='assign'
            and read in targets(g,child(g,w,'lhs'),'dfg')]==expected


@pytest.mark.parametrize('subject,guard',[('{-2:7}','True'), ('7','{-2:7}')])
def test_R14_eval(tmp_path,subject,guard):
    _check_exit_lines(tmp_path,f'def pages():\n    try:\n        match {subject}:\n            case _ if {guard}: a=3\n    except ZeroDivisionError: a=5\n    return a',[4])


@pytest.mark.parametrize('star,first,second,line,flags',[
    ('*','ValueError','int',5,['always','never']),
    ('*','ValueError','(int, KeyError)',5,['always','never']),
    ('*','(ValueError, int)','TypeError',2,['never','never']),
    ('*','int','ValueError',2,['never','never']),
    ('*','ValueError','TypeError',8,['always','never']),
    ('','ValueError','int',8,['always','never']),
    ('','(ValueError, int)','ValueError',2,['never','never']),
    ('','KeyError','int',2,['never','never'])])
def test_R15(tmp_path,star,first,second,line,flags):
    src=(f'def pages():\n    a=8\n    try:\n        try: raise ValueError()\n'
         f'        except{star} {first}: a=1\n        except{star} {second}: a=2\n'
         '    except TypeError: pass\n    else: a=3\n    return a')
    _check_exit_lines(tmp_path,src,[line])
    g=build(tmp_path,'python','py',src)
    assert [v['reachable'] for v in g.vs.select(raw_type_eq='ExceptHandler')][:2]==flags


@pytest.mark.parametrize('name',['int','custom'])
def test_R15_shadow(tmp_path,name):
    src=f'def pages({name}):\n    a=8\n    try:\n        try: raise ValueError()\n        except* {name}: a=1\n    except TypeError: a=2\n    return a'
    _check_exit_lines(tmp_path,src,[5,6])


def _book_packages(tmp_path, units, reverse):
    from core.graph import graph_pipeline
    paths = []
    for i, source in enumerate(units):
        name = source.split('public class ')[1].split()[0] if 'public class ' in source else 'Book'
        path = tmp_path / str(i) / (name + '.java')
        path.parent.mkdir()
        path.write_text(source, encoding='utf8')
        paths.append(str(path))
    if reverse:
        paths.reverse()
    graph = graph_pipeline.build_ast_graph(files=[('.java', {'list': paths})],
                                            language=['java'], target_directory=str(tmp_path))
    assert not graph_pipeline.graph_build_issue(graph)
    return graph


def _assert_page_target(graph, pages, signature, package):
    target, = targets(graph, pages, 'cg')
    assert target['signature'] == signature
    assert any(v['java_package'] == package and target in targets(graph, v, 'own')
               for v in graph.vs.select(label_eq='class'))
    call, = [v for v in graph.vs.select(name_eq='.pick') if v['file_path'] == pages['file_path']]
    assert targets(graph, call, 'use') == [target]
    param, = [v for v in targets(graph, target, 'own') if v['label'] == 'parameter']
    assert [v for v in targets(graph, child(graph, call, 'arg'), 'dfg') if v['label'] == 'parameter'] == [param]


@pytest.mark.parametrize('package', ['', 'library'])
@pytest.mark.parametrize('decl,expected', [
    ('interface Page {} class Leaf implements Page {}', 'Page'),
    ('class Page {} class Leaf extends Page {}', 'Page'),
    ('interface Page {} class Node implements Page {} class Leaf extends Node {}', 'Page'),
    ('class Page {} class Leaf {}', 'Object'), ('class Page {}', 'Page')])
def test_R16_local(tmp_path, package, decl, expected):
    head = f'package {package};' if package else ''
    typ = 'Leaf' if 'Leaf' in decl else 'Page'
    graph = _book_packages(tmp_path, [head + decl + ' class Book {int pick(Page x){return 3;} '
                           'int pick(Object x){return 8;} int pages(' + typ + ' a){return pick(a);}}'], False)
    _assert_page_target(graph, graph.vs.select(name_eq='pages')[0], f'int pick({expected} x)', package)


@pytest.mark.parametrize('reverse', [True, False])
@pytest.mark.parametrize('derived', ['library', 'library.sub'])
def test_R16_packages(tmp_path, reverse, derived):
    units = []
    for pkg in ('library', 'library.sub'):
        ext = ' extends Page' if pkg == derived else ''
        units.append(f'package {pkg}; class Page {{}} class Leaf{ext} {{}} class Book {{'
                     'int pick(Page[] x){return 3;} int pick(Object x){return 8;} '
                     'int pages(Leaf[] a){return pick(a);}}')
    g = _book_packages(tmp_path, units, reverse)
    assert len(g.vs.select(name_eq='pages')) == 2
    for pages in g.vs.select(name_eq='pages'):
        pkg, = [v['java_package'] for v in g.vs.select(label_eq='class') if pages in targets(g, v, 'own')]
        _assert_page_target(g, pages, 'int pick(Page[] x)' if pkg == derived else 'int pick(Object x)', pkg)


@pytest.mark.parametrize('reverse', [True, False])
@pytest.mark.parametrize('base', ['import paper.Page; public class Leaf extends Page {}',
                                  'public class Leaf extends paper.Page {}'])
def test_R16_import(tmp_path, reverse, base):
    g = _book_packages(tmp_path, [
        'package paper; public class Page {}',
        'package paper.sub; ' + base,
        'package library; import paper.sub.Leaf; class Page {} class Book {'
        'int pick(paper.Page x){return 3;} int pick(Object x){return 8;} '
        'int pages(Leaf a){return pick(a);}}'], reverse)
    _assert_page_target(g, g.vs.select(name_eq='pages')[0], 'int pick(paper.Page x)', 'library')


@pytest.mark.parametrize('reverse', [True, False])
@pytest.mark.parametrize('override', [True, False])
def test_R16_inherited(tmp_path, reverse, override):
    method = 'public int pick(paper.Page x){return 5;}' if override else ''
    g = _book_packages(tmp_path, [
        'package paper; public class Page {}',
        'package stacks; import paper.Page; public class Shelf {public int pick(Page x){return 3;}}',
        'package library; import stacks.Shelf; class Leaf extends paper.Page {} '
        'class Book extends Shelf {' + method + ' int pick(Object x){return 8;} '
        'int pages(Leaf a){return pick(a);}}'], reverse)
    _assert_page_target(g, g.vs.select(name_eq='pages')[0],
                        'int pick(paper.Page x)' if override else 'int pick(Page x)',
                        'library' if override else 'stacks')


def test_R16_unknown_parent(tmp_path):
    g = _book_packages(tmp_path, [
        'package library; class Page {} class Leaf extends external.Base {} '
        'class Book {int pick(Page x){return 3;} int pick(Object x){return 8;} '
        'int pages(Leaf a){return pick(a);}}'], False)
    assert not targets(g, g.vs.select(name_eq='pages')[0], 'cg')
    assert not targets(g, g.vs.select(name_eq='.pick')[0], 'use')


def test_R16_super(tmp_path):
    g = _book_packages(tmp_path, [
        'package library; class Page {} class Leaf extends Page {} '
        'class Shelf {int pick(Page x){return 3;} int pick(Object x){return 8;}} '
        'class Book extends Shelf {int pages(Leaf a){return super.pick(a);}}'], False)
    fn, = targets(g, g.vs.select(name_eq='pages')[0], 'cg')
    assert fn['signature'] == 'int pick(Page x)'
    assert any(fn in targets(g, call, 'use') for call in g.vs.select(name_eq='super.pick'))


def _check_book_call(g, expected):
    pages, = g.vs.select(name_eq='pages')
    call, = [v for v in g.vs.select(label_eq='operator') if v['name'].split('.')[-1]=='pick']
    methods = [v for v in g.vs.select(name_eq='pick') if v['raw_type']=='MethodDeclaration']
    chosen = [v for v in methods if v['signature']==expected]
    assert len(chosen)==int(expected is not None)
    assert [v for v in targets(g,call,'use') if v in methods]==chosen
    assert [v for v in targets(g,pages,'cg') if v in methods]==chosen
    assert [v for v in targets(g,child(g,call,'arg'),'dfg') if v['label']=='parameter']==[
        v for m in chosen for v in targets(g,m,'own') if v['label']=='parameter']


@pytest.mark.parametrize('pkg,access,entry,want', [
    ('desk','public','','Page'), ('desk','protected','','Page'),
    ('stacks','','','Page'), ('desk','','','Object'),
    ('stacks','private','','Object'), ('desk','private','','Object'),
    ('desk','','super.','Object'), ('desk','protected','super.','Page'),
    ('desk','','s.','Object'), ('desk','protected','s.','Object'),
    ('desk','protected','b.','Page'), ('stacks','protected','s.','Page')])
def test_R17_access(tmp_path,pkg,access,entry,want):
    g = _book_packages(tmp_path, [
        'package stacks; public class Page {}',
        'package stacks; public class Shelf { '+access+' int pick(Page x){return 3;} public int pick(Object x){return 8;}}',
        'package '+pkg+'; import stacks.Shelf; import stacks.Page; public class Book extends Shelf {'
        'int pages(Shelf s,Book b,Page x){return '+entry+'pick(x);}}'],False)
    _check_book_call(g,'int pick('+want+' x)')
    method, = g.vs.select(signature_eq='int pick(Page x)')
    assert method['java_access']==(access or 'package')
    assert method['java_owner']=='stacks.Shelf' and method['java_package']=='stacks'


@pytest.mark.parametrize('entry',['','super.','s.'])
def test_R17_no_fallback(tmp_path,entry):
    g = _book_packages(tmp_path, [
        'package stacks; public class Shelf {private int pick(int x){return 3;}}',
        'package desk; import stacks.Shelf; public class Book extends Shelf {'
        'int pages(Shelf s){return '+entry+'pick(3);}}'],False)
    _check_book_call(g,None)


def test_R17_same_owner(tmp_path):
    g = _book_packages(tmp_path, [
        'package library; interface Title {int label();} class Book {'
        'private static int pick(int x){return 3;} int pages(){return pick(1);}}'],False)
    _check_book_call(g,'int pick(int x)')
    assert g.vs.select(signature_eq='int pick(int x)')[0]['java_access']=='private'
    assert g.vs.select(signature_eq='int label()')[0]['java_access']=='public'


@pytest.mark.parametrize('decl,remote,expected', [
    ('class Leaf implements Marker {}','',None),
    ('class Parent implements Marker {} class Leaf extends Parent {}','',None),
    ('class Leaf implements Marker, Page {}','','Page'),
    ('class Parent implements Page {} class Leaf extends Parent implements Marker {}','','Page'),
    ('class Leaf implements Marker {}','extends paper.Page','Page'),
    ('class Leaf implements Marker {}',' ','Object')])
def test_R18_interface(tmp_path,decl,remote,expected):
    units = ['package paper; public interface Page {}',
             'package desk; import paper.Page; interface Marker extends ext.Remote {} '+decl+
             ' class Book {int pick(Page x){return 3;} int pick(Object x){return 8;} '
             'int pages(Leaf x){return pick(x);}}']
    if remote:
        units.append('package ext; public interface Remote '+remote+' {}')
    g = _book_packages(tmp_path,units,False)
    _check_book_call(g, f'int pick({expected} x)' if expected else None)


def test_R18_limit(tmp_path):
    chain = ' '.join(f'interface T{i} extends T{i+1} {{}}' for i in range(21))
    g = _book_packages(tmp_path, ['package desk; interface Page {} '+chain+
        ' interface T21 extends Page {} class Leaf implements T0 {} class Book {'
        'int pick(Page x){return 3;} int pick(Object x){return 8;} int pages(Leaf x){return pick(x);}}'],False)
    _check_book_call(g,None)


def test_R17_construct_receiver(tmp_path):
    g = _book_packages(tmp_path, ['package desk; class Leaf {} class Book {'
        'private int pick(Leaf x){return 3;} int pages(){Leaf x=new Leaf();return pick(x);}}'],False)
    _check_book_call(g,'int pick(Leaf x)')


def _assert_dispatch(g, owners):
    pages, = g.vs.select(name_eq='pages')
    call, = [v for v in g.vs.select(label_eq='operator') if v['name'].split('.')[-1] == 'pick']
    methods = [v for v in g.vs.select(name_eq='pick') if v['raw_type'] == 'MethodDeclaration']
    selected = [v for v in methods if v['java_owner'] in owners and 'Page ' not in v['signature']
                and ',' not in v['signature']]
    assert sorted(v['java_owner'] for v in selected) == sorted(owners)
    ids = sorted(v.index for v in selected)
    params = sorted(p.index for m in selected for p in targets(g, m, 'own') if p['label'] == 'parameter')
    assert len(params) == len(ids)
    actual = [sorted(v.index for v in targets(g, src, label) if v in methods)
              for src, label in [(call, 'use'), (pages, 'cg')]]
    actual.append(sorted(v.index for v in targets(g, child(g, call, 'arg'), 'dfg')
                         if v['label'] == 'parameter'))
    assert actual == [ids, ids, params]


@pytest.mark.parametrize('reverse', [False, True])
@pytest.mark.parametrize('interface', [False, True])
@pytest.mark.parametrize('extra,override', [
    ('', False), ('private int pick(Page p){return 2;}', False),
    ('public int pick(Page p){return 2;}', False),
    ('public int pick(Object x,int n){return n;}', False),
    ('', True), ('private int pick(Page p){return 2;}', True),
    ('public int pick(Page p){return 2;}', True)])
def test_R19_dispatch(tmp_path, reverse, interface, extra, override):
    parent = ('interface Shelf {default ' if interface else 'class Shelf {public ')
    parent += 'int pick(Object x){return 3;}}'
    impl = 'public int pick(Object item){return 8;}' if override else ''
    leaf = 'class Leaf ' + ('implements' if interface else 'extends') + ' Shelf {' + impl + extra + '}'
    source = 'class Page {}' + (leaf + parent if reverse else parent + leaf)
    source += 'class Book {int pages(){Shelf s=new Leaf(); Page x=new Page();return s.pick(x);}}'
    _assert_dispatch(_book_packages(tmp_path, [source], False), ['Shelf', 'Leaf'] if override else ['Shelf'])


@pytest.mark.parametrize('decl,expected', [
    ('class Shelf {public static int pick(Object x){return 3;}}'
     'class Leaf extends Shelf {public static int pick(Object x){return 8;}}', ['Shelf']),
    ('class Shelf {public int pick(Object x){return 3;}}'
     'class Middle extends Shelf {public int pick(Object x){return 8;}}'
     'class Leaf extends Middle {public int pick(Page x){return 9;}}', ['Shelf', 'Middle']),
    ('interface Shelf {int pick(Object x);}'
     'class Leaf implements Shelf {public int pick(Object x){return 8;} public int pick(Page x){return 9;}}',
     ['Shelf', 'Leaf']),
    ('abstract class Shelf {abstract int pick(Object x);}'
     'class Leaf extends Shelf {int pick(Object x){return 8;} int pick(Page x){return 9;}}', ['Shelf', 'Leaf'])])
def test_R19_dispatch_chain(tmp_path, decl, expected):
    source = 'class Page {}' + decl + 'class Book {int pages(){Shelf s=new Leaf(); Page x=new Page();return s.pick(x);}}'
    _assert_dispatch(_book_packages(tmp_path, [source], False), expected)


def test_R19_array(tmp_path):
    source = ('class Shelf {public int pick(Object... x){return 3;}}'
              'class Leaf extends Shelf {public int pick(java.lang.Object[] y){return 8;} '
              'public int pick(Object[][] y){return 9;}}'
              'class Book {int pages(){Shelf s=new Leaf();Object[] x={};return s.pick(x);}}')
    g = _book_packages(tmp_path, [source], False)
    pages, = g.vs.select(name_eq='pages')
    assert sorted(v['signature'] for v in targets(g, pages, 'cg') if v['name']=='pick') == [
        'int pick(Object... x)', 'int pick(java.lang.Object[] y)']


@pytest.mark.parametrize('reverse', [False, True])
@pytest.mark.parametrize('default', [False, True])
@pytest.mark.parametrize('kind,provider', [
    ('inherited', 'Index'), ('overload', 'Index'), ('grandparent', 'Index'),
    ('shared', 'Index'), ('direct', 'Leaf'), ('abstract', 'Leaf')])
def test_R20_provider(tmp_path, reverse, default, kind, provider):
    api = 'interface Shelf {' + ('default int pick(Object x){return 3;}' if default
                                else 'int pick(Object x);') + '}'
    impl = 'public int pick(Object item){return 8;}'
    other = 'public int pick(Page p){return 9;}'
    parts = [api, 'class Index {' + impl + '}']
    base = 'Index'
    if kind == 'grandparent':
        parts.append('class Middle extends Index {' + other + '}')
        base = 'Middle'
    elif kind == 'abstract':
        parts.append('abstract class Middle extends Index implements Shelf {public abstract int pick(Object x);}')
        base = 'Middle'
    elif kind == 'shared':
        parts.append('class Volume extends Index implements Shelf {}')
    body = impl if kind in ('direct', 'abstract') else other if kind == 'overload' else ''
    parts.append('class Leaf extends ' + base + ' implements Shelf {' + body + '}')
    source = 'class Page {}' + ''.join(reversed(parts) if reverse else parts)
    source += 'class Book {int pages(){Shelf s=new Leaf();Page x=new Page();return s.pick(x);}}'
    _assert_dispatch(_book_packages(tmp_path, [source], False), ['Shelf', provider])


@pytest.mark.parametrize('decl', ['public int pick(Page p){return 9;}',
                                  'private int pick(Object p){return 9;}'])
def test_R20_default(tmp_path, decl):
    source = ('class Page {} interface Shelf {default int pick(Object x){return 3;}}'
              'class Index {' + decl + '} class Leaf extends Index implements Shelf {}'
              'class Book {int pages(){Shelf s=new Leaf();Page x=new Page();return s.pick(x);}}')
    _assert_dispatch(_book_packages(tmp_path, [source], False), ['Shelf'])


@pytest.mark.parametrize('reverse', [False, True])
def test_R20_final(tmp_path, reverse):
    g = _book_packages(tmp_path, [
        'package library; public class Index {public final int pick(java.lang.Object item){return 8;}}',
        'package desk; import library.Index; interface Shelf {int pick(Object x);}'
        'class Leaf extends Index implements Shelf {}'
        'class Book {int pages(){Shelf s=new Leaf();Object x=new Object();return s.pick(x);}}'
    ], reverse)
    _assert_dispatch(g, ['desk.Shelf', 'library.Index'])


_PY_BOOKS = """class Page:
    def pick(self, count): return count+1
class Cover:
    def pick(self, count): return count+5
class Extra:
    def pick(self, count): return count+9
"""


def _python_pick(g, expected, caller="pages"):
    call, = [v for v in g.vs.select(name_eq="pick") if v["label"] == "operator"]
    context, = g.vs.select(name_eq=caller, label_eq="function")
    arg, = g.vs.select(name_eq="7", label_eq="const")
    methods = {m.index: c for c in g.vs.select(label_eq="class")
               for m in targets(g, c, "own") if m["name"] == "pick"}
    params = {p.index: fn for fn in methods for p in targets(g, g.vs[fn], "own") if p["label"]=="parameter"}
    chosen = sorted(fn for fn,c in methods.items() if c["name"] in expected)
    assert len(chosen) == len(expected)
    assert [sorted(m.index for m in targets(g, src, edge) if m.index in methods)
            for src,edge in [(call,"use"),(context,"cg")]] == [chosen,chosen]
    assert sorted(p.index for p in targets(g,arg,"dfg") if p.index in params) == sorted(
        i for i,m in params.items() if m in chosen and g.vs[i]["name"]=="count")


@pytest.mark.parametrize("body,expected", [
    ("return Page().pick(7)", ["Page"]),
    ("s=Page(); a=s; s=Cover(); return a.pick(count=7)", ["Page"]),
    ("C=Cover; s=C(); return s.pick(7)", ["Cover"]),
    ("s=Cover(); s=Page(); return s.pick(7)", ["Page"]),
    ("return Page.pick(Page(),7)", ["Page"]),
    ("s=Page(); return s.pick(7 if (s:=Cover()) else 0)", ["Page"]),
    ("if flag: s=Page()\n    else: s=Cover()\n    return s.pick(7)", ["Page","Cover"]),
    ("return Leaf().pick(7)", ["Page"]),
])
def test_R21_receivers(tmp_path, body, expected):
    src = _PY_BOOKS + "class Leaf(Page): pass\ndef pages(flag=True):\n    " + body
    g = build(tmp_path, "python", "py", src)
    if ":=" in body:
        call, = g.vs.select(name_eq="pick", label_eq="operator")
        fn, = targets(g, call, "use")
        assert fn in targets(g,g.vs.select(name_eq="Page")[0],"own")
    else:
        _python_pick(g, expected)


@pytest.mark.parametrize("deco,params", [("staticmethod","count"),("classmethod","cls,count")])
@pytest.mark.parametrize("receiver", ["Page","Page()"])
def test_R21_descriptor(tmp_path, deco, params, receiver):
    src = _PY_BOOKS.replace("def pick(self, count)",f"@{deco}\n    def pick({params})",1)
    _python_pick(build(tmp_path,"python","py",src+f"def pages(): return {receiver}.pick(7)"), ["Page"])


def test_R21_super(tmp_path):
    src = _PY_BOOKS + """class Leaf(Page):
    def pick(self,count): return 11
    def pages(self): return super().pick(7)
"""
    _python_pick(build(tmp_path,"python","py",src), ["Page"])


def test_R21_local(tmp_path):
    src = _PY_BOOKS + """def pages():
    class Page:
        def pick(self,count): return count
    return Page().pick(7)
"""
    g = build(tmp_path,"python","py",src)
    pages, = g.vs.select(name_eq="pages")
    inner, = [v for v in targets(g,pages,"own") if v["label"]=="class"]
    fn, = [v for v in targets(g,inner,"own") if v["label"]=="function"]
    call, = g.vs.select(name_eq="pick",label_eq="operator")
    assert targets(g,call,"use")==[fn]


@pytest.mark.parametrize("body", ["factory().pick(7)", "super().pick(7)", "(Page() if flag else factory()).pick(7)",
                                   "(Page() if flag else Page).pick(7)"])
def test_R21_uncertain(tmp_path, body):
    src = _PY_BOOKS + "class Leaf(Page):\n    def pages(self,super,factory,flag): return " + body
    g = build(tmp_path,"python","py",src)
    call, = g.vs.select(name_eq="pick",label_eq="operator")
    assert call["receiver_kind"]=="unknown"
    assert len(targets(g,call,"use")) > 1


@pytest.mark.parametrize("before", ["s.pick=other", "Page.pick=other"])
def test_R21_replacement(tmp_path, before):
    src = _PY_BOOKS + f"def pages(other):\n    s=Page()\n    {before}\n    return s.pick(7)"
    g = build(tmp_path, "python", "py", src)
    call, = g.vs.select(name_eq="pick", label_eq="operator")
    assert not call.attributes().get("receiver_targets")
    assert len(targets(g,call,"use")) > 1


def _assert_generic(g, caller, owners, call_name="s.pick"):
    pages, = g.vs.select(name_eq=caller, label_eq="function")
    call, = [v for v in g.vs.select(name_eq=call_name) if v["label"]=="operator"
             and v["lineno"]==pages["lineno"]]
    methods = {v.index:v["java_owner"] for v in g.vs if v["raw_type"]=="MethodDeclaration" and v["name"]=="pick"}
    expected = sorted(i for i,owner in methods.items() if owner in owners and "Paper " not in g.vs[i]["signature"])
    assert len(expected)==len(owners)
    arg = child(g,call,"arg")
    assert [sorted(v.index for v in targets(g,src,label) if v.index in methods)
            for src,label in [(call,"use"),(pages,"cg")]] == [expected,expected]
    assert sorted(v.index for v in targets(g,arg,"dfg") if v["label"]=="parameter")==sorted(
        v.index for i in expected for v in targets(g,g.vs[i],"own") if v["label"]=="parameter")


@pytest.mark.parametrize("reverse", [True,False])
@pytest.mark.parametrize("link,extra,typ,owner", [
    ("extends Shelf<Page>","","Page","Leaf"),
    ("implements Shelf<Page>","","Page","Leaf"),
    ("extends Mid<Page>","class Mid<K> extends Shelf<K> {}","Page","Leaf"),
    ("extends Shelf<Page>","","Page[]","Leaf"),
    ("extends Index implements Shelf<Page>","class Index {public int pick(Page y){return 8;}}","Page","Index"),
    ("extends Shelf","","Page",None),
    ("extends Shelf<Missing>","","Page",None)])
def test_R22_signature(tmp_path,reverse,link,extra,typ,owner):
    formal = "T[]" if typ.endswith("[]") else "T"
    api = ("interface Shelf<T> {int pick("+formal+" p);}" if "implements" in link else
           "class Shelf<T> {public int pick("+formal+" p){return 3;}}")
    leaf = "class Leaf "+link+" {public int pick(Paper p){return 9;}"
    if owner != "Index":
        leaf += "public int pick("+typ+" p){return 8;}"
    units = ["class Paper {} class Page extends Paper {} "+api+extra,leaf+"}",
             "class Book {int pages(Shelf<Page> s,"+typ+" x){return s.pick(x);}}"]
    _assert_generic(_book_packages(tmp_path,units,reverse),"pages",["Shelf"]+([owner] if owner else []))


@pytest.mark.parametrize("reverse", [True, False])
def test_R22_units(tmp_path, reverse):
    units = ["package paper; public class Page {}", "package other; public class Page {}",
             "package api; public interface Shelf<T> {int pick(T x);}",
             "package library; import paper.Page; class A implements api.Shelf<Page> {public int pick(Page x){return 8;}}",
             "package desk; import other.Page; class B implements api.Shelf<Page> {public int pick(Page x){return 9;}}",
             "package books; import api.Shelf; class Book {\n"
             "int pages(Shelf<paper.Page> s,paper.Page x){return s.pick(x);}\n"
             "int covers(Shelf<other.Page> s,other.Page x){return s.pick(x);}}"]
    g = _book_packages(tmp_path,units,reverse)
    _assert_generic(g,"pages",["api.Shelf","library.A"])
    _assert_generic(g,"covers",["api.Shelf","desk.B"])


def test_R22_shadow(tmp_path):
    src = ("class Page {} class Shelf<T> {public <T> int pick(T x){return 3;}}"
           "class Leaf extends Shelf<Page> {public int pick(Page x){return 8;}}"
           "class Book {int pages(Shelf<Page> s, Page x){return s.pick(x);}}")
    _assert_generic(_book_packages(tmp_path,[src],False),"pages",["Shelf"])


_GENERIC_BOOK = """class Page {} class Cover {}
class Shelf<T> { public int pick(T x){return 3;} }
class Leaf extends Shelf<Page> {public int pick(Page x){return 8;}}
class Other extends Shelf<Cover> {public int pick(Cover x){return 6;}}
class Extra extends Shelf<Page> {public int pick(Page x){return 9;}}
"""


@pytest.mark.parametrize("reverse", [True, False])
def test_R23_fields(tmp_path, reverse):
    units = [_GENERIC_BOOK, """class Book {
int pages(Page x){return s.pick(x);}
int shadow(Shelf<Cover> s,Cover x){return s.pick(x);}
int explicit(Shelf<Cover> s,Page x){return this.s.pick(x);}
private final Shelf<Page> s=new Leaf();
}
class Album { Shelf<Cover> s=new Other();
int covers(Cover x){return s.pick(x);}
}"""]
    g = _book_packages(tmp_path, units, reverse)
    for name in ("pages", "explicit"):
        _assert_generic(g, name, ["Shelf", "Leaf", "Extra"],
                        "this.s.pick" if name == "explicit" else "s.pick")
    for name in ("covers", "shadow"):
        _assert_generic(g, name, ["Shelf", "Other"])


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("arg,formal,selected", [
    ("Page", "Paper", "T"), ("Page", "Cover", "T"),
    ("Paper", "Paper", "Paper"), ("Page[]", "Paper[]", "T[]")])
def test_R24_before_overload(tmp_path, reverse, arg, formal, selected):
    suffix = "[]" if arg.endswith("[]") else ""
    methods = ["int pick(T"+suffix+" x){return 3;}", "int pick("+formal+" x){return 8;}"]
    src = ("class Page extends Paper {} class Paper {} class Cover {} "
           "class Shelf<Z,T>{" + "".join(methods[::-1] if reverse else methods) + "}"
           "class Mid<K,V> extends Shelf<V,K>{}"
           "class Book {int pages(Mid<Page,Cover> s,"+arg+" x){return s.pick(x);}}")
    g = _book_packages(tmp_path,[src],False)
    fn, = [v for v in g.vs.select(name_eq="pick", label_eq="function")
           if v["signature"] == "int pick("+selected+" x)"]
    call, = g.vs.select(name_eq="s.pick",label_eq="operator")
    pages, = g.vs.select(name_eq="pages",label_eq="function")
    assert targets(g,call,"use") == targets(g,pages,"cg") == [fn]
    assert [v for v in targets(g,child(g,call,"arg"),"dfg") if v["label"]=="parameter"] == [
        v for v in targets(g,fn,"own") if v["label"]=="parameter"]


def test_R24_two_receivers(tmp_path):
    src = _GENERIC_BOOK.replace("class Page {} class Cover {}",
                                "class Paper {} class Page extends Paper {} class Cover extends Paper {}")
    src = src.replace("class Shelf<T> {", "class Shelf<T> { int pick(Paper x){return 4;}")
    src += """class Book {
int pages(Shelf<Page> s,Page x){return s.pick(x);}
int covers(Shelf<Cover> s,Cover x){return s.pick(x);}
}"""
    g = _book_packages(tmp_path, [src], False)
    _assert_generic(g, "pages", ["Shelf", "Leaf", "Extra"])
    _assert_generic(g, "covers", ["Shelf", "Other"])


@pytest.mark.parametrize("prefix,base", [("", "object"), ("Root=object", "Root")])
def test_R25_root(tmp_path, prefix, base):
    src = prefix + "\n" + _PY_BOOKS.replace("Page:", f"Page({base}):")
    _python_pick(build(tmp_path, "python", "py", src + """
class Leaf(Page):
    def pages(book): return super().pick(7)
"""), ["Page"])


@pytest.mark.parametrize("setup,base,owner", [
    ("Root=object; Root=Cover", "Root", "Cover"),
    ("class object(Page): pass", "object", "Page"),
    ("", "factory()", None)])
def test_R25_shadow(tmp_path, setup, base, owner):
    src = _PY_BOOKS + f"""def pages(factory):
    {setup}
    class Book({base}): pass
    return Book().pick(7)
"""
    g = build(tmp_path, "python", "py", src)
    if owner:
        _python_pick(g, [owner])
    else:
        call, = g.vs.select(name_eq="pick", label_eq="operator")
        assert not call.attributes().get("receiver_targets")


@pytest.mark.parametrize("body,expected", [
    ("return book.pick(7)", ["Leaf"]),
    ("return super(Leaf,book).pick(7)", ["Page"]),
    ("book=Cover(); return book.pick(7)", ["Cover"])])
def test_R26_receiver(tmp_path, body, expected):
    src = _PY_BOOKS + f"""class Leaf(Page):
    def pick(book,count): return count
    def read(book): {body}
def pages(): return Leaf().read()
"""
    _python_pick(build(tmp_path, "python", "py", src), expected, "read")


@pytest.mark.parametrize("other", [True, False])
def test_R26_inherited_body(tmp_path, other):
    src = _PY_BOOKS + """class Base(Page):
    def read(book): return book.pick(7)
class Leaf(Base):
    def pick(book,count): return count
class Tab(Base): pass
class Spare(Base):
    def pick(book,count): return count+10
def pages(flag): return """ + ("(Leaf() if flag else Tab())" if other else "Leaf()") + ".read()"
    _python_pick(build(tmp_path, "python", "py", src), ["Page","Leaf"] if other else ["Leaf"], "read")


@pytest.mark.parametrize("method", [
    "@staticmethod\n    def read(book): return book.pick(7)",
    "def read(book,super): return super(Leaf,book).pick(7)"])
def test_R26_unproven(tmp_path, method):
    g = build(tmp_path, "python", "py", _PY_BOOKS + f"class Leaf(Page):\n    {method}\n")
    call, = g.vs.select(name_eq="pick", label_eq="operator")
    assert not call.attributes().get("receiver_targets")


@pytest.mark.parametrize("method,override,expected", [
    ("def make(book): return Page()", "pass", "Page"),
    ("@staticmethod\n    def make(): return Page()", "pass", "Page"),
    ("@classmethod\n    def make(cls): return cls()", "pass", "Shop"),
    ("def make(book): return Page()", "def make(book): return Cover()", "Cover"),
    ("def make(book): return Page()", "make=unknown", None),
    ("def make(book): return factory()", "pass", None)])
def test_R27_inherited_factory(tmp_path, method, override, expected):
    src = _PY_BOOKS + f"""class Factory:
    {method}
class Mid(Factory): pass
class Shop(Mid):
    def pick(book,count): return count
    {override}
def pages(): return Shop().make().pick(7)
"""
    g = build(tmp_path, "python", "py", src)
    if expected:
        _python_pick(g, [expected])
    else:
        call, = g.vs.select(name_eq="pick", label_eq="operator")
        assert not call.attributes().get("receiver_targets")


@pytest.mark.parametrize("order", ["read wrap relay", "read relay wrap", "wrap read relay",
                                    "wrap relay read", "relay read wrap", "relay wrap read"])
@pytest.mark.parametrize("entry,owners", [
    ("Leaf().relay()", ["Leaf"]),
    ("Leaf().read() if flag else Tab().relay()", ["Leaf", "Tab"]),
    ("Leaf().wrap() if flag else Tab().relay()", ["Leaf", "Tab"])])
def test_R28_order(tmp_path, order, entry, owners):
    bodies = dict(read="b.pick(7)", wrap="b.read()", relay="b.wrap()")
    methods = "".join(f"    def {name}(b): return {bodies[name]}\n" for name in order.split())
    src = _PY_BOOKS + "class Base(Page):\n" + methods + """
class Leaf(Base):
    def pick(b,count): return count
class Tab(Base):
    def pick(b,count): return count+1
class Spare(Base):
    def pick(b,count): return count+2
def pages(flag): return """ + entry
    _python_pick(build(tmp_path, "python", "py", src), owners, "read")


@pytest.mark.parametrize("entry", ["Leaf().start()", "Leaf().start() if flag else Leaf().read()",
                                   "Leaf().read() if flag else Tab().start()"])
def test_R28_cycle(tmp_path, entry):
    src = _PY_BOOKS + """class Base(Page):
    def read(b): return b.pick(7)
    def step(b): return b.read()
    def wrap(b): return b.step()
    def relay(b): return b.wrap() if flag else b.start()
    def start(b): return b.relay()
class Leaf(Base):
    def pick(b,count): return count
class Tab(Base):
    def pick(b,count): return count+1
def pages(flag): return """ + entry
    _python_pick(build(tmp_path, "python", "py", src),
                 ["Leaf","Tab"] if "Tab" in entry else ["Leaf"], "read")


def test_R28_partial_entry(tmp_path):
    src = _PY_BOOKS + """class Leaf(Page):
    def read(b): return b.pick(7)
def pages(flag, factory): return Leaf().read() if flag else factory().read()
"""
    g = build(tmp_path, "python", "py", src)
    call, = g.vs.select(name_eq="pick", label_eq="operator")
    assert not call.attributes().get("receiver_targets")


@pytest.mark.parametrize("method,override,owners", [
    ("def make(book, x): return Page()", "pass", ["Page"]),
    ("def make(book, x): return Page()", "def make(book, x): return Cover()", ["Page", "Cover"]),
    ("@staticmethod\n    def make(x): return Page()", "@staticmethod\n    def make(x): return Cover()", ["Page", "Cover"]),
    ("@classmethod\n    def make(cls, x): return cls()", "pass", ["Shop", "Store"]),
    ("def make(book, x): return Page()", "def make(book, x): return unknown()", None)])
def test_R29_factories(tmp_path, method, override, owners):
    src = _PY_BOOKS + f"""class Factory:
    {method}
class Shop(Factory):
    def pick(b,count): return count
class Store(Factory):
    {override}
    def pick(b,count): return count+1
def pages(flag):
    s=Shop() if flag else Store()
    return s.make((s:=Extra())).pick(7)
"""
    g = build(tmp_path, "python", "py", src)
    if owners:
        _python_pick(g, owners)
    else:
        call, = g.vs.select(name_eq="pick", label_eq="operator")
        assert not call.attributes().get("receiver_targets")


def test_R29_effects(tmp_path):
    src = _PY_BOOKS + """def pages(flag):
    result=Extra()
    class Shop:
        def make(b):
            nonlocal result
            result=Page()
    class Store:
        def make(b):
            nonlocal result
            result=Cover()
    s=Shop() if flag else Store()
    s.make()
    return result.pick(7)
"""
    _python_pick(build(tmp_path, "python", "py", src), ["Page", "Cover"])


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("generic,access", [(True,"protected"), (False,"public"), (False,"protected")])
def test_R30_units(tmp_path, reverse, generic, access):
    units = [
        "package paper; public class Page {}",
        "package other; public class Page {}",
        "package shelf; public class Shelf <T> {public int pick(T p){return 3;}}",
        "package desk; class Leaf extends shelf.Shelf<paper.Page> {public int pick(paper.Page p){return 8;}}",
        "package desk; class Other extends shelf.Shelf<other.Page> {public int pick(other.Page p){return 9;}}",
        "package storage; import paper.Page; import shelf.Shelf; public class Owner"
        + (" <A>" if generic else "") + " {"+access+" Shelf<"+("A" if generic else "Page")+"> s;}",
        "package desk; class Mid<K> extends storage.Owner"+("<K>" if generic else "")+" {}",
        """package desk; import other.Page; class Book extends Mid<paper.Page> {
int pages(paper.Page x){return s.pick(x);}
int covers(shelf.Shelf<Page> s,paper.Page x){return this.s.pick(x);}
}"""]
    g = _book_packages(tmp_path, units, reverse)
    _assert_generic(g, "pages", ["shelf.Shelf", "desk.Leaf"])
    _assert_generic(g, "covers", ["shelf.Shelf", "desk.Leaf"], "this.s.pick")


@pytest.mark.parametrize("parent", ["Missing", "Hidden", "Middle"])
@pytest.mark.parametrize("prefix", ["", "this."])
def test_R30_unavailable(tmp_path, parent, prefix):
    src = _GENERIC_BOOK + """class Owner {protected Shelf<Page> s;}
class Hidden {private Shelf<Page> s;}
class Middle extends Owner {private Shelf<Cover> s;}
class Book extends """ + parent + """ {
int pages(Page x){return """ + prefix + """s.pick(x);}
}"""
    g = _book_packages(tmp_path,[src],False)
    _assert_generic(g, "pages", [], prefix+"s.pick")


def test_R30_same_package(tmp_path):
    src = "package desk; " + _GENERIC_BOOK + """class Owner {Shelf<Page> s;}
class Book extends Owner {
int pages(Page x){return s.pick(x);}
}"""
    _assert_generic(_book_packages(tmp_path,[src],False), "pages",
                    ["desk.Shelf","desk.Leaf","desk.Extra"])


@pytest.mark.parametrize("body,caller,owners", [
    ("f=Page().pick; return f(7)", "pages", ["Page"]),
    ("x=Page(); f=x.pick; x=Cover(); a=f; return a(7)", "pages", ["Page"]),
    ("f=Page().pick if flag else Cover().pick; return f(7)", "pages", ["Page", "Cover"]),
    ("f=Cover().pick; f=Page().pick; return f(7)", "pages", ["Page"]),
    ("f=Page().pick; return f((f:=Cover().pick) and 7)", "pages", ["Page"]),
    ("def run(fn): return fn(7)\n    return run(Page().pick)", "run", ["Page"]),
    ("f=Page().pick if flag else unknown(); return f(7)", "pages", []),
])
def test_R31_alias(tmp_path, body, caller, owners):
    src = _PY_BOOKS + "def f(x): return x\ndef pages(flag):\n    " + body
    graph = build(tmp_path, "python", "py", src)
    call, = [v for v in graph.vs if v["label"] == "operator" and v["name"] in ("a", "fn", "f")]
    if not owners:
        assert not call.attributes().get("receiver_targets")
        return
    expected = sorted(m.index for c in graph.vs.select(label_eq="class") if c["name"] in owners
                      for m in targets(graph,c,"own") if m["name"] == "pick")
    context, = graph.vs.select(label_eq="function", name_eq=caller)
    assert sorted(m.index for m in targets(graph,call,"use")) == expected
    assert sorted(m.index for m in targets(graph,context,"cg") if m["name"] in ("pick","f")) == expected
    arg = child(graph, call, "arg")
    assert sorted(p.index for p in targets(graph,arg,"dfg") if p["label"]=="parameter") == sorted(
        p.index for m in expected for p in targets(graph,graph.vs[m],"own") if p["name"]=="count")


@pytest.mark.parametrize("entry,owners", [
    ("f=Tab().read; return Leaf().read() if flag else f()", ["Leaf","Tab"]),
    ("f=Tab().read; return Leaf().read()", ["Leaf"]),
    ("def run(fn):return fn()\n    return run(Tab().read)", ["Tab"]),
    ("f=Leaf().read; g=Tab().read; return f()+g()", ["Leaf","Tab"]),
])
def test_R31_entry(tmp_path, entry, owners):
    src = _PY_BOOKS + """class Base(Page):
    def read(b): return b.pick(7)
class Leaf(Base):
    def pick(b,count): return count
class Tab(Base):
    def pick(b,count): return count+1
class Spare(Base):
    def pick(b,count): return count+2
def pages(flag):
    """ + entry
    _python_pick(build(tmp_path, "python", "py", src), owners, "read")


@pytest.mark.parametrize("reverse", [True,False])
@pytest.mark.parametrize("access", ["protected","private","missing"])
def test_R32_super_field(tmp_path, reverse, access):
    units = ["package paper; public class Page {}",
             "package paper; public class Cover {}",
             "package stacks; public class Shelf <T> {public int pick(T x){return 3;}}",
             "package desk; class Leaf extends stacks.Shelf<paper.Page> {public int pick(paper.Page x){return 8;}}",
             "package desk; class Other extends stacks.Shelf<paper.Cover> {public int pick(paper.Cover x){return 6;}}",
             """package desk; class Book extends stacks.Owner<paper.Page> {
private stacks.Shelf<paper.Cover> s;
int pages(paper.Page x, stacks.Shelf<paper.Cover> s){return super.s.pick(x);}
}"""]
    if access != "missing":
        units.append("package stacks; public class Owner <A> {" + access + " Shelf<A> s;}")
    g = _book_packages(tmp_path, units, reverse)
    _assert_generic(g, "pages", ["stacks.Shelf","desk.Leaf"] if access=="protected" else [], "super.s.pick")


def test_R32_parent_method(tmp_path):
    src = """class Owner {public int pick(Object o){return 3;}}
class Book extends Owner {
public int pick(Object o){return 4;}
int pages(Object x){return super.pick(x);}
}"""
    g = _book_packages(tmp_path, [src], False)
    pages, = g.vs.select(name_eq="pages", label_eq="function")
    call, = [v for v in targets(g,pages,"own") if v["name"]=="super.pick"]
    owner, = [v for v in g.vs.select(name_eq="pick") if v["java_owner"]=="Owner"]
    assert targets(g, call, "use") == targets(g, pages, "cg") == [owner]
    assert [v for v in targets(g,child(g,call,"arg"),"dfg") if v["label"]=="parameter"] == [
        v for v in targets(g,owner,"own") if v["label"]=="parameter"]


@pytest.mark.parametrize("reverse", [True, False])
@pytest.mark.parametrize("extra", ["", "public int pick(Paper p){return 1;}"])
@pytest.mark.parametrize("receiver", ["Leaf s", "Shelf<Page> s", ""])
def test_R33_specialized_override(tmp_path, reverse, extra, receiver):
    units = ["class Paper {} class Page extends Paper {}",
             "class Shelf <T> {public int pick(T p){return 3;}"+extra+"}",
             "class Mid <K> extends Shelf<K> {}",
             "class Leaf extends Mid<Page> {public int pick(Page p){return 8;}}",
             "class Book {\nint pages(" + (receiver+"," if receiver else "") + "Page x) {"
             + ("" if receiver else "Leaf s=new Leaf();") + "return s.pick(x);}}"]
    graph = _book_packages(tmp_path, units, reverse)
    _assert_generic(graph, "pages", ["Shelf","Leaf"] if receiver.startswith("Shelf") else ["Leaf"])


def test_R33_inherited_only(tmp_path):
    src = """class Page {} class Cover {}
class Shelf<T> {public int pick(T x){return 3;}}
class Leaf extends Shelf<Page> {public int pick(Cover x){return 6;}}
class Book {
int pages(Leaf s,Page x){return s.pick(x);}
}"""
    _assert_generic(_book_packages(tmp_path,[src],False), "pages", ["Shelf"])


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("children", [0, 2])
@pytest.mark.parametrize("argument", ["Page", "Paper"])
def test_R34_abstract_redeclaration(tmp_path, reverse, children, argument):
    units = ["package lib; public class Paper {}",
             "package lib; public class Page extends Paper {}",
             """package lib; public class Shelf <T> {
public int pick(T p){return 4;} public int pick(Paper p){return 3;}
}""",
             "package lib; abstract class Mid extends Shelf<Page> {public abstract int pick(Page p);}",
             "package lib; class Book {\nint pages(Mid s," + argument + " x){return s.pick(x);}}"]
    names = ["Leaf", "Tab"][:children]
    units.extend("package lib; class "+name+" extends Mid {public int pick(Page p){return 8;}}"
                 for name in names)
    graph = _book_packages(tmp_path, units, reverse)
    call, = graph.vs.select(name_eq="s.pick", label_eq="operator")
    pages, = graph.vs.select(name_eq="pages", label_eq="function")
    owners = ["lib.Mid"] + ["lib."+name for name in names] if argument=="Page" else ["lib.Shelf"]
    expected = sorted(v.index for v in graph.vs.select(name_eq="pick",label_eq="function")
                      if v["java_owner"] in owners and argument+" p" in v["signature"])
    assert len(expected) == len(owners)
    assert [sorted(v.index for v in targets(graph,src,edge)) for src,edge in
            [(call,"use"),(pages,"cg")]] == [expected, expected]
    assert sorted(v.index for v in targets(graph,child(graph,call,"arg"),"dfg")
                  if v["label"]=="parameter") == sorted(
        v.index for m in expected for v in targets(graph,graph.vs[m],"own") if v["label"]=="parameter")


_ALIAS_BOOKS = """class Leaf:
    def pick(self,count): return count+1
class Tab:
    @classmethod
    def pick(cls,count): return count+2
class Cover:
    @staticmethod
    def pick(count): return count+3
def f(count): return count+10
"""


def _check_saved_pick(graph, owners, caller="pages"):
    call, = [v for v in graph.vs if v["label"]=="operator" and v["name"]=="f"]
    context, = graph.vs.select(label_eq="function", name_eq=caller)
    chosen = sorted(m.index for c in graph.vs.select(label_eq="class") if c["name"] in owners
                    for m in targets(graph,c,"own") if m["name"]=="pick")
    assert len(chosen)==len(owners)
    assert sorted(m.index for m in targets(graph,call,"use")) == chosen
    assert sorted(m.index for m in targets(graph,context,"cg") if m["name"] in ("pick","f")) == chosen
    assert sorted(p.index for p in targets(graph,child(graph,call,"arg"),"dfg")
                  if p["label"]=="parameter") == sorted(
        p.index for m in chosen for p in targets(graph,graph.vs[m],"own") if p["name"]=="count")


@pytest.mark.parametrize("body", [
    "f=Cover.pick; return f(7)",
    "f=Cover().pick; return f(count=7)",
    "a=Cover.pick; f=a; a=Leaf().pick; return f(7)",
    "f=Leaf().pick; f=Cover.pick; return f(7)",
    "def run(f): return f(count=7)\n    return run(Cover.pick)",
    "f=Cover.pick if flag else Cover().pick; return f(7)",
])
def test_R35_static_alias(tmp_path, body):
    src = _ALIAS_BOOKS + "def pages(flag):\n    " + body
    _check_saved_pick(build(tmp_path,"python","py",src), ["Cover"],
                      "run" if "def run" in body else "pages")


@pytest.mark.parametrize("body,owners", [
    ("f=Leaf().pick if flag else Tab.pick; return f(count=7)", ["Leaf","Tab"]),
    ("f=Cover.pick if flag else Leaf().pick; return f(7)", ["Leaf","Cover"]),
    ("f=Tab.pick if flag else Cover.pick; return f(7)", ["Tab","Cover"]),
    ("f=Leaf().pick if flag else Leaf().pick; return f(7)", ["Leaf"]),
    ("f=Leaf().pick if flag else factory(); return f(7)", []),
    ("f=Tab.pick if flag else factory(); return f(count=7)", []),
    ("return run(Leaf().pick) if flag else run(Tab.pick)", ["Leaf","Tab"]),
    ("return run(Tab.pick) if flag else run(Leaf().pick)", ["Leaf","Tab"]),
])
def test_R36_mixed(tmp_path, body, owners):
    helper = "def run(f):return f(7)\n" if "run(" in body else ""
    src = _ALIAS_BOOKS + helper + "def pages(flag):\n    " + body
    _check_saved_pick(build(tmp_path,"python","py",src), owners, "run" if helper else "pages")


def test_R36_parameter_names(tmp_path):
    src = _ALIAS_BOOKS.replace("cls,count", "cls,amount").replace("count+2", "amount+2")
    src += "def pages(flag):\n    f=Leaf().pick if flag else Tab.pick\n    return f(7)"
    graph = build(tmp_path,"python","py",src)
    call, = graph.vs.select(name_eq="f",label_eq="operator")
    args = [p for p in targets(graph,child(graph,call,"arg"),"dfg") if p["label"]=="parameter"]
    assert sorted(p["name"] for p in args)==["amount","count"]
    assert sorted(m.index for m in targets(graph,call,"use")) == sorted(
        e.source for p in args for e in p.in_edges() if e["label"]=="own")


def _check_callable_pair(tmp_path, left, right, callback, keyword, expected):
    args = "count=7,step=4" if keyword else "7,4"
    src = """class Leaf:
    def pick(self,count,step): return count+step
class Tab:
    @classmethod
    def pick(cls,step,count): return step-count
class Cover:
    @staticmethod
    def pick(step,count): return step*count
def save(count,step): return 0
def one(count,step): return count+step
def two(step,count): return step-count
"""
    if callback:
        src += f"def invoke(save): return save({args})\ndef pages(flag): return invoke({left}) if flag else invoke({right})"
    else:
        src += f"def pages(flag):\n    save={left} if flag else {right}\n    return save({args})"
    graph = build(tmp_path,"python","py",src)
    call, = graph.vs.select(label_eq="operator", name_eq="save")
    caller, = graph.vs.select(label_eq="function", name_eq="invoke" if callback else "pages")
    owners = {m.index:c["name"] for c in graph.vs.select(label_eq="class") for m in targets(graph,c,"own")}
    wanted = sorted(m.index for m in graph.vs.select(label_eq="function")
                    if m["raw_type"]=="FunctionDef" and owners.get(m.index,m["name"]) in expected)
    assert len(wanted)==len(expected)
    assert sorted(m.index for m in targets(graph,call,"use"))==wanted
    assert sorted(m.index for m in targets(graph,caller,"cg") if m["name"] in ("pick","save","one","two"))==wanted
    for index,value in enumerate(["7","4"]):
        arg, = graph.vs.select(label_eq="const",name_eq=value)
        params = []
        for m in wanted:
            explicit = [p for p in targets(graph,graph.vs[m],"own") if p["name"] in ("step","count")]
            if keyword:
                explicit.sort(key=lambda p:p["name"])
            params.append(explicit[index].index)
        assert sorted(p.index for p in targets(graph,arg,"dfg") if p["label"]=="parameter")==sorted(params)


@pytest.mark.parametrize("callback", [True,False])
@pytest.mark.parametrize("keyword", [True,False])
@pytest.mark.parametrize("left,right,expected", [("two","two",["two"]),("two","one",["one","two"])])
def test_R37_functions(tmp_path,left,right,expected,callback,keyword):
    _check_callable_pair(tmp_path,left,right,callback,keyword,expected)


def test_R37_nested(tmp_path):
    src = """def pick(x): return 0
def pages():
    def pick(x): return x
    f=pages
    f=pick
    return f(7)
"""
    graph = build(tmp_path,"python","py",src)
    call, = graph.vs.select(label_eq="operator",name_eq="f")
    inner = max(graph.vs.select(label_eq="function",name_eq="pick"),key=lambda m:m["lineno"])
    assert targets(graph,call,"use")==[inner]


@pytest.mark.parametrize("callback", [True,False])
@pytest.mark.parametrize("keyword", [True,False])
@pytest.mark.parametrize("left,right,expected", [
    ("one","Leaf().pick",["one","Leaf"]), ("Tab.pick","one",["Tab","one"]),
    ("one","Tab.pick",["one","Tab"]), ("Cover.pick","two",["Cover","two"]),
    ("one","factory()",[])])
def test_R38_mixed_functions(tmp_path,left,right,expected,callback,keyword):
    _check_callable_pair(tmp_path,left,right,callback,keyword,expected)


@pytest.mark.parametrize("reverse", [False,True])
@pytest.mark.parametrize("symbol", ["V","T"])
@pytest.mark.parametrize("body", ["abstract int pick({} p);", "int pick({} p){{return 1;}}"])
def test_R39_forwarding(tmp_path,reverse,symbol,body):
    units = ["package a; public class Page {}","package b; public class Page {}",
             "package desk; class Shelf<T,U> {public int pick(T p){return 0;} public int pick(String p){return 4;}}",
             "package desk; abstract class Mid<K,"+symbol+"> extends Shelf<"+symbol+",K> {public "+body.format(symbol)+"}",
             "package desk; class Leaf extends Mid<b.Page,a.Page> {public int pick(a.Page p){return 8;}}",
             "package desk; class Tab extends Mid<a.Page,b.Page> {public int pick(b.Page p){return 9;}}",
             """package desk; class Book {
int pages(Mid<b.Page,a.Page> s,a.Page p){return s.pick(p);}
int tabs(Mid<a.Page,b.Page> s,b.Page p){return s.pick(p);}
}"""]
    graph = _book_packages(tmp_path,units,reverse)
    for caller,impl in [("pages","desk.Leaf"),("tabs","desk.Tab")]:
        _assert_generic(graph,caller,["desk.Mid",impl])


@pytest.mark.parametrize("args", ["7,4", "step=4,count=7"])
@pytest.mark.parametrize("body,target", [
    ("def read(choose):return choose({})", None),
    ("def read(cb):\n    choose=cb\n    return choose({})", None),
    ("def outer(choose):\n    def read():return choose({})\n    return read", None),
    ("def outer(choose):\n    def read():\n        global choose\n        return choose({})\n    return read", "choose"),
    ("def read(cb):\n    choose=other\n    choose=cb\n    return choose({})", None),
    ("def read(choose):return choose({})\ndef pages():return read(choose)", "choose"),
    ("def read(choose):return choose({})\ndef pages(cb):return read(cb)", None),
    ("def read(choose):return choose({})\ndef pages(cb):return read(choose), read(cb)", None),
    ("def read(choose):\n    choose=other\n    return choose({})", "other"),
    ("def read():return choose({})", "choose"),
])
def test_R40_callback_shadow(tmp_path, args, body, target):
    source = "def choose(count,step):return count\ndef other(step,count):return step\n" + body.format(args)
    graph = build(tmp_path, "python", "py", source)
    call, = graph.vs.select(label_eq="operator", name_eq="choose")
    caller, = graph.vs.select(label_eq="function", name_eq="read")
    expected = list(graph.vs.select(label_eq="function", name_eq=target)) if target else []
    assert len(expected) == int(bool(target))
    assert targets(graph, call, "use") == expected
    assert targets(graph, caller, "cg") == expected
    for value, name in zip(("7", "4"), ("step", "count") if target == "other" and args == "7,4" else ("count", "step")):
        arg, = graph.vs.select(label_eq="const", name_eq=value)
        wanted = [p for m in expected for p in targets(graph, m, "own")
                  if p["label"] == "parameter" and p["name"] == name]
        assert len(wanted) == len(expected)
        assert [p for p in targets(graph, arg, "dfg") if p["label"] == "parameter"] == wanted


@pytest.mark.parametrize("expr", [
    "[CALL for choose in ITEMS][0]",
    "next(iter({CALL for choose in ITEMS}))",
    "{0: CALL for choose in ITEMS}[0]",
    "next(CALL for choose in ITEMS)",
    "[1 for choose in ITEMS if CALL][0]",
    "[n for choose in ITEMS for n in (CALL,)][0]",
])
@pytest.mark.parametrize("source", ["handler", "other", "choose"])
def test_R41_iteration_callback(tmp_path, expr, source):
    keyword = "if CALL" in expr or "for n" in expr
    call = "choose(step=4,count=7)" if keyword else "choose(7,4)"
    body = expr.replace("CALL", call).replace("ITEMS", f"({source},)")
    code = f"""def choose(count,step):return count-step
def other(step,count):return count-step
def pages(handler):
    return {body}
"""
    namespace = {}
    exec(code, namespace)
    expected = 33 if source == "handler" else -3 if source == "other" and not keyword else 3
    assert namespace["pages"](lambda *args, **kwargs: 33) == (1 if "if CALL" in expr else expected)
    graph = build(tmp_path, "python", "py", code)
    op, = graph.vs.select(label_eq="operator", name_eq="choose")
    pages, = graph.vs.select(label_eq="function", name_eq="pages")
    funcs = list(graph.vs.select(raw_type_eq="FunctionDef", name_in=["choose", "other"]))
    wanted = [m for m in funcs if m["name"] == source]
    assert len(wanted) == int(source != "handler")
    for node, label in ((op, "use"), (pages, "cg")):
        assert [m for m in targets(graph, node, label) if m in funcs] == wanted
    names = ("step", "count") if source == "other" and not keyword else ("count", "step")
    for value, name in zip(("7", "4"), names):
        arg, = graph.vs.select(label_eq="const", name_eq=value)
        params = [v for m in wanted for v in targets(graph, m, "own") if v["name"] == name]
        assert len(params) == len(wanted)
        assert [v for v in targets(graph, arg, "dfg") if v["label"] == "parameter"] == params


def test_R41_outer_scope(tmp_path):
    code = """def choose(i):return i
def other(i):return -i
def pages():
    a=choose(1)
    b=[choose(2) for choose in (other,)][0]
    return a,b,choose(3)
"""
    namespace = {}
    exec(code, namespace)
    assert namespace["pages"]() == (1,-2,3)
    graph = build(tmp_path, "python", "py", code)
    calls = sorted(graph.vs.select(label_eq="operator", name_eq="choose"), key=lambda op:op["lineno"])
    assert [[fn["name"] for fn in targets(graph, op, "use")] for op in calls] == [["choose"],["other"],["choose"]]


@pytest.mark.parametrize("loop", [True, False])
@pytest.mark.parametrize("items,expected", [
    ("left,right", ["left","right"]), ("right,left", ["right","left"]),
    ("left,left", ["left","left"]), ("handler,left", []), ("right,handler", []),
    ("left,Book().read", ["left","read"]), ("left,*unknown", []),
])
def test_R42_iterated_functions(tmp_path, loop, items, expected):
    prefix = """def left(count, step):return count-step
def right(step, count):return count+step
class Book:
    def read(self, step, count):return step*count
def pages(handler):
    unknown=(handler,)
"""
    if loop:
        body = f"""    out=[]
    for callback in ({items}):
        out.append(callback(7,4))
    return out
"""
    else:
        body = f"    return [callback(step=4,count=7) for callback in [{items}]]"
    ns = {}
    exec(prefix+body, ns)
    values = ns["pages"](lambda *args, **kwargs: 33)
    assert len(values) == 2
    if expected:
        assert values == [dict(left=3, right=11, read=28)[name] for name in expected]
    else:
        assert 33 in values
    graph = build(tmp_path, "python", "py", prefix+body)
    op, = graph.vs.select(label_eq="operator", name_eq="callback")
    caller, = graph.vs.select(raw_type_eq="FunctionDef", name_eq="pages")
    fns = [m for m in graph.vs.select(raw_type_eq="FunctionDef") if m["name"] in expected]
    assert len(fns) == len(set(expected))
    assert sorted(m.index for m in targets(graph,op,"use")) == sorted(m.index for m in fns)
    for owner in (caller, graph.vs.find(label="file")):
        assert sorted(m.index for m in targets(graph,owner,"cg") if m["raw_type"]=="FunctionDef") == sorted(m.index for m in fns)
    for value in ("7","4"):
        arg, = graph.vs.select(label_eq="const",name_eq=value)
        wanted = []
        for m in fns:
            reverse = loop and m["name"] != "left"
            name = "count" if (value == "7") != reverse else "step"
            param, = [p for p in targets(graph,m,"own") if p["name"] == name]
            wanted.append(param.index)
        assert sorted(p.index for p in targets(graph,arg,"dfg") if p["label"]=="parameter") == sorted(wanted)


def test_R42_iterated_outer(tmp_path):
    code = """def choose(i):return i
def other(i):return -i
def pages():
    before=choose(1)
    values=[choose(2) for choose in [choose,other]]
    return before,values,choose(3)
"""
    ns = {}
    exec(code, ns)
    assert ns["pages"]() == (1,[2,-2],3)
    graph = build(tmp_path, "python", "py", code)
    calls = sorted(graph.vs.select(label_eq="operator",name_eq="choose"), key=lambda op:op["lineno"])
    assert [sorted(m["name"] for m in targets(graph,op,"use")) for op in calls] == [
        ["choose"], ["choose","other"], ["choose"]]


@pytest.mark.parametrize("keyword", [False, True])
@pytest.mark.parametrize("assignment,expected", [
    ("pick,spare=left,right", "left"),
    ("[spare,pick]=[left,right]", "right"),
    ("pick=left; spare=right; pick,spare=spare,pick", "right"),
    ("pick,pick=left,right", "right"),
    ("pick,spare=left,callback", "left"),
    ("pick=left; pick,spare=callback,right", None),
    ("pick,spare=items", None),
    ("pick,spare=left,*items", None),
    ("pick,spare=left,right,callback", None),
    ("pick,spare=take(),take()", "left"),
])
def test_R43_unpack_call(tmp_path, assignment, expected, keyword):
    args = "step=4,count=7" if keyword else "7,4"
    code = f"""def pick(count,step):return -1
def left(count,step):return count-step
def right(step,count):return count-step
def pages(callback,items):
    current=left
    def take():
        nonlocal current
        old=current
        current=right
        return old
    {assignment}
    return pick({args})
"""
    graph = build(tmp_path, "python", "py", code)
    call, = graph.vs.select(label_eq="operator", name_eq="pick")
    caller, = graph.vs.select(raw_type_eq="FunctionDef", name_eq="pages")
    funcs = [m for m in graph.vs.select(raw_type_eq="FunctionDef") if m["name"] in ("pick","left","right")]
    wanted = [m for m in funcs if m["name"] == expected]
    assert len(wanted) == int(expected is not None)
    assert targets(graph, call, "use") == wanted
    for owner in (caller, graph.vs.find(label="file")):
        assert [m for m in targets(graph, owner, "cg") if m in funcs] == wanted
    for value in ("7", "4"):
        arg, = graph.vs.select(label_eq="const", name_eq=value)
        name = "count" if (value == "7") != (expected == "right" and not keyword) else "step"
        params = [p for m in wanted for p in targets(graph,m,"own") if p["name"] == name]
        assert len(params) == len(wanted)
        assert [p for p in targets(graph,arg,"dfg") if p["label"]=="parameter"] == params


@pytest.mark.parametrize("lang,body,expected,empty", [
    ("python", "a=b=c=11;return c", "11", ""),
    ("python", "a,b=11,22;return b", "22", ""),
    ("python", "[b,a]=11,22;return a", "22", ""),
    ("python", "a,b=11,22;a,b=b,a;return a", "22", ""),
    ("python", "a,a=11,22;return a", "22", ""),
    ("python", "both=a,b=(11,22);return a", "11", ""),
    ("java", "int a,b=22;return b;", "22", "a"),
    ("java", "int a=11,b,c=33;return c;", "33", "b"),
    ("java", "int b=22,a=11;return a;", "11", ""),
    ("java", "int a,b;a=b=11;return a;", "11", ""),
])
def test_R44D_assignment(tmp_path, lang, body, expected, empty):
    g = java(tmp_path, body) if lang == "java" else build(
        tmp_path, lang, "py", "def pages():\n    " + body)
    read = child(g, g.vs.find(label="return"), "value")
    seen, todo = set(), [read.index]
    while todo:
        cur = todo.pop()
        if cur not in seen:
            seen.add(cur)
            todo.extend(e.source for e in g.es.select(_target=cur, label_eq="dfg"))
    assert [g.vs[i]["name"] for i in seen if g.vs[i]["name"].isdigit()] == [expected]
    if empty:
        assert not list(g.es.select(_target=g.vs.find(name=empty).index, label_eq="dfg"))


@pytest.mark.parametrize("before,body,after,want", [
    ("pick=other", "", "", ["other"]),
    ("", "", "pick=other", ["other"]),
    ("", "", "pages()\npick=other", ["pick"]),
    ("", "", "pages()\npick=other\npages()", ["other","pick"]),
    ("pick=external()", "", "", []),
    ("", "pick=(pick2,other)[-1]", "", ["other"]),
    ("", "pair=(pick2,other)\npick=pair[1]", "", ["other"]),
    ("", "pick=[pick2,other][1]", "", ["other"]),
    ("", "pick={'a':pick2,'b':other}['b']", "", ["other"]),
    ("", "pick={-1:other}[-1]", "", ["other"]),
    ("", "pair=[pick2,other]\npair[1]=pick2\npick=pair[1]", "", []),
    ("", "pick=(other,)[1]", "", []),
    ("", "pick=(*values,other)[0]", "", []),
    ("", "match (other,pick2):\n    case (pick,_): pass", "", ["other"]),
])
def test_R44P_call(tmp_path, before, body, after, want):
    from textwrap import indent
    code = ("def pick(count,step):return 1\ndef other(step,count):return 2\n"
            "def pick2(count,step):return 3\n" + before + "\ndef pages():\n"
            + indent(body, "    ") + "\n    return pick(7,4)\n" + after)
    g = build(tmp_path, "python", "py", code)
    call, = g.vs.select(label_eq="operator", name_eq="pick", raw_type_eq="Call")
    defs = {m["name"]:m for m in g.vs.select(raw_type_eq="FunctionDef")}
    methods = [defs[k] for k in want]
    assert sorted(m.index for m in targets(g,call,"use")) == sorted(m.index for m in methods)
    for caller in (defs["pages"],g.vs.find(label="file")):
        assert sorted(m["name"] for m in targets(g,caller,"cg")
                      if m in defs.values() and m != defs["pages"]) == want
    for val, pos in (("7",0),("4",1)):
        arg, = g.vs.select(label_eq="const", name_eq=val)
        expected = [sorted(p.index for p in targets(g,m,"own") if p["label"]=="parameter")[pos]
                    for m in methods]
        assert sorted(p.index for p in targets(g,arg,"dfg") if p["label"]=="parameter") == sorted(expected)


@pytest.mark.parametrize("decl,arg,formal", [
    ("var x=Shelf.title();","x","Page"),
    ("var s=new Shelf();var x=s.fetch();","x","Page"),
    ("","Shelf.title()","Page"),
    ("","Shelf.title(2)","Shelf"),
    ("","unknown()",None),
    ("",'"book"',"Comparable<?>"),
    ("Integer x=7;","x","Comparable<?>"),
    ("","true","Comparable<?>"),
    ("","1+2","int"),
    ("","1+2L","long"),
    ("","true?1:2","int"),
    ("int[] x={1};","x[0]","int"),
    ("long[] x={1};","x.length","int"),
    ("int[][] x={{1}};","x[0][0]","int"),
])
def test_R44J_types(tmp_path, decl, arg, formal):
    types = ("Shelf","Page") if formal in ("Page","Shelf",None) else (
        ("Object","Comparable<?>") if formal.startswith("Comparable") else ("long","int"))
    code = ("class Page {} class Shelf {static Page title(){return new Page();}"
            "static Shelf title(int n){return new Shelf();} Page fetch(){return new Page();}}"
            "class Book {" + "".join(f"int pick({x} p){{return 1;}}" for x in types)
            + "int pages(){" + decl + "return pick(" + arg + ");}}")
    g, call, _ = _expanded_pick(tmp_path, code)
    methods = list(g.vs.select(raw_type_eq="MethodDeclaration",name_eq="pick"))
    want = [] if formal is None else [methods[types.index(formal)]]
    assert targets(g,call,"use") == want
    assert [m for m in targets(g,g.vs.find(name="pages"),"cg") if m in methods] == want
    params = [p for m in methods for p in targets(g,m,"own") if p["label"]=="parameter"]
    assert [p for p in targets(g,child(g,call,"arg"),"dfg") if p in params] == (
        [params[types.index(formal)]] if want else [])


def test_R44J_var_receiver(tmp_path):
    code = """class Shelf {
        static Page title(){return new Page();}
        int size(){return 1;}
    }
    class Page {int size(){return 2;}}
    class Book {int pages(){var x=Shelf.title();return x.size();}}"""
    g = build(tmp_path, "java", "java", code)
    var, = g.vs.select(raw_type_eq="VariableDeclarator")
    call, = g.vs.select(raw_type_eq="MethodInvocation",name_eq="x.size")
    assert var["java_type"] == "Page"
    assert [m["fullname"] for m in targets(g,call,"use")] == ["Page.size"]


@pytest.mark.parametrize("expr,first,second", [
    ("-(true?3:4)", "int", "long"),
    ("!(true?false:true)", "boolean", "Boolean"),
])
def test_R44Prefix(tmp_path, expr, first, second):
    code = (f"class Book {{int pick({first} x){{return 1;}} int pick({second} x){{return 2;}}"
            f"int pages(){{return pick({expr});}}}}")
    g, call, found = _expanded_pick(tmp_path, code)
    assert found == [f"int pick({first} x)"]
    method, = targets(g,call,"use")
    assert targets(g,g.vs.find(name="pages"),"cg") == [method]
    param, = [p for p in targets(g,method,"own") if p["label"]=="parameter"]
    assert [p for p in targets(g,child(g,call,"arg"),"dfg") if p["label"]=="parameter"] == [param]


@pytest.mark.parametrize("body,expected", [
    ("a=11;a,b=22,(a:=33);return a", "22"),
    ("a=11;a,b=22,(a:=33);return b", "33"),
    ("a,b=11,22;a,b=(a:=b),a;return a", "22"),
    ("a,b=11,22;a,b=(a:=b),a;return b", "22"),
    ("a=11;b,c=a,(a:=33);return b", "11"),
])
def test_R45P1_order(tmp_path, body, expected):
    test_R44D_assignment(tmp_path, "python", body, expected, "")


@pytest.mark.parametrize("body,expected", [
    ("int a=11,b=a,c=(a=33);return b;", "11"),
    ("int a=11,b=a;a=33;return b;", "11"),
    ("int a=11,c=(a=33),b=a;return b;", "33"),
    ("int a=11,b=a,c=a;return c;", "11"),
])
def test_R45J1_order(tmp_path, body, expected):
    test_R44D_assignment(tmp_path, "java", body, expected, "")


@pytest.mark.parametrize("pre,expr,first,second,want", [
    ("var x=Shelf.one()+1;", "x", "long", "int", 1),
    ("var x=Shelf.titles().length;", "x", "int", "long", 0),
    ("var x=Shelf.titles()[0];", "x", "Page", "Page[]", 0),
    ("var x=true?1:2;", "x", "long", "int", 1),
    ("char c='c';var x=c+1;", "x", "long", "int", 1),
])
def test_R45J2_choice(tmp_path, pre, expr, first, second, want):
    _check_R45_choice(tmp_path, pre, expr, first, second, want)


def _check_R45_choice(tmp_path, pre, expr, first, second, want):
    code = ("class Page {} class Shelf {static Page[] titles(){return null;} "
            "static int one(){return 1;} static String name(){return null;}} "
            "class Book {int pick(" + first + " a){return 1;} int pick(" + second +
            " b){return 2;} int pages(){" + pre + "return pick(" + expr + ");}}")
    g, call, _ = _expanded_pick(tmp_path, code)
    methods = list(g.vs.select(raw_type_eq="MethodDeclaration", name_eq="pick"))
    assert targets(g, call, "use") == [methods[want]]
    assert [x for x in targets(g, g.vs.find(name="pages"), "cg") if x in methods] == [methods[want]]
    params = [p for m in methods for p in targets(g, m, "own") if p["label"] == "parameter"]
    assert [x for x in targets(g, child(g, call, "arg"), "dfg") if x in params] == [params[want]]
    if "var x=" in pre:
        var = g.vs.find(raw_type="VariableDeclarator", name="x")
        assert var["java_type"].removeprefix("java.lang.") == (first, second)[want]


@pytest.mark.parametrize("pre,expr,first,second,want", [
    ('var x="a"+1;', "x", "Object", "String", 1),
    ("", '1+"b"', "String", "Object", 0),
    ("", 'Shelf.name()+1', "String", "Object", 0),
    ("", '"x".length()', "String", "int", 1),
    ("", "1+2", "int", "String", 0),
    ("class Line {long length(){return 1L;}} Line line=new Line();", "line.length()", "long", "int", 0),
])
def test_R45J3_choice(tmp_path, pre, expr, first, second, want):
    _check_R45_choice(tmp_path, pre, expr, first, second, want)


@pytest.mark.parametrize("pre,expr,first,second,want", [
    ("", '"abc"', "Comparable<String>", "Object", 0),
    ("", '"abc"', "Comparable<Integer>", "Object", 1),
    ("", "7", "Object", "Comparable<Integer>", 1),
    ("", "7", "Comparable<Long>", "Object", 1),
    ("", "7", "Object", "Comparable<?>", 1),
    ("", '"abc"', "java.lang.Comparable<java.lang.String>", "Object", 0),
])
def test_R45J4_choice(tmp_path, pre, expr, first, second, want):
    _check_R45_choice(tmp_path, pre, expr, first, second, want)


@pytest.mark.parametrize("decl,expr,first,second,want", [
    ("long t=2;t=1;", "t", "int", "long", 1),
    ("Object t;t=new Page();", "t", "Object", "Page", 0),
    ("Object t=new Page();t=new Page();var x=t;", "x", "Page", "Object", 1),
    ("var t=1L;t=2;var x=t;", "x", "long", "int", 0),
    ("{int t=1;t=2;}long t=2;t=1;", "t", "int", "long", 1),
])
def test_R46J2_local(tmp_path, decl, expr, first, second, want):
    _check_R45_choice(tmp_path, decl, expr, first, second, want)


@pytest.mark.parametrize("param,decl", [("long t", ""), ("", "long t=2;")])
def test_R46J2_write(tmp_path, param, decl):
    code = ("class Book {int pick(long a){return 1;} int pick(int b){return 2;}"
            "int pages(" + param + "){" + decl + "t=1;return pick(t);}}")
    g, call, _ = _expanded_pick(tmp_path, code)
    assert targets(g, call, "use") == [g.vs.find(raw_type="MethodDeclaration", name="pick")]
    read = child(g, call, "arg")
    write, = [g.vs[e.source] for e in g.es.select(_target=read.index, label_eq="dfg")]
    assert write["name"] == "t"
    assert [g.vs[e.source]["name"] for e in g.es.select(_target=write.index, label_eq="dfg")] == ["1"]


@pytest.mark.parametrize("decl,expr,first,second,want", [
    ("long t;", "t=1", "int", "long", 1),
    ("Object t;", "t=new Page()", "Object", "Page", 0),
    ("Object t;Page u;var x=(t=(u=new Page()));", "x", "Page", "Object", 1),
    ("long t;int u;var x=(t=(u=1));", "x", "long", "int", 0),
    ("Object t;var x=(t=Shelf.name());", "x", "String", "Object", 1),
])
def test_R46J1_assignment(tmp_path, decl, expr, first, second, want):
    _check_R45_choice(tmp_path, decl, expr, first, second, want)


@pytest.mark.parametrize("decl,expr,want", [
    ('String title="a";title="b";', "title.length()", 0),
    ('var title="a";var x=title.length();', "x", 0),
    ("", '("a"+1).length()', 0),
    ("", '(true?"a":"b").length()', 0),
    ("", "Shelf.name().length()", 0),
    ("long[] values={1L};", "values.length", 0),
    ("class Line {long length(int n){return n;}} Line a=new Line();", "a.length(3)", 1),
    ("class String {long length(){return 3L;}} String s=new String();", "s.length()", 1),
])
def test_R46J3_receiver(tmp_path, decl, expr, want):
    _check_R45_choice(tmp_path, decl, expr, "int", "long", want)


@pytest.mark.parametrize("init", ["", "=null", "=new Page()"])
def test_R46Write_missing_position(tmp_path, init):
    g = build(tmp_path, "java", "java",
              "class Page {} class Book {Object pages(){Object t" + init +
              ";t=new Page();return t;}}")
    read = child(g, g.vs.find(label="return"), "value")
    write, = [g.vs[e.source] for e in g.es.select(_target=read.index, label_eq="dfg")]
    assert write["java_local_slot"] == read["java_local_slot"]
    assert write["raw_type"] != "VariableDeclarator"
    assert [g.vs[e.source]["raw_type"] for e in g.es.select(
        _target=write.index, label_eq="dfg")] == ["ClassCreator"]


def _r47_pick(tmp_path, field, body, want):
    code = ("class Line {long length(){return 0L;}} class Other {int f=9; int get(){return f;}}"
            "class Book {int pick(int a){return 1;} int pick(long b){return 2;}"
            "int pages(){" + body + "}" + field + "}")
    g = build(tmp_path, "java", "java", code)
    call, = [v for v in g.vs.select(raw_type_eq="MethodInvocation") if v["name"].split(".")[-1] == "pick"]
    methods = list(g.vs.select(raw_type_eq="MethodDeclaration", name_eq="pick"))
    assert targets(g, call, "use") == [methods[want]]
    assert [x for x in targets(g, g.vs.find(name="pages"), "cg") if x in methods] == [methods[want]]
    arg = child(g, call, "arg")
    params = [p for m in methods for p in targets(g, m, "own") if p["label"] == "parameter"]
    assert [x for x in targets(g, arg, "dfg") if x in params] == [params[want]]
    return g, arg


@pytest.mark.parametrize("expr", ["f", "this.f", "f=2", "this.f=2"])
def test_R47Field_type(tmp_path, expr):
    pre = "int f=1;" if expr.startswith("this") else "{int f=1;}"
    g, arg = _r47_pick(tmp_path, "long f=7;", pre + "return pick(" + expr + ");", 1)
    ref = child(g, arg, "lhs") if "=" in expr else arg
    field, = g.vs.select(raw_type_eq="FieldDeclaration", java_owner_eq="Book")
    assert ref["java_field_slot"] == field["java_field_slot"]
    if "=" not in expr:
        assert [g.vs[e.source] for e in g.es.select(_target=ref.index, label_eq="dfg")
                if g.vs[e.source]["name"] == "f"] == [field]


@pytest.mark.parametrize("receiver,want", [("this.s", 0), ("s", 1)])
def test_R47Field_receiver(tmp_path, receiver, want):
    g, arg = _r47_pick(tmp_path, 'String s="a";', "Line s=new Line();return pick(" + receiver + ".length());", want)
    assert len([x for x in targets(g, arg, "use") if x["raw_type"] == "MethodDeclaration"]) == want


@pytest.mark.parametrize("write,read", [("f", "this.f"), ("this.f", "f")])
def test_R47Field_write(tmp_path, write, read):
    g, arg = _r47_pick(tmp_path, "long f=1;", "f=3;" + write + "=2;return pick(" + read + ");", 1)
    source, = [g.vs[e.source] for e in g.es.select(_target=arg.index, label_eq="dfg")
               if g.vs[e.source]["name"] in ("f", "this.f")]
    assert [g.vs[e.source]["name"] for e in g.es.select(_target=source.index, label_eq="dfg")
            if g.vs[e.source]["label"] == "const"] == ["2"]


@pytest.mark.parametrize("body", [
    "try{int f=2;}finally{}return pick(f);",
    "try{}finally{int f=2;}return pick(f);",
    "try{int f=2;throw new RuntimeException();}catch(RuntimeException e){return pick(f);}",
    "try{}catch(IllegalArgumentException e){int f=3;}catch(RuntimeException e){return pick(f);}return 0;",
    "try{}catch(RuntimeException e){int f=3;}finally{return pick(f);}",
])
def test_R47Try_exit(tmp_path, body):
    g, read = _r47_pick(tmp_path, "long f=8;", body, 1)
    field, = g.vs.select(raw_type_eq="FieldDeclaration", java_owner_eq="Book")
    assert [g.vs[e.source] for e in g.es.select(_target=read.index, label_eq="dfg")] == [field]


@pytest.mark.parametrize("decl,stmt,raw", [
    ("RuntimeException", "try{throw new RuntimeException();}catch(RuntimeException s){return s;}", "CatchClauseParameter"),
    ("AutoCloseable", "try(AutoCloseable s=null){return s;}", "TryResource"),
])
def test_R47Try_binding(tmp_path, decl, stmt, raw):
    code = "class Book {long s; Object pages() throws Exception {" + stmt + "finally{long x=s;}}}"
    g = build(tmp_path, "java", "java", code)
    binding, = g.vs.select(raw_type_eq=raw)
    read = child(g, g.vs.find(label="return"), "value")
    assert binding["java_type"] == decl
    assert binding["java_local_slot"] == read["java_local_slot"]
    assert read in targets(g, binding, "dfg")
    after = child(g, g.vs.find(raw_type="VariableDeclarator", name="x"), "value")
    assert after["java_field_slot"] == g.vs.find(raw_type="FieldDeclaration")["java_field_slot"]


def test_R47Try_write_outer(tmp_path):
    g, read = _r47_pick(tmp_path, "", "long f=1;try{f=2;}finally{}return pick(f);", 1)
    write, = [g.vs[e.source] for e in g.es.select(_target=read.index, label_eq="dfg")]
    assert write["java_local_slot"] == read["java_local_slot"]
    assert write["raw_type"] != "VariableDeclarator"


@pytest.mark.parametrize("field,body,want", [
    ("int f=1;", "for(long f:new long[]{2}){{return pick(f);}}return 0;", 1),
    ("int f=1;", "for(long f:new long[]{2}){}return pick(f);", 0),
    ("int f=1;", "for(int f:new int[]{1}){}for(long f:new long[]{2}){return pick(f);}return 0;", 1),
    ("int f=1;", "for(long f=0;f<1;f++){return pick(f);}return 0;", 1),
])
def test_R47Loop_scope(tmp_path, field, body, want):
    g, read = _r47_pick(tmp_path, field, body, want)
    decl, = [g.vs[e.source] for e in g.es.select(_target=read.index, label_eq="dfg")]
    key = "java_local_slot" if want else "java_field_slot"
    assert decl[key] and decl[key] == read[key]
    if decl["raw_type"] != "VariableDeclarator" and want:
        # 普通循环还有同槽的更新写入，沿旧值追溯到初始化声明。
        assert decl in targets(g, g.vs.find(name="++"), "ast")
        decl, = [g.vs[e.source] for e in g.es.select(_target=decl.index, label_eq="dfg")]
        assert decl["raw_type"] == "VariableDeclarator" and decl[key] == read[key]
    assert decl["java_type"] == ("int", "long")[want]


def test_R47Loop_iterable(tmp_path):
    g, read = _r47_pick(tmp_path, "long[] f={1};", "for(long f:f){return pick(f);}return 0;", 1)
    loop = g.vs.find(type="foreach")
    binding, source = child(g, loop, "lhs"), child(g, loop, "rhs")
    assert source["java_field_slot"] == g.vs.find(raw_type="FieldDeclaration", java_owner="Book")["java_field_slot"]
    assert read["java_local_slot"] == binding["java_local_slot"]
    assert read in targets(g, binding, "dfg")


def test_R47Loop_receiver(tmp_path):
    g, call = _r47_pick(tmp_path, "Line s=new Line();", 'for(String s:new String[]{"a"}){return pick(s.length());}return 0;', 0)
    binding = child(g, g.vs.find(type="foreach"), "lhs")
    assert call["java_receiver_slot"] == binding["java_local_slot"]
    assert call in targets(g, binding, "dfg")
    assert not [x for x in targets(g, call, "use") if x["raw_type"] == "MethodDeclaration"]


@pytest.mark.parametrize("target", ["this.f", "f"])
def test_R47Value_assignment(tmp_path, target):
    g, expr = _r47_pick(tmp_path, "long f=1;", "return pick(" + target + "=2);", 1)
    rhs, lhs = child(g, expr, "rhs"), child(g, expr, "lhs")
    assert targets(g, rhs, "dfg").count(lhs) == 1
    assert targets(g, rhs, "dfg").count(expr) == 1
    assert not [v for v in targets(g, rhs, "dfg") if v["type"] == "this"]
    assert [g.vs[e.source] for e in g.es.select(_target=expr.index, label_eq="dfg")] == [rhs]


@pytest.mark.parametrize("decl,expr", [
    ("int n=3;", "n"), ('String n="abc";', "n.length()"),
    ("int[] n={3};", "n[0]"), ("Book n=this;", "n.value"),
])
def test_R47Capture_source(tmp_path, decl, expr):
    code = ("class Book {int n=8; int value=1;int pages(){" + decl +
            "java.util.function.IntSupplier f=()->this.n+" + expr + ";return f.getAsInt();}}")
    g = build(tmp_path, "java", "java", code)
    local, = g.vs.select(raw_type_eq="VariableDeclarator", name_eq="n")
    field, = g.vs.select(raw_type_eq="FieldDeclaration", name_eq="n")
    closure = g.vs.find(raw_type="LambdaExpression")
    assert targets(g, closure, "use").count(local) == 1
    explicit = g.vs.find(raw_type="MemberReference", name="this.n")
    assert targets(g, field, "dfg").count(explicit) == 1
    read, = [v for v in g.vs if v["name"] in ("n", "n.length")
             and v["type"] in ("variable", "static_call") and v != local]
    assert (read.attributes().get("java_receiver_slot") or read["java_local_slot"]) == local["java_local_slot"]
    assert targets(g, local, "dfg").count(read) == 1
    assert read not in targets(g, field, "dfg")


@pytest.mark.parametrize("receiver", ["s", "this.s", "super.s"])
def test_R47Inherited_receiver(tmp_path, receiver):
    code = ("class Owner {protected String s;Owner(String x){s=x;}} "
            'class Other {String s;} class Book extends Owner {Book(){super("a");}'
            "int pages(){{int s=1;}return " + receiver + ".length();}}")
    g = build(tmp_path, "java", "java", code)
    call, = g.vs.select(raw_type_eq="MethodInvocation")
    field, = g.vs.select(raw_type_eq="FieldDeclaration", java_owner_eq="Owner")
    write = child(g, g.vs.find(raw_type="Assignment"), "lhs")
    incoming = [g.vs[e.source] for e in g.es.select(_target=call.index, label_eq="dfg")]
    assert incoming.count(write) == 1
    assert all(v["java_field_slot"] == field["java_field_slot"] for v in incoming if v["name"] == "s")
    assert call["java_receiver_type"] == "java.lang.String"


def _r48_reads(tmp_path, kind, python, java_body, tail=True):
    if kind == 'python':
        src = 'def run(c,d):\n    x=11\n    ' + python.replace('\n', '\n    ') + '\n    return x'
        if not tail: src=src.replace('return x','return mark')
        g = build(tmp_path, 'python', 'py', src)
    else:
        field = 'int x=11;' if kind != 'local' else ''
        local = '' if field else 'int x=11;'
        if kind == 'explicit':
            java_body = java_body.replace('x', 'this.x')
        src = ('class Lab {' + field + 'int run(boolean c,boolean d){' +
               local + java_body + 'return ' + ('this.' if kind == 'explicit' else '') + 'x;}}')
        if not tail: src=src.replace('return this.x','return mark').replace('return x','return mark')
        g = build(tmp_path, 'java', 'java', src)
    def origins(i):
        edges = g.es.select(_target=i, label_eq='dfg')
        assert len(edges) == len({e.source for e in edges})
        return sorted(int(g.vs[e.source]['name']) for e in edges if g.vs[e.source]['type']=='number')
    def read(v):
        pending, seen, values = [v.index], set(), []
        while pending:
            i = pending.pop()
            if i in seen:
                continue
            seen.add(i)
            values.extend(origins(i))
            pending.extend(e.source for e in g.es.select(_target=i, label_eq='dfg')
                           if g.vs[e.source]['type'] != 'number')
        return sorted(values)
    marks = [read(child(g,v,'rhs')) for v in g.vs if v['type']=='assign' and v['raw_type']!='LocalVariableDeclaration'
             and any(g.vs[e.target]['name']=='mark' for e in g.es.select(_source=v.index,label_eq='ast',role_eq='lhs'))]
    return marks, read(child(g,g.vs.select(label_eq='return')[-1],'value'))


@pytest.mark.parametrize('kind', ['python','local','field','explicit'])
@pytest.mark.parametrize('later', [False,True])
@pytest.mark.parametrize('write', [False,True])
def test_R48Branch(tmp_path,kind,later,write):
    py = 'if not c:\n    x=22\n    mark=x\nelse:\n    ' + ('x=33\n    ' if write else '') + 'mark=x'
    java_body = 'int mark;if(!c){x=22;mark=x;}else{' + ('x=33;' if write else '') + 'mark=x;}'
    # 最后读取可改用其他名字，使被测变量在分支以后没有读点。
    marks,_ = _r48_reads(tmp_path,kind,py+('\nlater=x' if later else ''),
                          java_body+('int later=x;' if later else ''), tail=later)
    assert marks == [[22],[33 if write else 11]]


@pytest.mark.parametrize('kind', ['python','local','field'])
def test_R48Branch_nested(tmp_path,kind):
    py = 'if c:\n    if d: x=22\n    else: x=33\n    mark=x\nelse:\n    mark=x'
    j = 'int mark;if(c){if(d)x=22;else x=33;mark=x;}else{int y=2;mark=x;}'
    assert _r48_reads(tmp_path,kind,py,j)[0] == [[22,33],[11]]


@pytest.mark.parametrize('kind', ['python','local','field','explicit'])
@pytest.mark.parametrize('py,j,values', [
    ('if c: x=22\nelse: x=33', 'if(c)x=22;else x=33;', [22,33]),
    ('if c: x=22\nif d: x=33', 'if(c)x=22;\nif(d)x=33;', [11,22,33]),
    ('if c:\n    x=22\n    return x', 'if(c){x=22;return x;}', [11]),
    ('while c:\n    x=22\n    c=False', 'while(c){x=22;c=false;}', [11,22]),
    ('if c: x=22\nx=44', 'if(c)x=22;x=44;', [44]),
])
def test_R48Join(tmp_path,kind,py,j,values):
    assert _r48_reads(tmp_path,kind,py,j)[1] == values


def test_R48Join_shadow(tmp_path):
    assert _r48_reads(tmp_path,'field','', 'if(c){int x=22;x=33;}else{x=44;}')[1] == [11,44]


@pytest.mark.parametrize('kind', ['python','local','field','explicit'])
@pytest.mark.parametrize('py,j,values', [
    ('try:\n    if c: x=22\nfinally: x=33', 'try{if(c)x=22;}finally{x=33;}', [33]),
    ('try: x=22\nfinally:\n    if c: x=33', 'try{x=22;}finally{if(c)x=33;}', [22,33]),
])
def test_R48Finally(tmp_path,kind,py,j,values):
    assert _r48_reads(tmp_path,kind,py,j)[1] == values


def test_R48Extra_receiver(tmp_path):
    g = java(tmp_path,'String word="start";if(System.nanoTime()>0){word="left";}else{word="right";}return word.length();')
    call, = [v for v in g.vs if v['raw_type']=='MethodInvocation' and v['name'].endswith('length')]
    sources = [g.vs[e.source] for e in g.es.select(_target=call.index,label_eq='dfg')
               if g.vs[e.source]['name']=='word']
    assert len(sources)==2 and all(v['raw_type']!='VariableDeclarator' for v in sources)


@pytest.mark.parametrize('kind', ['local','python','field'])
def test_R48Extra_else_if(tmp_path,kind):
    assert _r48_reads(tmp_path, kind, 'if c: x=22\nelif d: x=33\nelse: x=44',
                      'if(c)x=22;else if(d)x=33;else x=44;')[1] == [22,33,44]


@pytest.mark.parametrize('kind', ['python','local','field','explicit'])
@pytest.mark.parametrize('later', [True,False])
@pytest.mark.parametrize('cond,jcond,expected', [
    ('c and d and (x:=22)>0','c && d && (x=22)>0', [[22],[11]]),
    ('not (c or (x:=22)<0)','!(c || (x=22)<0)', [[22],[11]]),
    ('(x:=22)>0 and c','(x=22)>0 && c', [[22],[22]]),
])
def test_R49Short(tmp_path,kind,later,cond,jcond,expected):
    py = f'if {cond}:\n    mark=x\nelse:\n    mark=x'
    j = 'int mark;if('+jcond+'){mark=x;}else{mark=x;}'
    marks, end = _r48_reads(tmp_path,kind,py,j,tail=later)
    assert marks == expected
    if later:
        assert end == sorted(set(sum(expected, [])))


@pytest.mark.parametrize('op', ['&','|'])
def test_R49Short_eager(tmp_path,op):
    assert _r48_reads(tmp_path,'local','',f'if(c {op} (x=22)>0){{}}')[1] == [22]


@pytest.mark.parametrize('kind', ['python','local','field','explicit'])
@pytest.mark.parametrize('py,j,want', [
    ('side=(x:=22) if c else 0','int side=c?(x=22):0;', [11,22]),
    ('side=0 if c else (x:=33)','int side=c?0:(x=33);', [11,33]),
    ('side=(x:=22) if c else (x:=33)','int side=c?(x=22):(x=33);', [22,33]),
    ('side=(x:=22) if c else (x:=33)\nx=44','int side=c?(x=22):(x=33);x=44;', [44]),
])
def test_R49Choice(tmp_path,kind,py,j,want):
    assert _r48_reads(tmp_path,kind,py,j)[1] == want


@pytest.mark.parametrize('kind', ['python','local','field','explicit'])
@pytest.mark.parametrize('py,j,expected', [
    ('for t in (1,):\n    side=t', 'for(int t:new int[]{1}){int side=t;}',[22,33]),
    ('for t in ((1,) if d else ()):\n    x=44', 'for(int t:(d?new int[]{1}:new int[]{})){x=44;}',[22,33,44]),
    ('side=1 if d else 0', 'int side=d?1:0;', [22,33]),
])
def test_R49Side(tmp_path,kind,py,j,expected):
    assert _r48_reads(tmp_path,kind,'if c: x=22\nelse: x=33\n'+py,
                      'if(c)x=22;else x=33;'+j)[1] == expected


def test_R49Side_shadow(tmp_path):
    g = build(tmp_path,'java','java','class Lab {int x=11;int run(boolean c){int x=55;'
              'if(c && (this.x=22)>0){} return this.x;}}')
    r = child(g,g.vs.select(label_eq='return')[0],'value')
    assert sorted(g.vs[a.source]['name'] for b in g.es.select(_target=r.index,label_eq='dfg')
                  for a in g.es.select(_target=b.source,label_eq='dfg')
                  if g.vs[a.source]['label']=='const') == ['11','22']


@pytest.mark.parametrize('kind', ['python','local','field'])
@pytest.mark.parametrize('jump', ['break','continue'])
def test_R49Jump(tmp_path,kind,jump):
    py = f'while c:\n    c=False\n    if d:\n        x=22\n        {jump}\n    x=33'
    j = 'while(c){c=false;if(d){x=22;'+jump+';}x=33;}'
    assert _r48_reads(tmp_path,kind,py,j)[1] == [11,22,33]


@pytest.mark.parametrize('kind', ['python','local','field'])
def test_R49Jump_elif(tmp_path,kind):
    py = 'if d: x=33\nelif c and (x:=22)>0: pass'
    j = 'if(d)x=33;else if(c && (x=22)>0){}'
    assert _r48_reads(tmp_path,kind,py,j)[1] == [11,22,33]


@pytest.mark.parametrize('kind', ['python','local','field'])
def test_R49Jump_aug(tmp_path,kind):
    py = 'side=c and (x:=22)\nx+=3'
    j = 'boolean side=c && (x=22)>0;x+=3;'
    assert _r48_reads(tmp_path,kind,py,j)[1] == [3,11,22]


def _comparison_marks(tmp_path, kind, cond):
    py = f'if {cond}:\n    mark=x\nelse:\n    mark=x'
    j = 'int mark;if('+cond+'){mark=x;}else{mark=x;}'
    return _r48_reads(tmp_path, kind, py, j)[0]


@pytest.mark.parametrize('expr,want', [
    ('c < 1 < (x:=24)', [[24],[11]]),
    ('c < 1 and 1 < (x:=24)', [[24],[11]]),
    ('d and 0 < (x:=24) < 39', [[24],[11]]),
    ('d and 0 < (x:=24) and 24 < 39', [[24],[11]]),
    ('d and 0 < (x:=24) <= (x:=35)', [[35],[11]]),
    ('d and 0 < (x:=24) and 24 <= (x:=35)', [[35],[11]]),
    ('3 > (x:=24) < (x:=35)', [[],[24]]),
])
def test_R50Chain(tmp_path,expr,want):
    assert _comparison_marks(tmp_path,'python',expr) == want


@pytest.mark.parametrize('suffix,want', [('',[11,24]), ('\nx=37',[37])])
def test_R50Chain_assignment(tmp_path,suffix,want):
    assert _r48_reads(tmp_path,'python','side=c < 1 < (x:=24)'+suffix,'')[1] == want


@pytest.mark.parametrize('kind', ['python','local','field','explicit'])
@pytest.mark.parametrize('py,j,swap', [
    ('c and 24==(x:=24)','c && 24==(x=24)',False),
    ('c or (x:=24)!=24','c || (x=24)!=24',True),
    ('True==((c is True) and (x:=24)>0)','true==(c && (x=24)>0)',False),
    ('((c is not None) and (x:=24)>0)!=True','(c && (x=24)>0)!=true',True),
    ('not ((c and (x:=24)>0)==False)','!((c && (x=24)>0)==false)',False),
])
def test_R50Equal(tmp_path,kind,py,j,swap):
    want = [[11],[24]] if swap else [[24],[11]]
    if kind=='python' and py.startswith('not '):
        want = [[11,24],[11]]
    assert _comparison_marks(tmp_path,kind,py if kind=='python' else j) == want


@pytest.mark.parametrize('constant,want', [('True',[[11,24],[11]]), ('False',[[11],[11,24]])])
def test_R50Equal_operand(tmp_path,constant,want):
    assert _comparison_marks(tmp_path,'python','(c and (x:=24)>0)=='+constant) == want


@pytest.mark.parametrize('kind', ['python','local','field','explicit'])
@pytest.mark.parametrize('py,j,want', [
    ('((x:=24) if c else (x:=35))<30','(c?(x=24):(x=35))<30',[[24],[35]]),
    ('30>((x:=35) if c else (x:=24))','30>(c?(x=35):(x=24))',[[24],[35]]),
    ('d and ((x:=24) if c else 35)<30','d && (c?(x=24):35)<30',[[24],[11]]),
    ('((x:=24) if c else (x:=35))<(x:=30)','(c?(x=24):(x=35))<(x=30)',[[30],[30]]),
])
def test_R50Value(tmp_path,kind,py,j,want):
    assert _comparison_marks(tmp_path,kind,py if kind=='python' else j) == want


@pytest.mark.parametrize('prefix', ['', '+', '-', '~', '-~', '~-', '+~', '~+', '- -', '!', '!!', '!!!'])
def test_R51Prefix_shape(tmp_path, prefix):
    typ, val = ('boolean', 'true') if '!' in prefix else ('int', '37')
    code = 'class Box {' + typ + ' test(){' + typ + ' v;return ' + prefix + '(v=' + val + ');}}'
    g = build(tmp_path, 'java', 'java', code)
    root, = g.vs.select(label_eq='return')
    node = child(g, root, 'value')
    for symbol in prefix.replace(' ', ''):
        assert node['type'] == 'unary_op' and node['operator'] == symbol
        edge, = g.es.select(_source=node.index, label_eq='ast')
        assert edge['role'] == 'operand'
        node = g.vs[edge.target]
    assert node['type'] == 'assign' and child(g, node, 'lhs')['name'] == 'v'
    assert child(g, node, 'rhs')['name'] == val
    assert list(g.vs.select(type_eq='assign', raw_type_eq='Assignment').indices) == [node.index]


@pytest.mark.parametrize('kind', ['local','field','explicit'])
@pytest.mark.parametrize('cond,want', [
    ('!(d=c && (x=24)>0)', [[11],[24]]),
    ('(!(d=c && (x=24)>0))==true', [[11],[24]]),
    ('!!(d=c && (x=24)>0)', [[24],[11]]),
])
def test_R51Prefix_result(tmp_path, kind, cond, want):
    assert _comparison_marks(tmp_path, kind, cond) == want


@pytest.mark.parametrize('kind', ['python','local','field','explicit'])
@pytest.mark.parametrize('py,j,want', [
    ('c and -(x:=24)<0','c && -(x=24)<0',[[24],[11]]),
    ('c or -(x:=24)>0','c || -(x=24)>0',[[11],[24]]),
    ('c and ~(x:=24)<0','c && ~(x=24)<0',[[24],[11]]),
    ('c and -~(x:=24)==25','c && -~(x=24)==25',[[24],[11]]),
    ('c and ~-(x:=24)==23','c && ~-(x=24)==23',[[24],[11]]),
    ('c and +(x:=24)==24','c && +(x=24)==24',[[24],[11]]),
])
def test_R51Unary_result(tmp_path, kind, py, j, want):
    assert _comparison_marks(tmp_path, kind, py if kind=='python' else j) == want


@pytest.mark.parametrize('typ,want', [('int',[[24],[11]]),('long',[[],[11]])])
def test_R51Unary_width(tmp_path, typ, want):
    stmt = typ+' y;int mark;if(c && -~(y=2147483647)<0){x=24;mark=x;}else{mark=x;}'
    assert _r48_reads(tmp_path,'local','',stmt)[0] == want


@pytest.mark.parametrize('reverse', [False,True])
@pytest.mark.parametrize('op', ['is','is not'])
@pytest.mark.parametrize('expr,singleton,want', [
    ('c and (x:=24)>0', 'True', [[24],[11]]),
    ('c or (x:=24)<0', 'False', [[24],[11]]),
    ('c and (x:=24)<0', 'False', [[11,24],[11]]),
    ('c or (x:=24)>0', 'True', [[11,24],[11]]),
])
def test_R51Identity(tmp_path, reverse, op, expr, singleton, want):
    parts = ['('+expr+')', singleton]
    cond = (' '+op+' ').join(parts[::-1] if reverse else parts)
    assert _comparison_marks(tmp_path,'python',cond) == (want if op=='is' else want[::-1])


@pytest.mark.parametrize('expr,want', [
    ('+((c is True) and (x:=24)>0)>0', [[24], [11]]),
    ('-((c is True) and (x:=24)>0)<0', [[24], [11]]),
    ('--((c is True) and (x:=24)>0)==1', [[24], [11]]),
    ('+(c and (x:=24)>0)>0', [[11, 24], [11]]),
    ('-(c and (x:=24)>0)<0', [[11, 24], [11]]),
    ('(+((c is True) and (x:=24)>0)) is True', [[], [11, 24]]),
])
def test_R52Numeric(tmp_path, expr, want):
    assert _comparison_marks(tmp_path, 'python', expr) == want


@pytest.mark.parametrize('expr,want', [
    ('((x:=24) if c else None) is None', [[11], [24]]),
    ('None is not (c and (x:=24))', [[11, 24], [11]]),
    ('(c or (x:=24)) is None', [[], [11, 24]]),
    ('(c or (x:=24)) == None', [[11], [11, 24]]),
    ('None != (c and (x:=24))', [[11, 24], [11]]),
    ('(None if c else (x:=24)>0) == None', [[11], [24]]),
    ('None or (x:=24)', [[24], []]),
])
def test_R52Null(tmp_path, expr, want):
    assert _comparison_marks(tmp_path, 'python', expr) == want


@pytest.mark.parametrize('target', ['v', 'this.v', 'local'])
@pytest.mark.parametrize('expr,want', [
    ('c && (V=null)==null', [[1], [0]]),
    ('c && null!=(V="")', [[1], [0]]),
    ('c && (V="null")!=null', [[1], [0]]),
    ('null==(c?(V="old"):null)', [[0], [1]]),
    ('c && (V="old")==arg', [[1], [0, 1]]),
    ('c && (V="old")=="old"', [[1], [0, 1]]),
])
def test_R52Reference(tmp_path, target, expr, want):
    code = ('class Box { String v="old"; String read(boolean c, String arg){'
            'String local="old"; if (' + expr.replace('V', target) + ') {return '
            + target + ';} else {return ' + target + ';}}}')
    g = build(tmp_path, 'java', 'java', code)
    entry, = [v.index for v in g.vs if v['name']==target.split('.')[-1]
              and v['raw_type'] in ('VariableDeclarator', 'FieldDeclaration')]
    assign, = [v for v in g.vs if v['raw_type']=='Assignment' and v['name']=='=']
    slots = [entry, child(g, assign, 'lhs').index]
    for ret, expected in zip(g.vs.select(label_eq='return'), want, strict=True):
        read = child(g, ret, 'value')
        assert sorted(e.source for e in g.es if e.target==read.index and e['label']=='dfg') == sorted(
            slots[i] for i in expected)


def _stored_marks(tmp_path, kind, py, java, test='ok'):
    body = 'ok=(c is True) and (x:=24)>0\n' + py
    code = 'int mark;boolean ok=c && (x=24)>0;' + java
    return _r48_reads(tmp_path, kind, body + f'if {test}:\n    mark=x\nelse:\n    mark=x',
                      code + 'if('+test+'){mark=x;}else{mark=x;}')[0]


@pytest.mark.parametrize('kind', ['python','local','field','explicit'])
@pytest.mark.parametrize('py,java,test', [
    ('', '', 'ok'),
    ('alias=ok\n', 'boolean alias=ok;', 'alias'),
    ('mark=x\n', 'mark=x;', 'ok'),
    ('if ok:\n    mark=x\nelse:\n    mark=x\n', 'if(ok){mark=x;}else{mark=x;}', 'ok'),
])
def test_R53Stored(tmp_path, kind, py, java, test):
    expected = [[24], [11]]
    if py.startswith('mark'):
        expected.insert(0, [11, 24])
    elif py.startswith('if'):
        expected *= 2
    assert _stored_marks(tmp_path, kind, py, java, test) == expected


@pytest.mark.parametrize('kind', ['python','local','explicit'])
@pytest.mark.parametrize('py,java,test,want', [
    ('if d: ok=False\n', 'if(d)ok=false;', 'ok', [[24],[11,24]]),
    ('if d: x=33\n', 'if(d)x=33;', 'ok', [[24,33],[11,33]]),
    ('x=33\n', 'x=33;', 'ok', [[33],[33]]),
    ('alias=ok\nok=d\n', 'boolean alias=ok;ok=d;', 'alias', [[24],[11]]),
    ('alias=ok\nalias=d\n', 'boolean alias=ok;alias=d;', 'alias', [[11,24],[11,24]]),
])
def test_R53Rewrite(tmp_path, kind, py, java, test, want):
    assert _stored_marks(tmp_path, kind, py, java, test) == want


def test_R53Rewrite_unknown(tmp_path):
    class Changing:
        calls = 0
        def __bool__(self):
            self.calls += 1
            return self.calls > 1
    obj = Changing()
    result = obj and True
    assert result and obj.calls == 2
    body = 'ok=c and (x:=24)>0\nif ok:\n    mark=x\nelse:\n    mark=x'
    assert _r48_reads(tmp_path, 'python', body, '')[0] == [[11,24],[11]]


def test_R53Rewrite_scope(tmp_path):
    code = 'int mark;{boolean ok=c && (x=24)>0;} {boolean ok=d;if(ok){mark=x;}else{mark=x;}}'
    assert _r48_reads(tmp_path, 'local', '', code)[0] == [[11,24],[11,24]]


@pytest.mark.parametrize('receiver,static', [
    ('arg.', False), ('this.item.', True), ('item.', False), ('', False), ('', True),
])
def test_R53Kind(tmp_path, receiver, static):
    code = ('class Page {Page item; ' + ('static ' if static else '') +
            'int get(int n){return n;} int run(Page arg){return '+receiver+'get(7);}}')
    g = build(tmp_path, 'java', 'java', code)
    call, = g.vs.select(raw_type_eq='MethodInvocation')
    fn, = g.vs.select(name_eq='get', raw_type_eq='MethodDeclaration')
    caller, = g.vs.select(name_eq='run', raw_type_eq='MethodDeclaration')
    kind = 'static' if static else 'method'
    for src, label in [(call, 'use'), (caller, 'cg')]:
        edge, = g.es.select(_source=src.index, _target=fn.index, label_eq=label)
        assert edge['call_type'] == kind
    assert call['type'] == kind+'_call'
    param, = g.vs.select(name_eq='n', label_eq='parameter')
    assert len(g.es.select(_source=child(g, call, 'arg').index, _target=param.index, label_eq='dfg')) == 1


def _paired_condition(tmp_path, kind, py, java, before='', setup=''):
    return _stored_marks(tmp_path, kind, before, setup, py if kind == 'python' else java)


@pytest.mark.parametrize('kind', ['python','local','field','explicit'])
@pytest.mark.parametrize('py,java,want', [
    ('False == (not ok)', 'false == (!ok)', [[24],[11]]),
    ('True == (ok and d)', 'true == (ok && d)', [[24],[11,24]]),
    ('True == (ok or d)', 'true == (ok || d)', [[11,24],[11]]),
    ('False == (False if ok else True)', 'false == (ok ? false : true)', [[24],[11]]),
    ('True == (False == (not ok))', 'true == (false == (!ok))', [[24],[11]]),
])
def test_R54Nested(tmp_path, kind, py, java, want):
    assert _paired_condition(tmp_path, kind, py, java) == want


def test_R54Nested_null(tmp_path):
    body = 'ok=(x:=24) if c else None\nif None is not (ok if d else None):\n    mark=x\nelse:\n    mark=x'
    assert _r48_reads(tmp_path, 'python', body, '')[0] == [[24],[11,24]]


@pytest.mark.parametrize('kind', ['python','local','field','explicit'])
@pytest.mark.parametrize('py,java,want', [
    ('True == (ok and (x:=37)>0)', 'true == (ok && (x=37)>0)', [[37],[11]]),
    ('False == (ok or (x:=37)<0)', 'false == (ok || (x=37)<0)', [[37],[24]]),
    ('True == (ok if d else (x:=37)>0)', 'true == (d ? ok : (x=37)>0)', [[24,37],[11]]),
    ('False == (ok:=not ok)', 'false == (ok=!ok)', [[24],[11]]),
    ('True == ((x:=37)>0 and ok)', 'true == ((x=37)>0 && ok)', [[37],[37]]),
    ('((x:=37)>0) == (not ok)', '((x=37)>0) == (!ok)', [[37],[37]]),
])
def test_R54Write(tmp_path, kind, py, java, want):
    assert _paired_condition(tmp_path, kind, py, java) == want


@pytest.mark.parametrize('kind', ['python','local','field','explicit'])
@pytest.mark.parametrize('reverse', [False, True])
def test_R54Pair(tmp_path, kind, reverse):
    py = '(not flag) == ok' if reverse else 'ok == (not flag)'
    java = '(!flag) == ok' if reverse else 'ok == (!flag)'
    assert _paired_condition(tmp_path, kind, py, java, 'flag=(d is True) and (x:=37)>0\n',
                             'boolean flag=d && (x=37)>0;') == [[24,37],[11,37]]


@pytest.mark.parametrize('negate', [True, False])
def test_R54Reuse(tmp_path, negate):
    condition = 'ok is None' if negate else 'ok is not None'
    body = ('ok=(x:=24) if c else None\nif '+condition+': x=37\n'
            'if ok is not None:\n    mark=x\nelse:\n    mark=x')
    assert _r48_reads(tmp_path, 'python', body, '')[0] == ([[24],[37]] if negate else [[37],[11]])


@pytest.mark.parametrize('kind', ['python','local','field','explicit'])
@pytest.mark.parametrize('pred,jpred', [('ok','ok'), ('True == ok','true == ok')])
def test_R55Shared(tmp_path, kind, pred, jpred):
    py = f'ok == ((x:=37)>0 if {pred} else (d is True))'
    java = f'ok == ({jpred} ? (x=37)>0 : d)'
    assert _paired_condition(tmp_path, kind, py, java) == [[11,37],[11]]


@pytest.mark.parametrize('kind', ['python','local','field','explicit'])
@pytest.mark.parametrize('py,java,pred,want', [
    ('alias=ok\n','boolean alias=ok;', 'alias', [[37],[11]]),
    ('alias=not ok\n','boolean alias=!ok;', 'inverse', [[37],[11]]),
    ('alias=ok\nalias=d is True\n','boolean alias=ok;alias=d;', 'alias', [[24,37],[11,37]]),
])
def test_R55Copy(tmp_path, kind, py, java, pred, want):
    a = 'not alias' if pred == 'inverse' else pred
    b = '!alias' if pred == 'inverse' else pred
    assert _paired_condition(tmp_path, kind, f'ok == ((x:=37)>0 if {a} else True)',
                             f'ok == ({b} ? (x=37)>0 : true)', py, java) == want


@pytest.mark.parametrize('kind', ['python','local','field','explicit'])
@pytest.mark.parametrize('same', [False, True])
def test_R55Overwrite(tmp_path, kind, same):
    if same:
        py = '(d is True) == ((x:=37)>0 if ok else (x:=37)<0)'
        java = 'd == (ok ? (x=37)>0 : (x=37)<0)'
        want = [[37,37],[37,37]]
    else:
        py = 'ok == ((x:=37)>0 if ok else (d is True))'
        java = 'ok == (ok ? (x=37)>0 : d)'
        want = [[37,48],[48]]
    assert _paired_condition(tmp_path, kind, py, java, 'x=48\n', 'x=48;') == want


def _loop_writes(tmp_path, kind, body):
    if kind == 'python':
        src = 'def read(c,d):\n    x=11\n    ' + body.replace('\n', '\n    ') + '\n    return x'
        graph = build(tmp_path, 'python', 'py', src)
    else:
        field, local = ('', 'int x=11;') if kind == 'local' else ('int x=11;', '')
        target = 'this.x' if kind == 'explicit' else 'x'
        src = ('class Book {' + field + 'int read(boolean c,boolean d){' + local +
               body.replace('X', target) + 'return ' + target + ';}}')
        graph = build(tmp_path, 'java', 'java', src)
    ret, = graph.vs.select(label_eq='return')
    read = child(graph, ret, 'value')
    writes = [e.source for e in graph.es.select(_target=read.index, label_eq='dfg')]
    assert len(writes) == len(set(writes))
    values = []
    for write in writes:
        edge, = graph.es.select(_target=write, label_eq='dfg')
        values.append(int(graph.vs[edge.source]['name']))
    return sorted(values)


@pytest.mark.parametrize('body,want', [
    ('while c:\n    x=22\n    break\nelse: x=33', [22,33]),
    ('for item in ():\n    x=22\n    break\nelse: x=33', [33]),
    ('for item in [1]:\n    x=22\n    break\nelse: x=33', [22]),
    ('for item in (1,2):\n    x=22\n    continue\nelse: x=33', [33]),
    ('for item in [1]:\n    while d:\n        x=22\n        break\n    else: x=33\nelse: x=44', [44]),
])
def test_R56Else(tmp_path, body, want):
    assert _loop_writes(tmp_path, 'python', body) == want


@pytest.mark.parametrize('body,want', [
    ('while c:\n    try:\n        x=22\n        break\n    finally: x=44', [11,44]),
    ('while c:\n    try:\n        x=22\n        c=False\n        continue\n    finally: x=44', [11,44]),
    ('for i in (1,):\n    try:\n        x=22\n        break\n    finally: continue\nelse: x=33', [33]),
    ('for i in (1,):\n    try: continue\n    finally:\n        x=44\n        break\nelse: x=33', [44]),
])
def test_R56Cleanup(tmp_path, body, want):
    assert _loop_writes(tmp_path, 'python', body) == want


@pytest.mark.parametrize('kind', ['local','field','explicit'])
@pytest.mark.parametrize('body,want', [
    ('for(;c;X=44){X=22;break;}', [11,22]),
    ('for(;c;X=44,c=false){X=22;continue;}', [11,44]),
    ('for(;;){X=22;break;}', [22]),
    ('for(;(X=33)<0;){X=22;}', [33]),
    ('for(int i:new int[]{}){X=22;}', [11]),
])
def test_R56For(tmp_path, kind, body, want):
    assert _loop_writes(tmp_path, kind, body) == want


@pytest.mark.parametrize('kind', ['local','field','explicit'])
@pytest.mark.parametrize('body,want', [
    ('do{if(c){X=22;break;}X=33;}while(false);', [22,33]),
    ('do{if(c){X=22;break;}X=33;continue;}while((X=44)<0);', [22,44]),
])
def test_R56Do(tmp_path, kind, body, want):
    assert _loop_writes(tmp_path, kind, body) == want


@pytest.mark.parametrize('kind', ['local','field','explicit'])
@pytest.mark.parametrize('init,condition,want', [
    ('int i=1,j=2','i<4',[22]),
    ('int i=5','i<4',[11]),
    ('int i=0','i<(c?1:0)',[11,22]),
])
def test_R56For_entry(tmp_path, kind, init, condition, want):
    body = f'for({init};{condition};i++){{X=22;}}'
    assert _loop_writes(tmp_path, kind, body) == want


@pytest.mark.parametrize('kind', ['local','field','explicit'])
@pytest.mark.parametrize('body,want', [
    ('out:{if(c){X=22;break out;}X=33;}', [22,33]),
    ('out:{X=22;break out;}', [22]),
    ('out:{in:{if(c){X=22;break out;}break in;}X=44;}', [22,44]),
    ('out:{while(c){X=22;break;}X=44;}', [44]),
    ('out:{try{if(c){X=22;break out;}X=33;}finally{if(d)X=44;}}', [22,33,44]),
    ('outer:for(;c;c=false){out:{if(d){X=22;continue outer;}X=33;}X=44;}', [11,22,44]),
])
def test_R57Block(tmp_path, kind, body, want):
    assert _loop_writes(tmp_path, kind, body) == want


def test_R57Block_shadow(tmp_path):
    assert _loop_writes(tmp_path, 'explicit', 'out:{int x=55;if(c){X=22;break out;}X=33;}') == [22,33]


@pytest.mark.parametrize('kind', ['local','field','explicit'])
@pytest.mark.parametrize('init,test,want', [
    ('int i=0', '++i<1', [11]),
    ('int i=0', '1>i++', [22]),
    ('int i=1', '--i<1', [22]),
    ('int i=1', 'i--<1', [11]),
    ('int i=-1', 'i<0', [22]),
    ('int i=1', '-i<0', [22]),
    ('long i=+1L', 'i++<i', [22]),
    ('int i=0', 'i==++i', [11]),
    ('int i=0', 'i++<++i', [22]),
    ('int i=2147483647', '++i<0', [22]),
    ('long i=9223372036854775807L', '++i<0', [22]),
    ('long i=-9223372036854775808L', '-i<0', [22]),
    ('int i=c?0:2', 'i++<1', [11,22]),
])
def test_R57Entry(tmp_path, kind, init, test, want):
    assert _loop_writes(tmp_path, kind, f'for({init};{test};i++){{X=22;break;}}') == want


@pytest.mark.parametrize('jump,want', [('inner',8),('outer',3)])
def test_R58Local_label(tmp_path, jump, want):
    src = ('class Book {int pages(){int n=0; outer:{inner:{n=3;if(n>0) break '
           + jump + ';}n=8;}return n;}}')
    graph = build(tmp_path, 'java', 'java', src)
    ret, = graph.vs.select(label_eq='return')
    read = child(graph, ret, 'value')
    writes = {}
    for val in (0,3,8):
        const, = graph.vs.select(label_eq='const', name_eq=str(val)) if val else [
            n for n in graph.vs.select(label_eq='const', name_eq='0')
            if any(graph.vs[e.target]['name']=='n' for e in graph.es.select(_source=n.index, label_eq='dfg'))]
        edge, = graph.es.select(_source=const.index, label_eq='dfg')
        writes[val] = edge.target
        assert [e.source for e in graph.es.select(_target=edge.target, label_eq='dfg')] == [const.index]
    assert [e.source for e in graph.es.select(_target=read.index, label_eq='dfg')] == [writes[want]]


@pytest.mark.parametrize('kind', ['python','local'])
@pytest.mark.parametrize('py,java,test,want', [
    ('n=3','int n=3;', 'n>0',22),
    ('n=0','int n=0;', 'n>0',33),
    ('n=0\nn=3','int n=0;n=3;', 'n>0',22),
    ('n=3\nn=0','int n=3;n=0;', 'n>0',33),
    ('n=3\nm=n\nn=0','int n=3,m=n;n=0;', 'm>0',22),
    ('n=-3','int n=-3;', 'n<0',22),
    ('n=3','int n=3;', '0<n',22),
    ('n=3','int n=3;', 'n==3',22),
    ('n=3','int n=3;', 'n!=3',33),
    ('n=3\nm=4','int n=3,m=4;', 'n<m',22),
])
def test_R58Local(tmp_path, kind, py, java, test, want):
    body = (py+'\nif '+test+':x=22\nelse:x=33' if kind=='python'
            else java+'if('+test+')X=22;else X=33;')
    assert _loop_writes(tmp_path, kind, body) == [want]


@pytest.mark.parametrize('kind', ['python','local','field','explicit'])
@pytest.mark.parametrize('py,java,want', [
    ('if c:n=3\nelse:n=3','int n;if(c)n=3;else n=3;', [22]),
    ('if c:n=3\nelse:n=4','int n;if(c)n=3;else n=4;', [22]),
    ('if c:n=0\nelse:n=3','int n;if(c)n=0;else n=3;', [22,33]),
    ('n=3\nn=c','int n=3;n=c?0:4;', [22,33]),
    ('n=2\nif d:n=c','int n=2;if(d)n=Boolean.compare(c,false);', [22,33]),
    ('n=3 if c else 0\nn=4','int n=c?3:0;n=4;', [22]),
])
def test_R58Merge(tmp_path, kind, py, java, want):
    body = (py+'\nif n>0:x=22\nelse:x=33' if kind=='python'
            else java+'if(n>0)X=22;else X=33;')
    assert _loop_writes(tmp_path, kind, body) == want


@pytest.mark.parametrize('kind,body,want', [
    ('explicit','int n=3;out:{int x=0;if(n<0)break out;X=33;}', [33]),
    ('local','{int n=3;X=n>0?22:33;}int n=0;if(n==0)X=44;', [44]),
    ('local','if(c)X=22;else X=22;', [22,22]),
    ('python','if c:x=22\nelse:x=22', [22,22]),
    ('python','n=0\nif n:x=22', [11]),
    ('python','n=1\nif n is True:x=22', [11]),
    ('python','n=1\nif n==True:x=22', [22]),
    ('python','n=c\nif n:\n    if n:x=22\n    else:x=33', [11,22,33]),
])
def test_R58Merge_limits(tmp_path, kind, body, want):
    assert _loop_writes(tmp_path, kind, body) == want


@pytest.mark.parametrize('kind,body,want', [
    ('python','n=0\nn+=1\nif n>0:x=22', [22]),
    ('python','n=0\nwhile n<1:\n    x=22\n    n+=1', [22]),
    ('python','n=c\nwhile n:\n    x=22\n    break', [11,22]),
    ('python','n=0\nwhile c:\n    n+=1\n    x=22', [11,22]),
    ('local','long n=3L;if(n>0L)X=22;', [22]),
    ('field','long n=3;if(n>0)X=22;', [22]),
    ('explicit','int n=0;n++;if(n>0)X=22;', [22]),
    ('local','int n=3;for(;n>0;){X=22;break;}', [22]),
    ('local','int n=0;while(n++<1){X=22;}', [22]),
    ('local','int n=0;for(;n<2;n++){if(n==0)continue;X=22;break;}', [22]),
    ('local','int n=0;for(;n<1;n++){X=22;}if(n==1)X=33;', [33]),
    ('local','int n=0;while(c){n++;X=22;}', [11,22]),
    ('local','int n=2147483647;if(++n<0)X=22;', [22]),
    ('local','long n=2147483647;if(++n>0)X=22;', [22]),
    ('local','long n=9223372036854775807L;n++;if(n<0)X=22;', [22]),
    ('local','int n=0;if(n++<n)X=22;', [22]),
    ('local','int n=0;if(n==++n)X=22;', [11]),
    ('local','int n=c?0:2;for(;n>0;){X=22;break;}', [11,22]),
])
def test_R58Update(tmp_path, kind, body, want):
    assert _loop_writes(tmp_path, kind, body) == want


@pytest.mark.parametrize('kind', ['local', 'field', 'explicit'])
@pytest.mark.parametrize('expr,want', [
    ('-(c?n:1L)', [22,33]), ('-(c?1L:n)', [22,33]),
    ('-(c?n:l)', [22]), ('-(c?(d?n:1):1L)', [22,33]),
    ('-(c?n:1)', [33]), ('c?-n:-1L', [33]), ('-n', [33]),
    ('-(+(c?n:(l=n)))', [22]),
])
def test_R59Mixed(tmp_path, kind, expr, want):
    body = 'int n=-2147483648;long l=n;long m=' + expr + ';if(m>0)X=22;else X=33;'
    assert _loop_writes(tmp_path, kind, body) == want


@pytest.mark.parametrize('expr,test', [
    ('-(true?n:1L)', 'm>0'), ('-(false?1L:n)', 'm>0'),
    ('-(true?n:(b=7L))', 'm>0 && b==1'),
    ('-(true?n:b++)', 'm>0 && b==1'),
    ('-(true?n++:1L)', 'm>0 && n==-2147483647'),
    ('-(true?n:1)', 'm<0'),
])
def test_R59Static(tmp_path, expr, test):
    body = 'int n=-2147483648;long b=1;long m=' + expr + ';if(' + test + ')X=22;else X=33;'
    assert _loop_writes(tmp_path, 'local', body) == [22]


def test_R59Static_parameter(tmp_path):
    graph = build(tmp_path, 'java', 'java', (
        'class Book {int b; int read(long b){int n=-2147483648;long m=-(true?n:b);'
        'int x;if(m>0)x=22;else x=33;return x;}}'))
    read = child(graph, graph.vs.select(label_eq='return')[0], 'value')
    write, = graph.es.select(_target=read.index, label_eq='dfg')
    value, = graph.es.select(_target=write.source, label_eq='dfg')
    assert graph.vs[value.source]['name'] == '22'


@pytest.mark.parametrize('kind', ['local', 'field', 'explicit'])
@pytest.mark.parametrize('expr,test', [
    ('-(long)n', 'm>0'), ('(long)-n', 'm<0'), ('(int)4294967301L', 'm==5'),
    ('(int)-4294967301L', 'm==-5'), ('(int)2147483649L', 'm==-2147483647'),
    ('-(long)n++', 'm>0 && n==-2147483647'),
    ('-(true?n:(long)n++)', 'm>0 && n==-2147483648'),
    ('-(c?(long)n:l)', 'm>0'),
])
def test_R60Cast(tmp_path, kind, expr, test):
    body = f'int n=-2147483648;long l=n;long m={expr};if({test})X=22;else X=33;'
    assert _loop_writes(tmp_path, kind, body) == [22]


def _numeric_writes(tmp_path, members, expr, setup='', check='m>0'):
    source = ('class Book {' + members + ' int read(boolean c){int f;int n=-2147483648;' +
              setup + 'long m=' + expr + ';if(' + check + ')f=22;else f=33;return f;}}')
    graph = build(tmp_path, 'java', 'java', source)
    point = child(graph, graph.vs.select(label_eq='return')[-1], 'value')
    writes = graph.es.select(_target=point.index, label_eq='dfg')
    values = []
    for write in writes:
        edge, = graph.es.select(_target=write.source, label_eq='dfg')
        values.append(int(graph.vs[edge.source]['name']))
    return sorted(values)


@pytest.mark.parametrize('expr,want', [
    ('-(true?n:size(1))', [33]), ('-(true?n:size(1L))', [22]),
    ('-(true?n:size(missing()))', [22,33]), ('-(true?n:Other.size())', [22,33]),
    ('-(c?n:size(1))', [22,33]), ('-(true?n:count())', [22]),
])
def test_R60Method(tmp_path, expr, want):
    members = 'long size(long a){return 1L;}int size(int a){return 1;}long count(){return 1;}'
    assert _numeric_writes(tmp_path, members, expr) == want


@pytest.mark.parametrize('setup,arm,want', [
    ('int w=0;', 'this.w', [22]), ('int w=0;', '-w', [33]),
    ('long z=0;', 'this.z', [33]), ('long z=0;', '-z', [22]),
    ('long b=0;', 'b+1', [22]), ('int b=0;', 'b+1L', [22]),
    ('int b=0;', 'b+1', [33]), ('int b=0;', 'b+++1L', [22]),
    ('Long b=null;', 'b+1', [22,33]),
])
def test_R60Field(tmp_path, setup, arm, want):
    check = 'm>0 && b==0' if '++' in arm else 'm>0'
    assert _numeric_writes(tmp_path, 'long w;int z;', '-(true?n:' + arm + ')',
                           setup, check) == want


def _direct_sources(graph, point):
    return sorted(e.source for e in graph.es.select(_target=point, label_eq='dfg'))


@pytest.mark.parametrize('kind', ['int', 'long'])
@pytest.mark.parametrize('field', [False, True])
@pytest.mark.parametrize('op,version', [('++','old'), ('--','old'), ('++','new'), ('--','new')])
def test_R61Argument(tmp_path, kind, field, op, version):
    target = 'this.pages' if field else 'pages'
    arg = target + op if version == 'old' else op + target
    decl = kind + ' pages=3;'
    src = ('class Book {' + (decl if field else '') +
           'long pick(long n){return n;} int pick(int i){return i;} long read(){' +
           ('' if field else decl) + 'long m=pick(' + arg + ');return m*100+' + target + ';}}')
    g = build(tmp_path, 'java', 'java', src)
    call, = g.vs.select(raw_type_eq='MethodInvocation')
    update = child(g, call, 'arg')
    assert update['result_version'] == version
    assert child(g, update, 'operand').index == child(g, update, 'lhs').index
    dest, = [v for v in g.vs if v['name']=='pick' and v['return_type']==kind]
    caller, = [v for v in g.vs if v['name']=='read' and v['label']=='function']
    def targets(i, label):
        return [e.target for e in g.es.select(_source=i, label_eq=label)]
    assert targets(call.index, 'use') == targets(caller.index, 'cg') == [dest.index]
    param, = [v for v in g.vs if v['label']=='parameter' and v['java_type']==kind]
    assert _direct_sources(g, param.index) == [update.index]
    result, = [v for v in g.vs if v['name']=='m' and v['raw_type']=='VariableDeclarator']
    ret, = [g.vs[e.target] for e in g.es.select(_source=dest.index, label_eq='own')
            if e['scope']=='function-return']
    assert _direct_sources(g, result.index) == sorted([call.index, child(g, ret, 'value').index])
    after = child(g, child(g, g.vs.select(label_eq='return')[-1], 'value'), 'right')
    assert _direct_sources(g, after.index) == [child(g, update, 'lhs').index]


@pytest.mark.parametrize('expr,want', [('i++',[33]), ('++b',[22])])
def test_R61Argument_skipped(tmp_path, expr, want):
    members = 'int pick(int a){return a;}long pick(long a){return a;}'
    assert _numeric_writes(tmp_path, members, '-(true?n:pick(' + expr + '))',
                           'long b=1;int i=0;', 'm>0 && i==0 && b==1') == want


@pytest.mark.parametrize('target', ['x','this.x'])
@pytest.mark.parametrize('expr', ['++{}','--{}','{}++','{}--'])
@pytest.mark.parametrize('body,expected', [
    ('@;', 'new'), ('if(c){@;}', 'both'), ('if(false){@;}', 'old'),
    ('int ignored=true?1:@;', 'old'), ('@;this.x=7;', 'last'),
    ('int before=this.x;int m=pick(@);', 'new'),
])
def test_R61Field(tmp_path, target, expr, body, expected):
    src = ('class Book {int x=3;int pick(int i){return i;}int read(boolean c){' +
           ('int x=4;' if target.startswith('this.') else '') +
           body.replace('@', expr.format(target)) + 'return this.x;}}')
    g = build(tmp_path, 'java', 'java', src)
    decl, = g.vs.select(raw_type_eq='FieldDeclaration')
    update, = g.vs.select(type_eq='aug_assign')
    write = child(g, update, 'lhs')
    read = child(g, g.vs.select(label_eq='return')[-1], 'value')
    assert _direct_sources(g, write.index) == ([] if expected=='old' else [decl.index])
    want = {'old':[decl.index], 'new':[write.index], 'both':[decl.index,write.index]}
    if expected == 'last':
        want['last'] = [child(g, g.vs.select(raw_type_eq='Assignment')[0], 'lhs').index]
    if 'before' in body:
        before, = g.vs.select(name_eq='before', raw_type_eq='VariableDeclarator')
        assert _direct_sources(g, child(g, before, 'value').index) == [decl.index]
    assert _direct_sources(g, read.index) == want[expected]
