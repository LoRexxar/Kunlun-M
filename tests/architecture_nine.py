import tempfile,os,sys,json,types
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
root=Path.cwd()
sys.path.insert(0,str(root))
base=root/'.cache/九项整改交付'
base.mkdir(parents=True,exist_ok=True)
d=Path(tempfile.mkdtemp(dir=base,prefix=Path(__file__).stem+'-')).resolve()
print(d.name,flush=True)
cfg=types.ModuleType('Kunlun_M.settings')
cfg.__file__=str(d/'Kunlun_M/settings_ci.py')
exec(compile((root/'Kunlun_M/settings_ci.py').read_bytes(),cfg.__file__,'exec'),vars(cfg))
cfg.DATABASES['default']['NAME']=str(d/'隔离验收.sqlite3')
cfg.RULES_PATH=str(root/'rules')
Path(cfg.PLUGIN_PATH).mkdir(parents=True,exist_ok=True)
Path(cfg.LOGS_PATH).mkdir(parents=True,exist_ok=True)
sys.modules['Kunlun_M.settings']=cfg
from django.conf import settings
settings.configure(**{k:v for k,v in vars(cfg).items() if k.isupper()})
import django
django.setup()
from django.core.management import call_command
from django.db import connection,transaction
assert connection.settings_dict['NAME']==str(d/'隔离验收.sqlite3')
from django.db.migrations.executor import MigrationExecutor
ex=MigrationExecutor(connection)

ex.migrate(ex.loader.graph.leaf_nodes())
from web.index.models import ScanTask, ScanResultTask, TaskResultStage, TaintChain,ResultAnalysis,ResultAiTriage,Project,save_ai_verdict,publish_task_results, check_update_or_new_scanresult as put
from web.task_results import task_rows
from web.result_occurrences import persist_results
from web.result_chains import ChainWriter
from Kunlun_M.const import VulnerabilityResult
evidence={}
def task(name,state=2,path=None):
    return ScanTask.objects.create(task_name=name,target_path=path or name,parameter_config='[]',options_json=json.dumps(dict(language='php')),is_finished=state)
def add(t,value='原始说明',active=True):
    return put(t.pk,'9000','php','chapter.php:7','图书名',value,False,is_active=active)
def fixture(t,value='文案'):
    row=VulnerabilityResult.from_match(('chapter.php',7,'图书名'),'9000','php')
    row.analysis=value
    row.chain=[]
    persist_results(t.pk,'demo',[row],ChainWriter(t.pk,None))
def state(t):
    t.refresh_from_db()
    return dict(state=t.is_finished,pending=TaskResultStage.objects.filter(task_id=t.pk,published=False).count(),results=ScanResultTask.objects.filter(scan_task_id=t.pk).count())
from web import ai_pipeline as ap,pattern_suggest as suggestion
from web.api import views_verify
from web.index.models import VerdictEvent,AiTriageQueue,save_inherited_ai_verdict,ScanSlot
from web.verdict_ledger import fold_status
from django.test import RequestFactory
from web.dashboard.controller.ai import _build_project_user_msg
from web.result_chains import chain_map
from contextlib import ExitStack
from unittest.mock import Mock
def verify(item,v,batch=False):
    request=RequestFactory().post('/?apitoken=local-test',data=json.dumps(dict(status=v,verified_by='模拟复核员')),content_type='application/json')
    request.user=SimpleNamespace(is_authenticated=True,username='模拟复核员')
    with patch('web.index.controller.API_TOKEN','local-test'):
        if batch:
            response=views_verify.TaskVerifyBatchApiView.as_view()(request,task_id=item.pk)
        else:
            response=views_verify.TaskResultVerifyApiView.as_view()(request,result_id=item.pk)
    return json.loads(response.content)
def status(r):
    r.refresh_from_db()
    return dict(current=r.verification_status,events=list(VerdictEvent.objects.filter(vul_id=r.pk).order_by('id').values_list('new_status',flat=True)),ledger=fold_status(r.pk))


def settle(t):
    t.is_finished=1
    t.save(update_fields=['is_finished'])
    t.refresh_from_db()
def book(title='普通标题',line=1,chain=False):
    row=VulnerabilityResult.from_match(('book.txt',line,'书名'),'9000','php')
    row.analysis=title
    row.chain=[('note','标题','book.txt',1)] if chain else []
    return row
def submit(t,*rows):
    persist_results(t.pk,'demo',list(rows),ChainWriter(t.pk,None))

from core import import_export as ie
from web.index import scan_dispatcher as sd
from django.utils import timezone
import io,contextlib
make_tmp=tempfile.mkdtemp
def local(**params):return make_tmp(dir=d,**params)
def output(t,key):
    folder=d/key
    folder.mkdir()
    return ie.export_project(t.project_id,output_dir=str(folder))
from web.index import models as m, task_lifecycle as life
from datetime import timedelta
from django.test.utils import CaptureQueriesContext
from contextlib import contextmanager
import tarfile
def pack(t,name):
    with patch.object(ie,'WORKSPACE_ROOT',str(d/'工作区')),contextlib.redirect_stderr(io.StringIO()):
        return output(t,name)
def req(**params):
    r=RequestFactory().get('/',params)
    r.user=SimpleNamespace(is_authenticated=True,is_staff=False,is_superuser=False,username='本机验收')
    return r
def writes(q):
    return [' '.join(s['sql'].split()[:2]) for s in q.captured_queries if s['sql'].lstrip().upper().startswith(('UPDATE','INSERT','DELETE','REPLACE'))]
@contextmanager
def isolated():
    with transaction.atomic():
        yield
        transaction.set_rollback(True)
def archive_data(archive):
    with tarfile.open(archive,'r:gz') as tar:
        return {member.name:json.load(tar.extractfile(member)) for member in tar if member.name.endswith('.json') and (member.name.startswith('db/') or member.name=='manifest.json')}
def obj(t):
    return dict(记录=t.pk,项目=t.project_id,可见=[x['id'] for x in task_rows(t)],审计冲突=m.audit_result_project_ownership(t.pk)['conflict'])
cases={'改属-仅项目': 'R01', '改属-同时状态': 'R02', '改属-同时名称': 'R03', '改属-已转为历史': 'R04', '改属-已停用': 'R05', '改属-已有暂存': 'R06', '改属-空草稿': 'R07', '批量中断后结算': 'R08', '批量中断后重试': 'R09', '已发布暂存不可变': 'R10', '独立写入器串行续写': 'R11', '无本次回执不得借关联认领历史': 'R12', '归档闭合-正常': 'R13', '归档闭合-旧任务改属': 'R14', '归档闭合-历史归属冲突': 'R15', '清单对照-False': 'R16', '清单对照-True': 'R17', '同秒命名冲突': 'R18', '停用-界面读取前复核': 'R19', '停用-界面读取后复核': 'R20', '停用-接口读取前复核': 'R21', '停用-接口读取后复核': 'R22', '槽位上限二变1': 'R23', '槽位上限二变2': 'R24', '组件来源-正常': 'R25', '组件来源-扩展变化': 'R26', '组件来源-新版未知': 'R27', '组件来源-无来源迟到': 'R28', '组件身份分隔符': 'R29', '界面停用双连接': 'R30', '接口停用双连接': 'R31', '双连接-顺序对照': 'R32', '双连接-写链前结算': 'R33', '外层回滚后原写入器重试': 'R34', '调度全流程-1': 'R35', '调度全流程-2': 'R36', '打包全流程-完整包': 'R37', '打包全流程-打包中断': 'R38'}
def check(key,vale,**extra):
    key=cases.get(key,key)
    assert key not in evidence,key
    evidence[key]={'通过':bool(vale and extra.get('触发',True)),**extra}
    print(key,evidence[key],flush=True)
    (d/'检查.json').write_text(json.dumps(evidence,ensure_ascii=False,default=str,indent=2),encoding='utf8')

def test_group_0():

    for kind in ('仅项目','同时状态','同时名称','已转为历史','已停用','已有暂存','空草稿'):
        with isolated():
            t=task('甲',4 if kind=='空草稿' else 2 if kind=='已有暂存' else 1)
            other=task('乙',1)
            if kind!='空草稿':
                r=add(t)
                if kind=='已转为历史':
                    nxt=task('甲',1)
                    ScanTask.objects.filter(pk=nxt.pk).update(created_at=timezone.now()+timedelta(hours=1))
                    assert add(nxt,'新版').pk==r.pk and len(task_rows(t))==1
                if kind=='已停用':ScanResultTask.objects.filter(pk=r.pk).update(is_active=False)
            before=obj(t)
            t.project_id=other.project_id
            fields=['project_id']+({'同时名称':['task_name'],'同时状态':['is_finished']}.get(kind,[]))
            t.save(update_fields=fields)
            t.refresh_from_db()
            if kind=='已有暂存':settle(t)
            after=obj(t)
            check('改属-'+kind,t.project_id==(other.project_id if kind=='空草稿' else before['项目']),保存字段=fields,原状态=before,现状态=after,正式行=list(ScanResultTask.objects.values_list('pk','scan_project_id','scan_task_id','is_active')),历史说明=list(ResultAnalysis.objects.values_list('result_id','task_id')))
    for retry in (False,True):
        with isolated():
            t=task('书店')
            writer=ChainWriter(t.pk,None)
            append=writer.append
            seen=[]
            def cut(num,chain):
                seen.append(num)
                if len(seen)==2:raise RuntimeError('第二项写入中断')
                append(num,chain)
            try:
                with patch.object(writer,'append',side_effect=cut):
                    persist_results(t.pk,'demo',[book('甲',1,True),book('乙',2,True)],writer)
            except RuntimeError as e:assert str(e)=='第二项写入中断'
            assert len(seen)==2
            left=list(TaskResultStage.objects.filter(task_id=t.pk).order_by('sequence').values_list('sequence','chain_json'))
            if retry:submit(t,book('甲',1,True),book('乙',2,True))
            settle(t)
            counts=[ScanResultTask.objects.count(),TaskResultStage.objects.filter(published=True).count(),ResultAnalysis.objects.count(),TaintChain.objects.count()]
            check('批量中断'+('后重试' if retry else '后结算'),not left and counts==([2,2,0,2] if retry else [0,0,0,0]),中断后暂存与节点数=[[n,len(json.loads(s))] for n,s in left],正式结果及已发布暂存及说明及关联数=counts)
    with isolated():
        t=task('书店')
        submit(t,book('甲',1,True))
        settle(t)
        stage=TaskResultStage.objects.get()
        before=stage.chain_json
        writer=ChainWriter(t.pk,None)
        writer.staged=True
        try:writer.append(stage.pk,[('note','新说明','book.txt',1)])
        except RuntimeError:pass
        stage.refresh_from_db()
        check('已发布暂存不可变',stage.chain_json==before,发布前=json.loads(before)[0]['node_name'],发布后=json.loads(stage.chain_json)[0]['node_name'],正式值=TaintChain.objects.get().node_name)
    with isolated():
        t=task('书店',1)
        r=add(t)
        x,y=ChainWriter(t.pk,lambda *x:''),ChainWriter(t.pk,lambda *x:'')
        for w,name in [(x,'甲'),(y,'乙'),(x,'丙')]:w.append(r.pk,[('note',name,'页',1)])
        rows=list(TaintChain.objects.order_by('id').values_list('chain_index','step_order','node_name'))
        check('独立写入器串行续写',len(set((x,y) for x,y,_ in rows))==3,三次写入=rows)
    with isolated():
        a=task('书店',1)
        b=task('书店',1)
        r=add(b)
        before=len(task_rows(a))
        writer=ChainWriter(a.pk,lambda *x:'')
        writer.append(r.pk,[('note','关联','页',1)])
        check('无本次回执不得借关联认领历史',before==len(task_rows(a)),原任务行数=before,写链后任务行数=len(task_rows(a)),写链后说明=[o['result_type'] for o in task_rows(a)])

test_group_0()

def test_group_1():

    from web.dashboard.interface.scanresult import ScanResultDelInterfaceView
    from web.api.views import TaskResultDetailDelApiView
    for viewname in ['界面','接口']:
        for crossed in [False,True]:
            with isolated():
                t=task('图书凭证',1)
                r=add(t)
                if not crossed:verify(r,'fp')
                original=ScanResultTask.save
                calls=[]
                def save(execute,sql,params,many,context):
                    if sql.upper().startswith("UPDATE") and ScanResultTask._meta.db_table in sql and crossed and not calls:
                        calls.append(1)
                        result=verify(r,'fp')
                        assert result['code']==200 and status(r)['current']=='fp'
                    return execute(sql,params,many,context)
                with connection.execute_wrapper(save):
                    if viewname=='界面':res=ScanResultDelInterfaceView.get(req(),r.pk)
                    else:
                        with patch('web.index.controller.API_TOKEN','local-test'):
                            res=TaskResultDetailDelApiView.get(req(apitoken='local-test'),r.pk)
                s=status(r)
                check('停用-'+viewname+('读取后复核' if crossed else '读取前复核'),not r.is_active and s['current']==s['ledger']=='fp',停用返回=json.loads(res.content).get('code'),活跃=r.is_active,已插入交错=bool(calls),当前及事件=s)
    for capacity in [1,2]:
        with isolated():
            a,b,c=[task('任务'+i,3) for i in '甲乙丙']
            assert life.claim_task(a.pk,max_concurrency=2).ok
            assert life.claim_task(b.pk,max_concurrency=2).ok
            assert life.cancel_task(a.pk,signal_pid=False).ok
            before=list(ScanSlot.objects.order_by('slot').values_list('slot','task_id'))
            reply=life.claim_task(c.pk,max_concurrency=capacity)
            running=ScanTask.objects.filter(is_finished=2).count()
            check('槽位上限二变'+str(capacity),running<=capacity and reply.ok==(capacity==2),原有槽位=before,申请后槽位=list(ScanSlot.objects.order_by('slot').values_list('slot','task_id')),返回=reply.outcome,运行任务=running)
    def declare(number,version,ext):
        item='执行'+str(number)
        t=task('书目',3)
        ScanTask.objects.filter(pk=t.pk).update(created_at=timezone.now()-timedelta(days=5-number))
        assert life.start_task(t.pk,execution_attempt=item).ok
        t.refresh_from_db()
        cur=m.set_active_execution_task(t.pk)
        m.set_execution_attempt(t.pk,item)
        try:
            assert m.update_and_new_project_vendor(t.project_id,'图书组件',version,'txt','书签',ext)
            assert life.settle_success(t.pk,item).ok
        finally:
            m.clear_execution_attempt(t.pk)
            m.reset_active_execution_task(cur)
        return t
    for variant in ('正常','扩展变化','新版未知','无来源迟到'):
        with isolated():
            a=declare(1,'1','初版')
            b=declare(2,'unknown' if variant=='新版未知' else '2','新版' if variant=='扩展变化' else '初版')
            if variant=='无来源迟到':m.update_and_new_project_vendor(a.project_id,'图书组件','0','txt','书签','手动')
            v=m.ProjectVendors.objects.get()
            src=m.TaskVendorSnapshot.objects.get(task_id=v.published_task_id)
            check('组件来源-'+variant,v.version==src.version and v.ext==src.ext,当前=[v.published_task_id,v.version,v.ext],所指快照=[src.task_id,src.version,src.ext],全部快照=list(m.TaskVendorSnapshot.objects.order_by('task_id').values_list('task_id','version','ext')))
    with isolated():
        t=task('组件身份',1)
        for name,language,src,version in [('书单','txt','清单,txt,封面','1'),('书单,txt,清单','txt','封面','2')]:
            m.update_and_new_project_vendor(t.project_id,name,version,language,src)
        rows=list(m.ProjectVendors.objects.values_list('name','language','source','version'))
        check('组件身份分隔符',len(rows)==2,实际=rows)

test_group_1()

def test_group_2():

    import hashlib
    from datetime import datetime
    def read_set(items):
        manifest=items['manifest.json']
        return dict(完整=manifest['complete'],范围异常=manifest['scope_issues'],任务=manifest['scan_ids'],说明归属=[r['task_id'] for r in items['db/analyses.json']],自动归属=[r['task_id'] for r in items['db/ai_triages.json']],函数归属=[[r['scan_task_id'],r['project_id']] for r in items['db/newevilfuncs.json']],节点数=manifest['taint_chain_rows'])
    for label in ['正常','旧任务改属','历史归属冲突']:
        with isolated():
            a=task('第一书店',1)
            p=a.project_id
            b=task('第一书店',1)
            c=task('第二书店',1)
            ScanTask.objects.filter(pk=a.pk).update(created_at=timezone.now()-timedelta(hours=4))
            r=add(a,'早期说明')
            m.NewEvilFunc.objects.create(scan_task_id=a.pk,func_name='读书',project_id=p,svid=9000)
            ResultAiTriage.objects.create(task_id=a.pk,result_id=r.pk,ai_verdict='fp',source_task_id=a.pk)
            assert add(b,'新版说明').pk==r.pk
            if label=='旧任务改属':
                a.project_id=c.project_id
                a.save(update_fields=['project_id'])
                a.refresh_from_db()
            if label=='历史归属冲突':
                ScanTask.objects.filter(pk=a.pk).update(project_id=c.project_id)
            with CaptureQueriesContext(connection) as queries:
                one=read_set(archive_data(pack(b,label+'主包')))
                two=read_set(archive_data(pack(c,label+'旁包')))
            def enclosed(info,pid):
                ids=set(info['任务'])
                return set(info['说明归属']+info['自动归属'])<=ids and all(tid in ids and pj in [0,pid] for tid,pj in info['函数归属'])
            check('归档闭合-'+label,enclosed(one,p) and enclosed(two,c.project_id) and not writes(queries),甲=one,乙=two,业务写=writes(queries))
    with isolated():
        t=task('材料一致性',1)
        add(t)
        folder=d/'工作区'/str(t.pk)
        folder.mkdir(parents=True,exist_ok=True)
        file=folder/'book.txt'
        real=ie._add_workspace
        for change in [False,True]:
            file.write_bytes(b'one')
            changed=[]
            def swap(tar,path,name,item):
                saved=real(tar,path,name,item)
                if change and Path(path).samefile(file) and not changed:
                    file.write_bytes(b'two')
                    changed.append(1)
                return saved
            with patch.object(ie,'_add_workspace',side_effect=swap):out=pack(t,'替换'+str(change))
            with tarfile.open(out,'r:gz') as tar:
                manifest=json.load(tar.extractfile('manifest.json'))
                rec=manifest['workspace_files'][0]
                content=tar.extractfile(f'workspace/{t.pk}/book.txt').read()
                ok=hashlib.sha256(content).hexdigest()==rec['sha256']
            check('清单对照-'+str(change),len(changed)==int(change) and ok and rec['size']==len(content),导出自报完整=manifest['complete'],长度相同=rec['size']==len(content),清单摘要匹配=ok,变化次数=len(changed))
    with isolated():
        t=task('同秒任务',1)
        add(t)
        class Clock(datetime):
            @classmethod
            def utcnow(cls):return cls(2026,12,23,10,0,0)
        # 为了不覆盖，将两个输出分别保存在不同目录。
        with patch.object(ie,'datetime',Clock):
            p1=pack(t,'同秒一')
            m.check_update_or_new_scanresult(t.pk,'9000','php','新页:2','第二条','补录')
            p2=pack(t,'同秒二')
        sizes2=[archive_data(p)['manifest.json']['result_count'] for p in [p1,p2]]
        check('同秒命名冲突',Path(p1).name!=Path(p2).name,目录隔离=True,文件名=[Path(p).name for p in (p1,p2)],结果数=sizes2)

test_group_2()

def test_group_3():

    from unittest.mock import patch,Mock
    for capacity in (1,2):
        with isolated():
            first,still,queued=[task(i,3) for i in ['第一册','第二册','第三册']]
            assert life.claim_task(first.id,max_concurrency=2).ok
            assert life.claim_task(still.id,max_concurrency=2).ok
            assert life.cancel_task(first.id,signal_pid=False).ok
            with patch.object(sd,'cleanup_packages'),patch.object(sd,'_reap_dead_processes'),patch.object(sd,'_check_target_too_large',return_value=None),patch.object(sd,'_build_scan_cmd',return_value=['合成空任务']),patch.object(sd.settings,'WEB_SCAN_MAX_CONCURRENCY',capacity,create=True),patch.object(sd.subprocess,'Popen',return_value=Mock(pid=123456789)) as start:
                count=sd.try_dispatch()
            n=ScanTask.objects.filter(is_finished=2).count()
            check('调度全流程-'+str(capacity),n<=capacity and count==int(capacity==2),上限=capacity,模拟启动次数=start.call_count,运行计数=n,槽位=list(ScanSlot.objects.order_by('slot').values_list('slot','task_id')))
    for fail in (False,True):
        with isolated():
            t=task('书籍',1)
            add(t)
            dest='打包中断' if fail else '完整包'
            old=ie._add_to_tar
            def hook(tar,data,name):
                if fail and name=='db/results.json':raise OSError('模拟写入失败')
                return old(tar,data,name)
            err=None
            try:
                with patch.object(ie,'_add_to_tar',side_effect=hook):pack(t,dest)
            except OSError as exc:err=str(exc)
            files=[p for p in (d/dest).glob('kunlun-export-*.tar.gz')]
            readable=False
            if files:
                try:readable=bool(archive_data(files[0])['manifest.json']['complete'])
                except (tarfile.ReadError,EOFError,KeyError):pass
            check('打包全流程-'+dest,len(files)==int(not fail) and bool(err)==fail,捕获错误=err,正式文件数=len(files),可读且标为完整=readable)

test_group_3()

def test_group_4():

    from web.api.views import TaskResultDetailDelApiView
    from django.db import connections
    from concurrent.futures import ThreadPoolExecutor

    # H01 反转字段次序并混入普通元数据，拒绝时应全量保持。
    with isolated():
        t=task('合订本',1)
        r=add(t)
        b=task('第二书库',1)
        old=[t.project_id,t.task_name]
        t.task_name='不要部分保存'
        t.project_id=b.project_id
        t.save(update_fields=['is_finished','task_name','project_id'])
        t.refresh_from_db()
        new=[t.project_id,t.task_name]
        ids=[i['id'] for i in task_rows(t)]
        check('H01',old==new and ids==[r.pk],触发=True,改前=old,改后=new,可见=ids)

    # H02 第三条准备上下文才失败。观测结算前数据，避免仅改掉某个调用点。
    with isolated():
        t=task('合成中断')
        seen=[]
        def context(file,line):
            seen.append(line)
            if len(seen)==3:raise RuntimeError('第三条读取中断')
            return '页'
        try:
            persist_results(t.pk,'demo',[book('书目'+str(i),i,True) for i in range(1,4)],ChainWriter(t.pk,context))
            raise AssertionError('未命中预定故障')
        except RuntimeError as e:
            assert str(e)=='第三条读取中断'
        rows=[len(json.loads(s.chain_json)) for s in TaskResultStage.objects.filter(task_id=t.pk)]
        check('H02',not rows,触发=len(seen)==3,中断后每条暂存节点数=rows)

    # H03 通过数据库写入边界插入另一个独立提交，避免依赖实例 save 方法。
    t=task('独立复核',1)
    r=add(t)
    seen=[]
    def review_other():
        db=connections['default']
        db.ensure_connection()
        try:
            assert db.connection is not parent_conn and db.get_autocommit()
            assert Path(db.settings_dict['NAME']).samefile(d/'隔离验收.sqlite3')
            return verify(ScanResultTask.objects.get(pk=r.pk),'tp')['code']
        finally:
            db.close()
    parent_conn=connection.connection
    def before_update(execute,sql,params,many,context):
        if not seen and sql.upper().startswith('UPDATE') and ScanResultTask._meta.db_table in sql:
            with ThreadPoolExecutor(max_workers=1) as pool:
                seen.append(pool.submit(review_other).result(timeout=20))
        return execute(sql,params,many,context)
    with connection.execute_wrapper(before_update),patch('web.index.controller.API_TOKEN','local-test'):
        res=TaskResultDetailDelApiView.get(req(apitoken='local-test'),r.pk)
    out=status(r)
    code=json.loads(res.content)['code']
    check('H03',not r.is_active and code==200 and out['current']==out['ledger']=='tp' and out['events']==['tp'],
          触发=seen==[200],复核提交=seen,停用=code,状态=out,活跃=r.is_active)

    # H04 多步写入且交替四次。
    with isolated():
        t=task('多步',1)
        r=add(t)
        x,y=[ChainWriter(t.pk,lambda *args:'') for i in range(2)]
        for w,name in zip([x,y,x,y],'甲乙丙丁'):
            w.append(r.pk,[('note',name+str(n),'页',1) for n in range(2)])
        steps=list(TaintChain.objects.filter(scan_task=t.pk,vul_result=r.pk).order_by('pk').values_list('chain_index','step_order','node_name'))
        check('H04',steps==[(i,n,name+str(n)) for i,name in enumerate('甲乙丙丁') for n in range(2)],触发=len(steps)==8,步号与内容=steps)

    # H05 宿主合法而自动判定引用包外来源任务。
    with isolated():
        t=task('甲一',1)
        b=task('乙一',1)
        r=add(t)
        ResultAiTriage.objects.create(task_id=t.pk,result_id=r.pk,ai_verdict='fp',source_task_id=b.pk,inherited=True)
        packet=archive_data(pack(t,'来源范围'))
        meta=packet['manifest.json']
        src=[v['source_task_id'] for v in packet['db/ai_triages.json']]
        check('H05',not meta['complete'] and bool(meta['scope_issues']) and b.pk not in src,触发=b.pk not in meta['scan_ids'],
              任务=meta['scan_ids'],来源=src,完整=meta['complete'],问题=meta['scope_issues'])

    # H06 打包已写完结果数据，写入后续成员时抛错。
    with isolated():
        t=task('后半包',1)
        add(t)
        saved=ie._add_to_tar
        entries=[]
        def after_member(tar,payload,name):
            saved(tar,payload,name)
            entries.append(name)
            if name=='db/verdict_events.json':
                raise OSError('末段写入异常')
        try:
            with patch.object(ie,'_add_to_tar',side_effect=after_member):
                pack(t,'末段中断')
            raise AssertionError('错误被吞掉')
        except OSError as e:
            assert str(e)=='末段写入异常'
        files=list((d/'末段中断').glob('kunlun-export-*.tar.gz'))
        check('H06',len(files)==0,触发='db/verdict_events.json' in entries,写过=entries,正式文件数=len(files))

    # H07 新版有版本号，但扩展字段变成空值。
    with isolated():
        for n in [1,2]:
            t=task('扩展清空',3)
            ScanTask.objects.filter(pk=t.pk).update(created_at=timezone.now()-timedelta(days=3-n))
            attempt='记录'+str(n)
            assert life.start_task(t.pk,execution_attempt=attempt).ok
            t.refresh_from_db()
            cur=m.set_active_execution_task(t.pk)
            m.set_execution_attempt(t.pk,attempt)
            try:
                assert m.update_and_new_project_vendor(t.project_id,'编目',str(n),'txt','页','早期' if n==1 else None)
                assert life.settle_success(t.pk,attempt).ok
            finally:
                m.clear_execution_attempt(t.pk)
                m.reset_active_execution_task(cur)
        snap=m.TaskVendorSnapshot.objects.get(task_id=t.pk)
        item=m.ProjectVendors.objects.get(project_id=t.project_id)
        fields=[item.published_task_id,item.version,item.ext]
        target=[snap.task_id,snap.version,snap.ext]
        check('H07',fields==target,触发=snap.version=='2' and snap.ext is None,当前=fields,快照=target)

    # H08 倒序写入后分别更新，两个身份都必须保留。
    with isolated():
        t=task('字段分界',1)
        a,b=('书单','清单,txt,封面'),('书单,txt,清单','封面')
        for (name,source),number in [(b,'2'),(a,'1'),(b,'3'),(a,'4')]:
            m.update_and_new_project_vendor(t.project_id,name,number,'txt',source)
        got=list(m.ProjectVendors.objects.filter(project_id=t.project_id).values_list('name','source','version'))
        check('H08',sorted(got)==sorted([(*a,'4'),(*b,'3')]),触发=True,结果=got)

    # H09 上限从三变二，零号空闲，既有两个有效认领不得被挤掉。
    with isolated():
        ts=[task('容量'+str(i),3) for i in range(4)]
        for item in ts[:3]:assert life.claim_task(item.pk,max_concurrency=3).ok
        assert life.cancel_task(ts[0].pk,signal_pid=False).ok
        def slots():return list(ScanSlot.objects.exclude(task_id=None).order_by('slot').values_list('slot','task_id'))
        before=slots()
        res=life.claim_task(ts[3].pk,max_concurrency=2)
        ts[3].refresh_from_db()
        after=slots()
        check('H09',not res.ok and before==after and ts[3].is_finished==3,触发=before==[(1,ts[1].pk),(2,ts[2].pk)],原槽位=before,后槽位=after,申请结果=res.outcome)

test_group_4()

def test_group_5():

    from concurrent.futures import ThreadPoolExecutor
    from web.dashboard.interface.scanresult import ScanResultDelInterfaceView
    from web.api.views import TaskResultDetailDelApiView
    from django.db import connections
    assert connection.get_autocommit()
    def other(call):
        base=connection.connection
        def wrapper():
            db=connections['default']
            db.ensure_connection()
            assert db.connection is not base and db.get_autocommit()
            assert Path(db.settings_dict['NAME']).samefile(d/'隔离验收.sqlite3')
            try:return call()
            finally:db.close()
        with ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(wrapper).result(timeout=20)
    for kind in ['界面','接口']:
        t=task('判定并发'+kind,1)
        r=add(t)
        original=ScanResultTask.save
        results=[]
        def interleave(execute,sql,params,many,context):
            if sql.upper().startswith("UPDATE") and ScanResultTask._meta.db_table in sql and not results:
                results.append(other(lambda:verify(ScanResultTask.objects.get(pk=r.pk),'fp')['code']))
                assert status(r)['current']=='fp'
            return execute(sql,params,many,context)
        with connection.execute_wrapper(interleave):
            if kind=='界面':resp=ScanResultDelInterfaceView.get(req(),r.pk)
            else:
                with patch('web.index.controller.API_TOKEN','local-test'):
                    resp=TaskResultDetailDelApiView.get(req(apitoken='local-test'),r.pk)
        current=status(r)
        check(kind+'停用双连接',current['current']==current['ledger']=='fp',独立复核返回=results,停用返回=json.loads(resp.content)['code'],当前及事件=current,活跃=r.is_active)
    for mode in ['顺序对照','写链前结算']:
        t=task('关联'+mode)
        w=ChainWriter(t.pk,None)
        append=w.append
        def complete():
            z=ScanTask.objects.get(pk=t.pk)
            settle(z)
            return z.is_finished
        def step(num,chain):
            if mode=='写链前结算':
                assert other(complete)==2
            append(num,chain)
        with patch.object(w,'append',side_effect=step):
            persist_results(t.pk,'demo',[book('甲',1,True)],w)
        assert other(complete)==1
        t.refresh_from_db()
        stage=TaskResultStage.objects.get(task_id=t.pk)
        n=TaintChain.objects.filter(scan_task=t.pk).count()
        check('双连接-'+mode,n==1 and stage.published and len(task_rows(t))==1,任务状态=t.is_finished,暂存已发布=stage.published,暂存节点=len(json.loads(stage.chain_json)),正式节点=n,可见结果=len(task_rows(t)))
    t=task('回滚后重试',1)
    r=add(t)
    w=ChainWriter(t.pk,lambda *x:'')
    try:
        with transaction.atomic():
            w.append(r.pk,[('note','准备','页',1)])
            raise RuntimeError('应用侧中止')
    except RuntimeError:pass
    w.append(r.pk,[('note','重试','页',1)])
    indexes=list(TaintChain.objects.filter(scan_task=t.pk).values_list('chain_index',flat=True))
    check('外层回滚后原写入器重试',indexes==[0],实际组号=indexes)

test_group_5()

failed=[k for k,v in evidence.items() if not v['通过']]
print('检查',len(evidence),'未通过',failed)
assert len(evidence)==47 and not failed
