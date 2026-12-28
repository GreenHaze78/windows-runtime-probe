"""Public isolated dummy worker + detached controller + independent guardian.
Guardian owns fresh protected runtime fixture, exact DACLs, profile and outer
Job. Controller owns inner Job, not the permission transaction. No model.
"""
import ctypes as C,sys,os,json,time,secrets,subprocess,threading
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent)) # exact hashed public fixture module directory
from guardian_query_pipe import API,Pipes,SIEX,PI,P,D,B,W,S,LIMIT,bind,ok
from public_profile_fixture import Fixture,rc
class CAP(C.Structure):
    _fields_=[('sid',P),('capabilities',P),('count',D),('reserved',D)]
def token_proof(a,process,sid):
    adv=C.WinDLL('advapi32',winmode=0x800,use_last_error=True);t=P()
    ok(bind(adv,'OpenProcessToken',B,P,D,C.POINTER(P))(process,8,C.byref(t)),'worker token')
    try:
        info=bind(adv,'GetTokenInformation',B,P,C.c_int,P,D,C.POINTER(D));flag=D();n=D()
        ok(info(t,29,C.byref(flag),4,C.byref(n)),'AppContainer flag')
        if flag.value!=1:raise RuntimeError('not AppContainer')
        def dyn(kind):
            size=D();info(t,kind,None,0,C.byref(size))
            if not 1<=size.value<=65536:raise RuntimeError('token extent')
            buf=C.create_string_buffer(size.value);ok(info(t,kind,buf,size.value,C.byref(size)),'token detail');return buf
        caps=dyn(30)
        if D.from_buffer(caps).value!=0:raise RuntimeError('nonzero capabilities')
        actual=dyn(31)
        ok(bind(adv,'EqualSid',B,P,P)(P.from_buffer(actual).value,sid),'exact worker profile SID')
        return True
    finally:ok(a.close(t),'close token')
def spawn_isolated(a,job,exe,sid,appfolder):
    k=a.k;attrs=None;inited=False;pi=PI()
    init=bind(k,'InitializeProcThreadAttributeList',B,P,D,D,C.POINTER(S));update=bind(k,'UpdateProcThreadAttribute',B,P,D,S,P,S,P,P)
    length=S();init(None,2,0,C.byref(length))
    if not 1<=length.value<=65536:raise RuntimeError('attribute extent')
    try:
        attrs=C.create_string_buffer(length.value);ok(init(attrs,2,0,C.byref(length)),'init attributes');inited=True
        cap=CAP(sid,None,0,0);policy=D(1)
        ok(update(attrs,0,0x00020009,C.byref(cap),C.sizeof(cap),None,None),'zero capability profile')
        ok(update(attrs,0,0x0002000e,C.byref(policy),C.sizeof(policy),None,None),'no children')
        si=SIEX();si.si.cb=C.sizeof(SIEX);si.attributes=C.cast(attrs,P)
        env={'SystemRoot':os.environ['SystemRoot'],'WINDIR':os.environ['SystemRoot'],'LOCALAPPDATA':str(appfolder.parent.parent.parent),'TEMP':str(appfolder/'Temp'),'TMP':str(appfolder/'Temp')}
        envbuf=C.create_unicode_buffer('\0'.join(k+'='+v for k,v in sorted(env.items(),key=lambda x:x[0].casefold()))+'\0\0')
        cmd=C.create_unicode_buffer(subprocess.list2cmdline([str(exe),'-I','-S','-B','-c','import time;time.sleep(90)']))
        ok(a.create(str(exe),cmd,None,None,False,0x00080000|4|0x400|0x08000000,envbuf,str(exe.parent),C.byref(si),C.byref(pi)),'create suspended AppContainer')
        try:
            ok(bind(k,'AssignProcessToJobObject',B,P,P)(job,pi.process),'assign exact inner job')
            if not a.contains(pi.process,job) or token_proof(a,pi.process,sid) is not True:raise PermissionError('actual inner membership/token differs')
            if bind(k,'ResumeThread',D,P)(pi.thread)==0xffffffff:raise OSError(C.get_last_error(),'resume worker')
            return pi
        except BaseException:a.reap(pi);raise
    finally:
        if inited:bind(k,'DeleteProcThreadAttributeList',None,P)(attrs)
def controller():
    a=API();get=bind(a.k,'GetStdHandle',P,D);kind=bind(a.k,'GetFileType',D,P)
    hs=[get(x&0xffffffff) for x in (-10,-11,-12)]
    if len(set(hs))!=3 or any(not h or kind(h)!=3 for h in hs):raise PermissionError('exact three inherited pipes')
    raw=sys.stdin.buffer.readline(4097)
    if not raw.endswith(b'\n') or len(raw)>4096:raise PermissionError('challenge extent')
    c=json.loads(raw)
    if set(c)!={'op','nonce','name','runtime','folder','query_handle'} or c['op']!='fixture' or len(c['nonce'])!=32 or not c['name'].startswith('PublicGuardFixture.'):raise PermissionError('challenge shape')
    h=c['query_handle']
    if type(h) is not int or h<=0 or h in hs:raise PermissionError('exact query-only outer job witness')
    try:
        if not a.contains(a.current,h):raise PermissionError('child not in exact outer job')
        l=LIMIT();ok(a.query(h,9,C.byref(l),C.sizeof(l),None),'query exact outer limits')
        if l.basic.flags!=0x2000|0x8|0x200 or l.basic.active_limit!=2 or l.jobmem!=7*1024**3:raise PermissionError('outer job limits differ')
    finally:ok(a.close(h),'close query-only outer handle before any worker startup')
    sys.stdout.write(json.dumps({'op':'controller-ready','nonce':c['nonce'],'query_closed':True})+'\n');sys.stdout.flush()
    r=sys.stdin.buffer.readline(4097)
    if not r.endswith(b'\n') or len(r)>4096 or json.loads(r)!={'op':'guardian-go','nonce':c['nonce']}:raise PermissionError('no exact guardian go')
    exe=Path(c['runtime'])/'pythonw.exe';folder=Path(c['folder'])
    if not exe.is_file() or folder.name.casefold()!='ac':raise PermissionError('exact fixture inputs')
    u=C.WinDLL('userenv',winmode=0x800,use_last_error=True);adv=C.WinDLL('advapi32',winmode=0x800,use_last_error=True);sid=P()
    rc(bind(u,'DeriveAppContainerSidFromAppContainerName',C.c_int32,W,C.POINTER(P))(c['name'],C.byref(sid)),'derive guardian-owned SID')
    job=None;pi=None
    try:
        job=a.job(1,False);pi=spawn_isolated(a,job,exe,sid,folder)
        if a.counts(job)!=1 or a.pids(job)!={pi.pid}:raise RuntimeError('inner census')
        sys.stdout.write(json.dumps({'op':'ready','nonce':c['nonce'],'worker':pi.pid})+'\n');sys.stdout.flush()
        time.sleep(90)
    finally:
        if pi:a.reap(pi)
        if job:ok(a.close(job),'close worker job')
        if sid and bind(adv,'FreeSid',P,P)(sid):raise RuntimeError('SID release')
def guardian(base,arch):
    a=API()
    if a.arch!=arch:raise PermissionError('unexpected native architecture')
    fixture=Fixture(a,Path(base),Path(sys.executable).parent);outer=None;pipes=None;pi=None;worker=None;zero=False
    try:
        fixture.prepare()
        outer=a.job(2,True)
        query=P()
        ok(bind(a.k,'DuplicateHandle',B,P,P,P,C.POINTER(P),D,B,D)(a.current,outer,a.current,C.byref(query),0x4,True,0),'duplicate JOB_OBJECT_QUERY only')
        pipes=Pipes(a.k,query.value)
        pi=a.spawn([str(Path(__file__).resolve()),'--controller'],outer,console_controller=True,pipes=pipes)
        nonce=secrets.token_hex(16);pipes.send(pipes.parent[0],(json.dumps({'op':'fixture','nonce':nonce,'name':fixture.name,'runtime':str(fixture.root),'folder':str(fixture.apppath),'query_handle':query.value})+'\n').encode())
        ready=[];readyfail=[]
        def read_ready():
            try:ready.append(pipes.read_line(pipes.parent[1]))
            except BaseException as e:readyfail.append(type(e).__name__)
        rt=threading.Thread(target=read_ready,daemon=True);rt.start();rt.join(10)
        if rt.is_alive() or readyfail or len(ready)!=1 or json.loads(ready[0])!={'op':'controller-ready','nonce':nonce,'query_closed':True}:raise PermissionError('exact query-close handshake unconfirmed')
        if a.counts(outer)!=1 or a.pids(outer)!={pi.pid} or not a.contains(pi.process,outer):raise PermissionError('guardian pre-worker exact job census')
        pipes.send(pipes.parent[0],(json.dumps({'op':'guardian-go','nonce':nonce})+'\n').encode());pipes.release(pipes.parent[0])
        result=[];failure=[]
        def read():
            try:result.append(pipes.read_line(pipes.parent[1]))
            except BaseException as e:failure.append(type(e).__name__)
        thread=threading.Thread(target=read,daemon=True);thread.start();thread.join(15)
        if thread.is_alive() or failure or len(result)!=1:
            # Bounded diagnostic only after controller exit; no indefinite pipe read.
            raise RuntimeError('bounded isolated worker startup response unavailable')
        r=json.loads(result[0])
        if set(r)!={'op','nonce','worker'} or r['op']!='ready' or r['nonce']!=nonce or type(r['worker']) is not int:raise RuntimeError('controller response mismatch')
        wid=r['worker']
        for _ in range(100):
            active=a.counts(outer);members=a.pids(outer)
            if active==2 and members=={pi.pid,wid}:break
            time.sleep(.05)
        if wid==pi.pid or active!=2 or members!={pi.pid,wid}:raise RuntimeError('outer exact membership differs')
        worker=ok(bind(a.k,'OpenProcess',P,D,B,D)(0x101000,False,wid),'actual worker handle')
        if not a.contains(worker,outer) or a.wait(worker,0)!=258 or token_proof(a,worker,fixture.sid) is not True:raise RuntimeError('exact worker token/job mismatch')
        path=C.create_unicode_buffer(32768);size=D(len(path));ok(bind(a.k,'QueryFullProcessImageNameW',B,P,D,W,C.POINTER(D))(worker,0,path,C.byref(size)),'worker image')
        if os.path.normcase(path.value)!=os.path.normcase(str(fixture.root/'pythonw.exe')):raise PermissionError('actual worker executable differs')
        print('PUBLIC_ACTUAL_ZERO_CAPABILITY_WORKER_IN_OUTER_JOB',flush=True)
        ok(a.kill(pi.process,73),'force controller termination')
        if a.wait(pi.process,10000)!=0:raise RuntimeError('controller death unconfirmed')
        a.reap(pi,already_terminated=True);pi=None
        innerkill=a.wait(worker,5000)==0
        if not innerkill:ok(a.term(outer,74),'stop exact outer job')
        if a.wait(worker,10000)!=0:raise RuntimeError('worker not reaped')
        ok(a.close(worker),'close observed worker');worker=None
        for _ in range(100):
            if a.counts(outer)==0 and not a.pids(outer):break
            time.sleep(.05)
        zero=a.counts(outer)==0 and not a.pids(outer)
        if not zero:raise RuntimeError('outer not zero')
        if not pipes.eof(pipes.parent[1]) or not pipes.eof(pipes.parent[2]):raise RuntimeError('pipe EOF/stderr mismatch')
        rows=len(fixture.granted);fixture.retire(zero)
        print(json.dumps({'result':'PASS_PUBLIC_QUERY_CLOSED_BEFORE_APPCONTAINER_START','query_only_handle_closed_before_go':True,'native_machine':hex(arch),'actual_appcontainer':True,'zero_capabilities':True,'owned_outer_members_before':2,'outer_zero':True,'inner_kill_on_close':innerkill,'exact_acl_objects_restored':rows,'owned_profile_deleted':fixture.deleted,'production_admitted':False},sort_keys=True),flush=True)
    finally:
        if outer:
            if a.counts(outer):ok(a.term(outer,75),'retire exact outer job')
            if pi:a.reap(pi,already_terminated=True)
            if worker:
                if a.wait(worker,10000)!=0:raise RuntimeError('worker still live')
                ok(a.close(worker),'close observed worker')
            for _ in range(100):
                if a.counts(outer)==0 and not a.pids(outer):break
                time.sleep(.05)
            zero=a.counts(outer)==0 and not a.pids(outer)
            ok(a.close(outer),'close outer')
        else:zero=True # no controller creation attempted
        if pipes:
            # Collect bounded stderr only when job zero and writers are dead.
            if zero:
                try:
                    line=pipes.read_line(pipes.parent[2])
                    print('PUBLIC_CONTROLLER_STDERR',line.decode('utf-8','replace')[:500],flush=True)
                except (OSError,ValueError):pass
            pipes.finish()
        if fixture.handles or fixture.owned:fixture.retire(zero)
if __name__=='__main__':
    if sys.argv[1]=='--controller':controller()
    else:guardian(sys.argv[1],int(sys.argv[2],16))
