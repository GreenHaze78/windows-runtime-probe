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
def spawn_isolated(a,job,exe,sid,appfolder,seconds):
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
        cmd=C.create_unicode_buffer(subprocess.list2cmdline([str(exe),'-I','-S','-B','-c','import time;time.sleep('+str(seconds)+')']))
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
    if len(set(hs))!=3 or any(not h or kind(h)!=3 for h in hs):raise PermissionError('exact three pipes')
    def read():
        raw=sys.stdin.buffer.readline(4097)
        if not raw.endswith(b'\n') or len(raw)>4096:raise PermissionError('bounded configuration')
        return json.loads(raw)
    def send(v):sys.stdout.write(json.dumps(v)+'\n');sys.stdout.flush()
    c=read();name=c.get('name');nonce=c.get('nonce');h=c.get('query_handle')
    if set(c)!={'op','nonce','query_handle','first','second'} or c['op']!='fixture' or len(nonce)!=32 or type(h) is not int or h in hs:raise PermissionError('scope')
    try:
        if not a.contains(a.current,h):raise PermissionError('controller outside outer job')
        q=LIMIT();ok(a.query(h,9,C.byref(q),C.sizeof(q),None),'exact outer limits')
        if q.basic.flags!=0x2208 or q.basic.active_limit!=2 or q.jobmem!=7*1024**3:raise PermissionError('outer limits')
    finally:ok(a.close(h),'close query witness before GO')
    send({'op':'controller-ready','nonce':nonce,'query_closed':True})
    if read()!={'op':'guardian-go','nonce':nonce,'lane':1}:raise PermissionError('first GO absent')
    u=C.WinDLL('userenv',winmode=0x800,use_last_error=True);adv=C.WinDLL('advapi32',winmode=0x800,use_last_error=True)
    for lane in (1,2):
        row=c['first' if lane==1 else 'second']
        if set(row)!={'name','runtime','folder'} or not row['name'].startswith('PublicGuardFixture.'):raise PermissionError('exact public lane')
        sid=P();rc(bind(u,'DeriveAppContainerSidFromAppContainerName',C.c_int32,W,C.POINTER(P))(row['name'],C.byref(sid)),'derive guardian SID')
        job=None;pi=None
        try:
            job=a.job(1,False);pi=spawn_isolated(a,job,Path(row['runtime'])/'pythonw.exe',sid,Path(row['folder']),10 if lane==1 else 90)
            if a.counts(job)!=1 or a.pids(job)!={pi.pid}:raise RuntimeError('inner exact census')
            send({'op':'worker-ready','nonce':nonce,'lane':lane,'worker':pi.pid})
            if lane==1:
                if a.wait(pi.process,20000)!=0:raise RuntimeError('first worker timed out')
                code=D();ok(bind(a.k,'GetExitCodeProcess',B,P,C.POINTER(D))(pi.process,C.byref(code)),'first exit')
                if code.value!=0:raise RuntimeError('first worker nonzero')
                a.reap(pi,already_terminated=True);pi=None
                for _ in range(100):
                    if a.counts(job)==0 and not a.pids(job):break
                    time.sleep(.05)
                if a.counts(job)!=0 or a.pids(job):raise RuntimeError('first inner job not zero')
                ok(a.close(job),'close first inner job');job=None
                send({'op':'first-retired','nonce':nonce,'inner_zero':True,'exit':0})
                if read()!={'op':'guardian-go','nonce':nonce,'lane':2}:raise PermissionError('second GO absent')
            else:time.sleep(90)
        finally:
            if pi:a.reap(pi)
            if job:ok(a.close(job),'close inner job')
            if sid and bind(adv,'FreeSid',P,P)(sid):raise RuntimeError('SID release')
def guardian(base,arch):
    a=API()
    if a.arch!=arch:raise PermissionError('native architecture')
    fixtures=[Fixture(a,Path(str(base)+('-first' if i==0 else '-second')),Path(sys.executable).parent) for i in (0,1)]
    outer=None;pipes=None;pi=None;worker=None;zero=False
    try:
        for fixture in fixtures:fixture.prepare()
        outer=a.job(2,True);query=P()
        ok(bind(a.k,'DuplicateHandle',B,P,P,P,C.POINTER(P),D,B,D)(a.current,outer,a.current,C.byref(query),0x4,True,0),'query witness only')
        pipes=Pipes(a.k,query.value);pi=a.spawn([str(Path(__file__).resolve()),'--controller'],outer,console_controller=True,pipes=pipes)
        nonce=secrets.token_hex(16)
        def send(v):pipes.send(pipes.parent[0],(json.dumps(v)+'\n').encode())
        def receive():
            result=[];failure=[]
            def r():
                try:result.append(pipes.read_line(pipes.parent[1]))
                except BaseException as e:failure.append(type(e).__name__)
            t=threading.Thread(target=r,daemon=True);t.start();t.join(25)
            if t.is_alive() or failure or len(result)!=1:raise RuntimeError('bounded controller response missing')
            return json.loads(result[0])
        def row(f):return {'name':f.name,'runtime':str(f.root),'folder':str(f.apppath)}
        send({'op':'fixture','nonce':nonce,'query_handle':query.value,'first':row(fixtures[0]),'second':row(fixtures[1])})
        if receive()!={'op':'controller-ready','nonce':nonce,'query_closed':True}:raise PermissionError('query closure absent')
        if a.counts(outer)!=1 or a.pids(outer)!={pi.pid}:raise PermissionError('pre-first outer job')
        for lane,fixture in enumerate(fixtures,1):
            send({'op':'guardian-go','nonce':nonce,'lane':lane})
            ready=receive()
            if set(ready)!={'op','nonce','lane','worker'} or ready['op']!='worker-ready' or ready['nonce']!=nonce or ready['lane']!=lane or type(ready['worker']) is not int:raise RuntimeError('worker frame')
            wid=ready['worker']
            if a.counts(outer)!=2 or a.pids(outer)!={pi.pid,wid}:raise RuntimeError('exact two member job')
            worker=ok(bind(a.k,'OpenProcess',P,D,B,D)(0x101000,False,wid),'actual worker observation')
            if not a.contains(worker,outer) or token_proof(a,worker,fixture.sid) is not True:raise RuntimeError('actual exact worker SID/token')
            print('PUBLIC_SERIAL_ZERO_CAPABILITY_WORKER',lane,flush=True)
            if lane==1:
                if receive()!={'op':'first-retired','nonce':nonce,'inner_zero':True,'exit':0}:raise RuntimeError('first retirement report')
                if a.wait(worker,10000)!=0:raise RuntimeError('first worker live')
                ok(a.close(worker),'close first observed worker');worker=None
                for _ in range(100):
                    if a.counts(outer)==1 and a.pids(outer)=={pi.pid}:break
                    time.sleep(.05)
                if a.counts(outer)!=1 or a.pids(outer)!={pi.pid}:raise RuntimeError('first lane retirement not independently proven')
                print('PUBLIC_SERIAL_OUTER_ONE_BETWEEN_LANES',flush=True)
        pipes.release(pipes.parent[0]);ok(a.kill(pi.process,73),'force controller end')
        if a.wait(pi.process,10000)!=0:raise RuntimeError('controller still live')
        a.reap(pi,already_terminated=True);pi=None
        innerkill=a.wait(worker,5000)==0
        if not innerkill:ok(a.term(outer,74),'stop exact outer job')
        if a.wait(worker,10000)!=0:raise RuntimeError('second worker still live')
        ok(a.close(worker),'close second observed worker');worker=None
        for _ in range(100):
            if a.counts(outer)==0 and not a.pids(outer):break
            time.sleep(.05)
        zero=a.counts(outer)==0 and not a.pids(outer)
        if not zero:raise RuntimeError('outer job not empty')
        if not pipes.eof(pipes.parent[1]) or not pipes.eof(pipes.parent[2]):raise RuntimeError('pipe EOF/stderr mismatch')
        restored=[]
        for fixture in reversed(fixtures):
            restored.append(len(fixture.granted));fixture.retire(zero)
        print(json.dumps({'result':'PASS_PUBLIC_TWO_SERIAL_APPCONTAINER_LANES_GUARDIAN','native_machine':hex(arch),'first_worker_exit':0,'outer_active_between_lanes':1,'second_controller_forced_exit':True,'inner_kill_on_close':innerkill,'outer_active_after':0,'exact_acl_objects_restored':sum(restored),'owned_profiles_deleted':all(f.deleted for f in fixtures),'actual_zero_capability_lanes':2,'production_admitted':False},sort_keys=True),flush=True)
    finally:
        if outer:
            if a.counts(outer):ok(a.term(outer,75),'retire outer job')
            if pi:a.reap(pi,already_terminated=True)
            if worker:
                if a.wait(worker,10000)!=0:raise RuntimeError('worker live')
                ok(a.close(worker),'close observation')
            for _ in range(100):
                if a.counts(outer)==0 and not a.pids(outer):break
                time.sleep(.05)
            zero=a.counts(outer)==0 and not a.pids(outer);ok(a.close(outer),'close outer')
        else:zero=True
        if pipes:pipes.finish()
        for f in reversed(fixtures):
            if f.handles or f.owned:f.retire(zero)
if __name__=='__main__':
    if sys.argv[1]=='--controller':controller()
    else:guardian(sys.argv[1],int(sys.argv[2],16))
