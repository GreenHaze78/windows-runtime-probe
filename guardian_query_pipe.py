"""Public synthetic nested job ownership fixture; no app, profile, ACL, or AI.
The outer guardian retains the job handle, while its controller owns an inner
job and one inert worker. No breakaway permitted. Controller is killed only
after the outer guardian independently sees both members. Only fixture
processes are affected. Tests nested Job semantics, not AppContainer inference.
"""
import ctypes as C,os,sys,time,json,subprocess,threading,secrets
from pathlib import Path
P=C.c_void_p;D=C.c_uint32;B=C.c_int32;W=C.c_wchar_p;S=C.c_size_t
class BASIC(C.Structure):
    _fields_=[('process_time',C.c_int64),('job_time',C.c_int64),('flags',D),('min_ws',S),('max_ws',S),('active_limit',D),('affinity',S),('priority',D),('scheduling',D)]
class LIMIT(C.Structure):
    _fields_=[('basic',BASIC),('io',C.c_uint64*6),('processmem',S),('jobmem',S),('peakprocessmem',S),('peakjobmem',S)]
class ACCOUNTING(C.Structure):
    _fields_=[('times',C.c_int64*4),('faults',D),('total',D),('active',D),('terminated',D)]
class SI(C.Structure):
    _fields_=[('cb',D),('reserved',W),('desktop',W),('title',W),*[(n,D) for n in ('x','y','xsize','ysize','xcount','ycount','fill','flags')],('show',C.c_ushort),('reserved2len',C.c_ushort),('reserved2',P),('stdin',P),('stdout',P),('stderr',P)]
class SA(C.Structure):
    _fields_=[('length',D),('descriptor',P),('inherit',B)]
class SIEX(C.Structure):
    _fields_=[('si',SI),('attributes',P)]
class PI(C.Structure):
    _fields_=[('process',P),('thread',P),('pid',D),('tid',D)]
class LIST(C.Structure):
    _fields_=[('assigned',D),('listed',D),('pids',S*8)]
def bind(lib,n,ret,*args):
    f=getattr(lib,n);f.restype=ret;f.argtypes=args;return f
def ok(v,label):
    if not v:raise OSError(C.get_last_error(),label)
    return v
class Pipes:
    def __init__(self,k,query_handle=None):
        self.extra=query_handle
        self.k=k;self.close=bind(k,'CloseHandle',B,P);self.live=set();self.child=[];self.parent=[];self.initialized=False
        try:
            sec=SA(C.sizeof(SA),None,True)
            create=bind(k,'CreatePipe',B,C.POINTER(P),C.POINTER(P),C.POINTER(SA),D)
            setinfo=bind(k,'SetHandleInformation',B,P,D,D);getinfo=bind(k,'GetHandleInformation',B,P,C.POINTER(D))
            for reads in (False,True,True):
                r=P();w=P();ok(create(C.byref(r),C.byref(w),C.byref(sec),0),'pipe')
                self.live.update((r.value,w.value));parent,child=(r.value,w.value) if reads else (w.value,r.value)
                ok(setinfo(parent,1,0),'parent no inherit')
                for h,inherit in ((parent,False),(child,True)):
                    flags=D();ok(getinfo(h,C.byref(flags)),'handle flags')
                    if bool(flags.value&1)!=inherit or bind(k,'GetFileType',D,P)(h)!=3:raise ValueError('pipe handle type/inheritance')
                self.parent.append(parent);self.child.append(child)
            if len(self.live)!=6:raise ValueError('distinct handles')
            init=bind(k,'InitializeProcThreadAttributeList',B,P,D,D,C.POINTER(S))
            update=bind(k,'UpdateProcThreadAttribute',B,P,D,S,P,S,P,P)
            n=S();init(None,1,0,C.byref(n))
            if not 1<=n.value<=65536:raise ValueError('attribute size')
            self.attrs=C.create_string_buffer(n.value);ok(init(self.attrs,1,0,C.byref(n)),'attribute list');self.initialized=True
            if self.extra is not None:
                flags=D();ok(getinfo(self.extra,C.byref(flags)),'query witness flags')
                if not flags.value&1 or self.extra in self.live:raise PermissionError('exact distinct inheritable query witness')
                self.live.add(self.extra)
            handles=[*self.child,*([self.extra] if self.extra is not None else [])]
            self.handles=(P*len(handles))(*handles)
            ok(update(self.attrs,0,0x00020002,self.handles,C.sizeof(self.handles),None,None),'exact child pipes and optional query witness')
            self.si=SIEX();self.si.si.cb=C.sizeof(SIEX);self.si.si.flags=0x100
            self.si.si.stdin,self.si.si.stdout,self.si.si.stderr=self.child;self.si.attributes=C.cast(self.attrs,P)
        except BaseException:self.finish();raise
    def release(self,h):
        if h in self.live:ok(self.close(h),'close exact pipe');self.live.remove(h)
    def after_create(self):
        for h in self.child:self.release(h)
        if self.extra is not None:self.release(self.extra)
        if self.initialized:bind(self.k,'DeleteProcThreadAttributeList',None,P)(self.attrs);self.initialized=False
    def finish(self):
        self.after_create()
        for h in tuple(self.live):self.release(h)
    def send(self,h,data):
        if not 1<=len(data)<=4096:raise ValueError('pipe message bound')
        at=0
        while at<len(data):
            n=D();ok(bind(self.k,'WriteFile',B,P,P,D,C.POINTER(D),P)(h,C.create_string_buffer(data[at:]),len(data)-at,C.byref(n),None),'pipe write')
            if not 0<n.value<=len(data)-at:raise ValueError('pipe write length')
            at+=n.value
    def read_line(self,h):
        data=bytearray()
        while len(data)<4096:
            n=D();buf=C.create_string_buffer(1)
            if not bind(self.k,'ReadFile',B,P,P,D,C.POINTER(D),P)(h,buf,1,C.byref(n),None):
                if C.get_last_error()==109:break
                raise OSError(C.get_last_error(),'pipe read')
            if n.value!=1:break
            data.extend(buf.raw[:1])
            if data.endswith(b'\n'):return bytes(data)
        raise ValueError('torn or oversized frame')
    def eof(self,h):
        n=D();b=C.create_string_buffer(1)
        res=bind(self.k,'ReadFile',B,P,P,D,C.POINTER(D),P)(h,b,1,C.byref(n),None)
        return (not res and C.get_last_error()==109) or (res and n.value==0)
class API:
    def __init__(self):
        if sys.platform!='win32' or C.sizeof(P)!=8:raise PermissionError('Native Windows only')
        self.k=C.WinDLL('kernel32',winmode=0x800,use_last_error=True);k=self.k
        self.current=bind(k,'GetCurrentProcess',P)()
        p=C.c_ushort();n=C.c_ushort()
        ok(bind(k,'IsWow64Process2',B,P,C.POINTER(C.c_ushort),C.POINTER(C.c_ushort))(self.current,C.byref(p),C.byref(n)),'native architecture')
        if p.value or n.value not in (0x8664,0xaa64):raise PermissionError('Native x64/ARM64 required')
        self.arch=n.value
        self.child_image=str(Path(sys.executable).with_name('pythonw.exe'))
        if not Path(self.child_image).is_file():raise PermissionError('Exact staged GUI-subsystem interpreter absent')
        self.close=bind(k,'CloseHandle',B,P);self.wait=bind(k,'WaitForSingleObject',D,P,D)
        self.query=bind(k,'QueryInformationJobObject',B,P,C.c_int,P,D,P)
        self.term=bind(k,'TerminateJobObject',B,P,D)
        self.kill=bind(k,'TerminateProcess',B,P,D)
        self.member=bind(k,'IsProcessInJob',B,P,P,C.POINTER(B))
        self.create=bind(k,'CreateProcessW',B,W,W,P,P,B,D,P,W,P,C.POINTER(PI))
    def job(self,limit,aggregate):
        h=ok(bind(self.k,'CreateJobObjectW',P,P,W)(None,None),'create job')
        try:
            l=LIMIT();l.basic.flags=0x2000|0x8|(0x200 if aggregate else 0x100);l.basic.active_limit=limit
            if aggregate:l.jobmem=7*1024**3
            else:l.processmem=6*1024**3
            ok(bind(self.k,'SetInformationJobObject',B,P,C.c_int,P,D)(h,9,C.byref(l),C.sizeof(l)),'set job')
            got=LIMIT();ok(self.query(h,9,C.byref(got),C.sizeof(got),None),'job limit readback')
            if got.basic.flags!=l.basic.flags or got.basic.active_limit!=limit or (got.jobmem if aggregate else got.processmem)!=(l.jobmem if aggregate else l.processmem):raise RuntimeError('job limit mismatch')
            return h
        except BaseException:ok(self.close(h),'close failed job');raise
    def contains(self,process,job):
        yes=B();ok(self.member(process,job,C.byref(yes)),'job membership');return yes.value==1
    def counts(self,job):
        a=ACCOUNTING();ok(self.query(job,1,C.byref(a),C.sizeof(a),None),'accounting');return a.active
    def pids(self,job):
        x=LIST();ok(self.query(job,3,C.byref(x),C.sizeof(x),None),'process list')
        if x.assigned!=x.listed or x.listed>8:raise RuntimeError('bounded exact job list mismatch')
        return {int(x.pids[i]) for i in range(x.listed)}
    def spawn(self,args,job,*,console_controller=False,pipes=None):
        si=SI();si.cb=C.sizeof(si);pi=PI()
        image=str(Path(sys.executable).with_name('python.exe')) if console_controller else self.child_image
        flags=0x4|(0x8 if console_controller else 0x08000000)
        command=C.create_unicode_buffer(subprocess.list2cmdline([image,'-I','-S','-B',*args]))
        if pipes is not None:flags|=0x00080000
        ok(self.create(image,command,None,None,pipes is not None,flags,None,None,C.byref(pipes.si if pipes is not None else si),C.byref(pi)),'suspended exact child')
        if pipes is not None:pipes.after_create()
        try:
            ok(bind(self.k,'AssignProcessToJobObject',B,P,P)(job,pi.process),'assign suspended child')
            if not self.contains(pi.process,job):raise RuntimeError('job membership mismatch')
            if bind(self.k,'ResumeThread',D,P)(pi.thread)==0xffffffff:raise OSError(C.get_last_error(),'resume')
            return pi
        except BaseException:
            if self.wait(pi.process,0)==258:ok(self.kill(pi.process,96),'terminate failed child')
            if self.wait(pi.process,10000)!=0:raise RuntimeError('failed child not retired')
            ok(self.close(pi.thread),'close thread');ok(self.close(pi.process),'close process');raise
    def reap(self,pi,already_terminated=False):
        if not already_terminated and self.wait(pi.process,0)==258:ok(self.kill(pi.process,97),'stop exact owned process')
        if self.wait(pi.process,10000)!=0:raise RuntimeError('process not reaped')
        ok(self.close(pi.thread),'close thread');ok(self.close(pi.process),'close process')
def controller():
    a=API();job=a.job(1,False);pi=None
    k=a.k;get=bind(k,'GetStdHandle',P,D);kind=bind(k,'GetFileType',D,P)
    hs=[get(x&0xffffffff) for x in (-10,-11,-12)]
    if len(set(hs))!=3 or any(not h or kind(h)!=3 for h in hs):raise ValueError('exact three inherited pipes')
    raw=sys.stdin.buffer.readline(4097)
    if not raw.endswith(b'\n') or len(raw)>4096:raise ValueError('challenge extent')
    challenge=json.loads(raw)
    if set(challenge)!={'op','nonce'} or challenge['op']!='fixture' or len(challenge['nonce'])!=32:raise ValueError('challenge shape')
    try:
        pi=a.spawn(['-c','import time;time.sleep(90)'],job)
        # Independently witness inner membership before publishing a narrow
        # non-authoritative readiness hint. Outer guardian verifies actual job list.
        if a.counts(job)!=1 or a.pids(job)!={pi.pid}:raise RuntimeError('inner job census')
        sys.stdout.write(json.dumps({'op':'ready','nonce':challenge['nonce'],'worker':pi.pid})+'\n');sys.stdout.flush()
        time.sleep(90)
    finally:
        if pi:a.reap(pi)
        ok(a.close(job),'close inner job')
def guardian(base,arch):
    a=API()
    if a.arch!=arch:raise PermissionError('Unexpected runner architecture')
    base=Path(base);base.mkdir(exist_ok=False);pipes=Pipes(a.k)
    outer=a.job(2,True);pi=None;worker=None
    try:
        pi=a.spawn([str(Path(__file__).resolve()),'--controller'],outer,console_controller=True,pipes=pipes)
        nonce=secrets.token_hex(16);pipes.send(pipes.parent[0],(json.dumps({'op':'fixture','nonce':nonce})+'\n').encode());pipes.release(pipes.parent[0])
        received=[];fail=[]
        def drain():
            try:received.append(pipes.read_line(pipes.parent[1]))
            except BaseException as exc:fail.append(type(exc).__name__)
        t=threading.Thread(target=drain,daemon=True);t.start();t.join(10)
        if t.is_alive() or fail or len(received)!=1:raise RuntimeError('bounded controller response missing')
        response=json.loads(received[0])
        if set(response)!={'op','nonce','worker'} or response['op']!='ready' or response['nonce']!=nonce or type(response['worker']) is not int:raise RuntimeError('controller nonce mismatch')
        wid=response['worker']
        for _ in range(100):
            active=a.counts(outer);members=a.pids(outer)
            if active==2 and members=={pi.pid,wid}:break
            time.sleep(.05)
        print('PUBLIC_NESTED_CENSUS',active,len(members),pi.pid in members,wid in members,flush=True)
        unexplained=[]
        for pid in sorted(members-{pi.pid,wid}):
            h=bind(a.k,'OpenProcess',P,D,B,D)(0x101000,False,pid)
            if not h:
                unexplained.append({'query_error':C.get_last_error()});continue
            try:
                b=C.create_unicode_buffer(32768);z=D(len(b))
                success=bind(a.k,'QueryFullProcessImageNameW',B,P,D,W,C.POINTER(D))(h,0,b,C.byref(z))
                unexplained.append({'image_basename':Path(b.value).name if success else None,'alive':a.wait(h,0)==258,'actual_outer_membership':a.contains(h,outer),'query_error':0 if success else C.get_last_error()})
            finally:ok(a.close(h),'close diagnostic observation')
        print('PUBLIC_UNEXPLAINED_NESTED_MEMBERS',json.dumps(unexplained,sort_keys=True),flush=True)
        if wid==pi.pid or active!=2 or members!={pi.pid,wid}:raise RuntimeError('independent outer job does not include exact inner worker')
        worker=ok(bind(a.k,'OpenProcess',P,D,B,D)(0x101000,False,wid),'observe actual worker')
        if not a.contains(worker,outer) or a.wait(worker,0)!=258:raise RuntimeError('worker not live/outer job member')
        # Verify the executable identity returned by the kernel. Do not trust a PID alone.
        buf=C.create_unicode_buffer(32768);size=D(len(buf))
        ok(bind(a.k,'QueryFullProcessImageNameW',B,P,D,W,C.POINTER(D))(worker,0,buf,C.byref(size)),'worker image path')
        if os.path.normcase(os.path.normpath(buf.value))!=os.path.normcase(os.path.normpath(a.child_image)):raise RuntimeError('worker image mismatch')
        ok(a.kill(pi.process,73),'terminate controller')
        if a.wait(pi.process,10000)!=0:raise RuntimeError('controller did not retire')
        a.reap(pi,already_terminated=True);pi=None
        # Closing controller's inner-job handle should retire its worker.
        # Regardless, guardian can stop entire independently held outer job.
        inner_kill=a.wait(worker,5000)==0
        if not inner_kill:ok(a.term(outer,74),'guardian terminates outer job')
        if a.wait(worker,10000)!=0:raise RuntimeError('worker did not retire')
        ok(a.close(worker),'close worker observation');worker=None
        for _ in range(100):
            if a.counts(outer)==0 and not a.pids(outer):break
            time.sleep(.05)
        if a.counts(outer)!=0 or a.pids(outer):raise RuntimeError('outer job not zero')
        if not pipes.eof(pipes.parent[1]) or not pipes.eof(pipes.parent[2]):raise RuntimeError('controller pipe EOF or stderr mismatch')
        print(json.dumps({'result':'PASS_PUBLIC_GUARDIAN_PIPE_NESTED_JOB','three_distinct_inherited_pipes':True,'nonce_roundtrip':True,'pipe_eof':True,'native_machine':hex(a.arch),'outer_exact_membership_before':2,'inner_kill_on_close':inner_kill,'outer_active_after':0,'outer_pid_list_empty':True,'outer_job_commit_limit':7*1024**3,'inner_process_commit_limit':6*1024**3,'detached_console_controller':True,'appcontainer_worker_qualified':False,'production_admitted':False},sort_keys=True))
    finally:
        if a.counts(outer):ok(a.term(outer,75),'retire owned outer job')
        if pi:a.reap(pi,already_terminated=True)
        if worker:
            if a.wait(worker,10000)!=0:raise RuntimeError('worker still live')
            ok(a.close(worker),'close observation')
        ok(a.close(outer),'close outer job');pipes.finish()
if __name__=='__main__':
    if sys.argv[1]=='--controller':controller()
    else:guardian(sys.argv[1],int(sys.argv[2],16))
