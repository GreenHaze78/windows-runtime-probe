"""Public synthetic nested job ownership fixture; no app, profile, ACL, or AI.
The outer guardian retains the job handle, while its controller owns an inner
job and one inert worker. No breakaway permitted. Controller is killed only
after the outer guardian independently sees both members. Only fixture
processes are affected. Tests nested Job semantics, not AppContainer inference.
"""
import ctypes as C,os,sys,time,json,subprocess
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
class PI(C.Structure):
    _fields_=[('process',P),('thread',P),('pid',D),('tid',D)]
class LIST(C.Structure):
    _fields_=[('assigned',D),('listed',D),('pids',S*8)]
def bind(lib,n,ret,*args):
    f=getattr(lib,n);f.restype=ret;f.argtypes=args;return f
def ok(v,label):
    if not v:raise OSError(C.get_last_error(),label)
    return v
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
        self.create=bind(k,'CreateProcessW',B,W,W,P,P,B,D,P,W,C.POINTER(SI),C.POINTER(PI))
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
    def spawn(self,args,job,*,console_controller=False):
        si=SI();si.cb=C.sizeof(si);pi=PI()
        image=str(Path(sys.executable).with_name('python.exe')) if console_controller else self.child_image
        flags=0x4|(0x8 if console_controller else 0x08000000)
        command=C.create_unicode_buffer(subprocess.list2cmdline([image,'-I','-S','-B',*args]))
        ok(self.create(image,command,None,None,False,flags,None,None,C.byref(si),C.byref(pi)),'suspended exact child')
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
def controller(ready):
    a=API();job=a.job(1,False);pi=None
    try:
        pi=a.spawn(['-c','import time;time.sleep(90)'],job)
        # Independently witness inner membership before publishing a narrow
        # non-authoritative readiness hint. Outer guardian verifies actual job list.
        if a.counts(job)!=1 or a.pids(job)!={pi.pid}:raise RuntimeError('inner job census')
        with Path(ready).open('x',encoding='ascii') as f:f.write(str(pi.pid));f.flush();os.fsync(f.fileno())
        time.sleep(90)
    finally:
        if pi:a.reap(pi)
        ok(a.close(job),'close inner job')
def guardian(base,arch):
    a=API()
    if a.arch!=arch:raise PermissionError('Unexpected runner architecture')
    base=Path(base);base.mkdir(exist_ok=False);ready=base/'ready.txt'
    outer=a.job(2,True);pi=None;worker=None
    try:
        pi=a.spawn([str(Path(__file__).resolve()),'--controller',str(ready)],outer,console_controller=True)
        for _ in range(200):
            if ready.is_file():break
            if a.wait(pi.process,0)==0:raise RuntimeError('controller exited before nested job')
            time.sleep(.05)
        raw=ready.read_bytes()
        if len(raw)>20 or not raw.isdigit():raise RuntimeError('bad readiness hint')
        wid=int(raw)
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
        print(json.dumps({'result':'PASS_PUBLIC_DETACHED_CONTROLLER_NESTED_JOB','native_machine':hex(a.arch),'outer_exact_membership_before':2,'inner_kill_on_close':inner_kill,'outer_active_after':0,'outer_pid_list_empty':True,'outer_job_commit_limit':7*1024**3,'inner_process_commit_limit':6*1024**3,'detached_console_controller':True,'appcontainer_worker_qualified':False,'production_admitted':False},sort_keys=True))
    finally:
        if a.counts(outer):ok(a.term(outer,75),'retire owned outer job')
        if pi:a.reap(pi,already_terminated=True)
        if worker:
            if a.wait(worker,10000)!=0:raise RuntimeError('worker still live')
            ok(a.close(worker),'close observation')
        ok(a.close(outer),'close outer job')
if __name__=='__main__':
    if sys.argv[1]=='--controller':controller(sys.argv[2])
    else:guardian(sys.argv[1],int(sys.argv[2],16))
