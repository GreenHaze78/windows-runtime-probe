"""Generic public supervisor proof. Does not admit or launch a private application."""
import ctypes as C
import hashlib,json,os,subprocess,sys,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).absolute().parent))
from sealed_tree import TreeLease,WindowsAPI
P=C.c_void_p;D=C.c_uint32;S=C.c_size_t;B=C.c_int32;W=C.c_wchar_p
class SI(C.Structure):
    _fields_=[('cb',D),('reserved',W),('desktop',W),('title',W),
        *[(n,D) for n in ('x','y','xsize','ysize','xcount','ycount','fill','flags')],
        ('show',C.c_ushort),('reserved2len',C.c_ushort),('reserved2',P),('stdin',P),('stdout',P),('stderr',P)]
class PI(C.Structure):
    _fields_=[('process',P),('thread',P),('pid',D),('tid',D)]
class BASIC(C.Structure):
    _fields_=[('process_time',C.c_int64),('job_time',C.c_int64),('flags',D),('min_ws',S),('max_ws',S),('active_limit',D),('affinity',S),('priority',D),('scheduling',D)]
class EXT(C.Structure):
    _fields_=[('basic',BASIC),('io',C.c_uint64*6),('processmem',S),('jobmem',S),('peakprocessmem',S),('peakjobmem',S)]
class ACCOUNT(C.Structure):
    _fields_=[('user',C.c_int64),('kernel',C.c_int64),('period_user',C.c_int64),('period_kernel',C.c_int64),('faults',D),('total',D),('active',D),('terminated',D)]
def bind(k,name,ret,*args):
    f=getattr(k,name);f.restype=ret;f.argtypes=args;return f
def require(ok,label):
    if not ok:raise OSError(C.get_last_error(),label)
    return ok

class OuterJob:
    """One supervisor-owned process tree; no escape/breakaway, no shell."""
    def __init__(self,name=None,security=None):
        k=self.k=C.WinDLL('kernel32.dll',winmode=0x800,use_last_error=True)
        self.close_handle=bind(k,'CloseHandle',B,P)
        self.query=bind(k,'QueryInformationJobObject',B,P,C.c_int,P,D,P)
        self.wait=bind(k,'WaitForSingleObject',D,P,D)
        self.terminate=bind(k,'TerminateJobObject',B,P,D)
        self.kill=bind(k,'TerminateProcess',B,P,D)
        C.set_last_error(0)
        self.job=require(bind(k,'CreateJobObjectW',P,P,W)(security,name),'outer job')
        if name and C.get_last_error()==183:
            require(self.close_handle(self.job),'reject pre-existing job')
            raise RuntimeError('Named job already exists; no adoption')
        self.pi=PI();self.assigned=False;self.witnesses={}
        try:
            limits=EXT();limits.basic.flags=0x2000 # KILL_ON_JOB_CLOSE, no breakaway.
            require(bind(k,'SetInformationJobObject',B,P,C.c_int,P,D)(self.job,9,C.byref(limits),C.sizeof(limits)),'outer limit')
            actual=EXT();require(self.query(self.job,9,C.byref(actual),C.sizeof(actual),None),'outer limit readback')
            if actual.basic.flags!=0x2000:raise RuntimeError('Outer job confinement mismatch')
        except BaseException:
            require(self.close_handle(self.job),'close outer job');raise
    def stats(self):
        a=ACCOUNT();require(self.query(self.job,1,C.byref(a),C.sizeof(a),None),'outer job accounting')
        return a
    def start(self,exe,args,working,environment):
        if self.pi.process:raise RuntimeError('Supervisor already started')
        cmd=C.create_unicode_buffer(subprocess.list2cmdline([str(exe),*map(str,args)]))
        entries=sorted(environment.items(),key=lambda row:row[0].casefold())
        if any(not n or '=' in n or '\0' in n or '\0' in v for n,v in entries):raise RuntimeError('Invalid explicit environment')
        block=C.create_unicode_buffer('\0'.join(n+'='+v for n,v in entries)+'\0\0')
        si=SI();si.cb=C.sizeof(si)
        proc=bind(self.k,'CreateProcessW',B,W,W,P,P,B,D,P,W,C.POINTER(SI),C.POINTER(PI))
        require(proc(str(exe),cmd,None,None,False,0x4|0x400|0x08000000,block,str(working),C.byref(si),C.byref(self.pi)),'outer suspended parent')
        require(bind(self.k,'AssignProcessToJobObject',B,P,P)(self.job,self.pi.process),'outer suspended assignment')
        self.assigned=True
        actual=B();require(bind(self.k,'IsProcessInJob',B,P,P,C.POINTER(B))(self.pi.process,self.job,C.byref(actual)),'outer membership')
        if not actual.value or self.stats().active!=1:raise RuntimeError('Outer suspended parent membership mismatch')
        if bind(self.k,'ResumeThread',D,P)(self.pi.thread)==0xffffffff:raise OSError(C.get_last_error(),'outer resume')
    def await_result(self,guard,seconds):
        deadline=time.monotonic()+seconds;next_check=0
        while True:
            if time.monotonic()>=deadline:raise TimeoutError('Outer supervisor timeout')
            if time.monotonic()>=next_check:
                guard();next_check=time.monotonic()+2
            status=self.wait(self.pi.process,200)
            if status==0:break
            if status!=258:raise OSError(C.get_last_error(),'outer wait')
        code=D();require(bind(self.k,'GetExitCodeProcess',B,P,C.POINTER(D))(self.pi.process,C.byref(code)),'outer exit')
        for _ in range(40):
            if self.stats().active==0:break
            time.sleep(.05)
        a=self.stats()
        if code.value or a.active:raise RuntimeError(f'Outer parent failed or descendant remains: {code.value}/{a.active}')
        guard()
        return {'exit':int(code.value),'total':int(a.total),'active':int(a.active)}
    def active_ids(self):
        # Documented JobObjectBasicProcessIdList, bound to a modest tree.
        class Pids(C.Structure):
            _fields_=[('assigned',D),('listed',D),('ids',S*64)]
        a=Pids()
        require(self.query(self.job,3,C.byref(a),C.sizeof(a),None),'outer process identity list')
        if a.assigned!=a.listed or a.listed>64:raise RuntimeError('Outer process list incomplete')
        ids=[int(a.ids[i]) for i in range(a.listed)]
        if len(set(ids))!=len(ids) or any(p<=0 or p>=2**32 for p in ids):raise RuntimeError('Invalid outer process identity list')
        return ids
    def capture_live(self):
        for pid in self.active_ids():
            if pid in self.witnesses:continue
            h=bind(self.k,'OpenProcess',P,D,B,D)(0x101000,False,pid)
            if not h:
                # A process may have exited after the snapshot. Do not
                # tolerate an inaccessible process that is still in the Job.
                if pid in self.active_ids():raise OSError(C.get_last_error(),'cannot retain descendant witness')
                continue
            present=B()
            if not bind(self.k,'IsProcessInJob',B,P,P,C.POINTER(B))(h,self.job,C.byref(present)):
                require(self.close_handle(h),'close unverified process witness');raise OSError(C.get_last_error(),'descendant membership query')
            if not present.value:
                require(self.close_handle(h),'close unrelated process witness')
                if pid in self.active_ids():raise RuntimeError('Outer process membership changed')
                continue
            self.witnesses[pid]=h
    def close(self):
        if not self.job:return
        # A partial launch may have left the suspended process outside the job.
        if self.pi.process and not self.assigned and self.wait(self.pi.process,0)!=0:
            require(self.kill(self.pi.process,9),'terminate unassigned outer parent')
        if self.stats().active:
            # Acquire actual process handles BEFORE termination; verify every
            # observed member becomes signaled before source custody release.
            self.capture_live()
            require(self.terminate(self.job,9),'terminate remaining outer tree')
        if self.pi.process and self.wait(self.pi.process,10000)!=0:raise RuntimeError('Unconfirmed parent stop')
        for _ in range(200):
            if self.stats().active==0:break
            time.sleep(.05)
        if self.stats().active:raise RuntimeError('Outer tree still active')
        for pid,h in tuple(self.witnesses.items()):
            if self.wait(h,10000)!=0:raise RuntimeError('Descendant exit not independently confirmed')
            require(self.close_handle(h),'close descendant witness')
            del self.witnesses[pid]
        if self.pi.thread:require(self.close_handle(self.pi.thread),'close thread');self.pi.thread=None
        if self.pi.process:require(self.close_handle(self.pi.process),'close process');self.pi.process=None
        require(self.close_handle(self.job),'close outer job');self.job=None
    def __enter__(self):return self
    def __exit__(self,*_):self.close()

def main():
    root=Path(sys.argv[1]).absolute();code=root/'code';exe=root/'python/python.exe'
    # These are only public test files copied from the pinned checkout.
    # Independently compare each staged copy against original checked-out bytes.
    source=Path(__file__).absolute().parent
    expected={p.name:[p.stat().st_size,hashlib.sha256(p.read_bytes()).hexdigest()]
              for p in (source/n for n in ('contained_probe.py','buffer_worker.py','model-hashes.json','split_public_model.py','inspect_pe.py','vc_stage.py'))}
    notes=root/'outer-child.log'
    env={n:os.environ[n] for n in ('SystemRoot','SystemDrive','USERPROFILE','LOCALAPPDATA','APPDATA','TEMP','TMP') if n in os.environ}
    env['PATH']=str(Path(env['SystemRoot'])/'System32')
    with TreeLease(WindowsAPI(),str(code),expected) as custody:
        print('PUBLIC_OUTER_SOURCE_CUSTODY_READY',flush=True)
        try:
            with OuterJob() as job:
                job.start(exe,['-I','-B',source/'outer_parent.py',root,notes],root,env)
                result=job.await_result(custody.confirm,240)
        finally:
            if notes.is_file():print(notes.read_text(encoding='utf-8'),flush=True)
        custody.confirm()
        if result['total']<2:raise RuntimeError('Nested process was not observed in outer job')
        print('PUBLIC_OUTER_JOB_EXIT '+json.dumps(result),flush=True)
        print('PUBLIC_OUTER_SOURCE_CUSTODY_RECHECKED',flush=True)
    print('PUBLIC_OUTER_SOURCE_HANDLES_CLOSED',flush=True)
if __name__=='__main__':main()
