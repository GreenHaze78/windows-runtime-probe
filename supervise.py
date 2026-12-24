"""Public disposable-runner probe supervisor. No production security admission."""
import ctypes as C
import json, subprocess, sys, time
from pathlib import Path

D=C.c_uint32; I=C.c_int64; U=C.c_uint64; S=C.c_size_t; P=C.c_void_p
class Basic(C.Structure):
    _fields_=[('per_process_time',I),('per_job_time',I),('flags',D),
        ('min_ws',S),('max_ws',S),('active_limit',D),('affinity',S),
        ('priority',D),('scheduling',D)]
class IO(C.Structure):
    _fields_=[(n,U) for n in ('read_ops','write_ops','other_ops','read_bytes','write_bytes','other_bytes')]
class Extended(C.Structure):
    _fields_=[('basic',Basic),('io',IO),('process_memory',S),('job_memory',S),
        ('peak_process_memory',S),('peak_job_memory',S)]
class Accounting(C.Structure):
    _fields_=[('user_time',I),('kernel_time',I),('period_user_time',I),('period_kernel_time',I),
        ('page_faults',D),('total_processes',D),('active_processes',D),('terminated_processes',D)]

LIMIT_FLAGS=0x8|0x100|0x200|0x2000
GATE=b'RUN\n'

def bind(lib,name,ret,*args):
    f=getattr(lib,name);f.argtypes=args;f.restype=ret;return f

class WindowsJob:
    def __init__(self,cap):
        if sys.platform!='win32' or C.sizeof(P)!=8:raise RuntimeError('native Windows 64-bit only')
        if type(cap)!=int or not 6*1024**3<=cap<=10*1024**3:raise ValueError('bounded memory cap required')
        self.k=C.WinDLL('kernel32.dll',winmode=0x800,use_last_error=True)
        self.job=None;self.process=None
        self.close_handle=bind(self.k,'CloseHandle',C.c_int,P)
        self.terminate_fn=bind(self.k,'TerminateJobObject',C.c_int,P,D)
        self.query_fn=bind(self.k,'QueryInformationJobObject',C.c_int,P,C.c_int,P,D,C.POINTER(D))
        self.assign_fn=bind(self.k,'AssignProcessToJobObject',C.c_int,P,P)
        self.member_fn=bind(self.k,'IsProcessInJob',C.c_int,P,P,C.POINTER(C.c_int))
        try:
            self.job=bind(self.k,'CreateJobObjectW',P,P,C.c_wchar_p)(None,None)
            if not self.job:raise C.WinError(C.get_last_error())
            limits=Extended();limits.basic.flags=LIMIT_FLAGS;limits.basic.active_limit=1
            limits.process_memory=cap;limits.job_memory=cap
            setter=bind(self.k,'SetInformationJobObject',C.c_int,P,C.c_int,P,D)
            self.ok(setter(self.job,9,C.byref(limits),C.sizeof(limits)))
            effective=self.query(9,Extended)
            if (effective.basic.flags&LIMIT_FLAGS)!=LIMIT_FLAGS or effective.basic.active_limit!=1 or effective.process_memory!=cap or effective.job_memory!=cap:
                raise RuntimeError('Job Object limits not confirmed')
        except BaseException:
            self.close()
            raise
    def ok(self,result):
        if not result:raise C.WinError(C.get_last_error())
    def query(self,kind,struct):
        result=struct();out=D()
        self.ok(self.query_fn(self.job,kind,C.byref(result),C.sizeof(result),C.byref(out)))
        return result
    def assign(self,pid):
        self.process=bind(self.k,'OpenProcess',P,D,C.c_int,D)(0x100|0x1|0x1000,False,pid)
        if not self.process:raise C.WinError(C.get_last_error())
        self.ok(self.assign_fn(self.job,self.process))
        member=C.c_int()
        self.ok(self.member_fn(self.process,self.job,C.byref(member)))
        if not member.value:raise RuntimeError('Worker job membership not confirmed')
    def terminate(self):
        if self.job:self.ok(self.terminate_fn(self.job,1))
    def evidence(self):
        account=self.query(1,Accounting); ext=self.query(9,Extended)
        return {'job_confirmed':True,'processes':account.total_processes,'active':account.active_processes,
          'cpu_seconds':(account.user_time+account.kernel_time)/1e7,'peak_commit_bytes':ext.peak_job_memory}
    def close(self):
        # Kill-on-close is the last resort, never a substitute for confirmed wait.
        failures=[]
        # Always attempt the job handle even if the process handle close fails.
        for name in ('process','job'):
            h=getattr(self,name,None)
            if h:
                try:self.ok(self.close_handle(h));setattr(self,name,None)
                except OSError as exc:failures.append(exc)
        if failures:raise failures[0]

def supervise(command, log, cap, *, timeout=600, job_factory=WindowsJob):
    """Only release the trusted child's model-load gate after verified membership."""
    job=job_factory(cap);proc=None;assigned=False;t0=time.monotonic()
    try:
        with log.open('xb') as stream:
            proc=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=stream,stderr=subprocess.STDOUT,close_fds=True)
            job.assign(proc.pid);assigned=True
            proc.stdin.write(GATE);proc.stdin.flush();proc.stdin.close()
            code=proc.wait(timeout=timeout)
            if code:raise RuntimeError(f'Inference child exited {code}')
            evidence=job.evidence()
            if not evidence['job_confirmed'] or evidence['active']!=0 or evidence['processes']!=1:
                raise RuntimeError('Worker job did not confirm exactly one exited process')
            return evidence|{'wall_seconds':time.monotonic()-t0,'exit_code':code,'gate_released_after_job':True,'memory_cap_bytes':cap}
    finally:
        try:
            if proc is not None:
                if proc.poll() is None:
                    if assigned:
                        try:job.terminate()
                        except OSError:proc.kill()
                    else:proc.kill()
                    proc.wait(timeout=10)
                if proc.stdin is not None and not proc.stdin.closed:proc.stdin.close()
        finally:job.close()

if __name__=='__main__':
    if len(sys.argv)!=6:raise SystemExit('usage: supervise.py <stage> <arch> <prompt> <log> <cap>')
    stage=Path(sys.argv[1]).resolve(strict=True)
    log=Path(sys.argv[4]);command=[sys.executable,'-I','-B',str(Path(__file__).with_name('probe.py')),str(stage),sys.argv[2],sys.argv[3]]
    try:
        evidence=supervise(command,log,int(sys.argv[5]))
        print(json.dumps(evidence),flush=True)
        log.with_suffix('.supervisor.json').write_text(json.dumps(evidence),encoding='utf-8')
    finally:
        if log.exists():print(log.read_text(encoding='utf-8',errors='replace'),end='',flush=True)
