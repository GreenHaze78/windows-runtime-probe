"""Public Windows read-only process snapshot qualification.
One bounded inert fixture child in previous verified exact Job. No private data.
A snapshot is observation, not proof against later relaunch.
"""
import ctypes as C,sys,time,json,hashlib,types,os
from pathlib import Path,PureWindowsPath
P=C.c_void_p;D=C.c_uint32;B=C.c_int32;S=C.c_size_t;W=C.c_wchar_p
class ENTRY(C.Structure):
    _fields_=[('dwSize',D),('cntUsage',D),('th32ProcessID',D),('th32DefaultHeapID',S),('th32ModuleID',D),('cntThreads',D),('th32ParentProcessID',D),('pcPriClassBase',C.c_int32),('dwFlags',D),('szExeFile',C.c_wchar*260)]
def bind(k,n,ret,*args):
    f=getattr(k,n);f.restype=ret;f.argtypes=args;return f
def ok(v,label):
    if not v:raise OSError(C.get_last_error(),label)
    return v
class CensusChanged(RuntimeError):pass
class Census:
    def __init__(self):
        if sys.platform!='win32' or C.sizeof(P)!=8 or C.sizeof(ENTRY)!=568:raise PermissionError('Exact native 64-bit process entry layout required')
        k=C.WinDLL('kernel32.dll',winmode=0x800,use_last_error=True);self.k=k
        self.snapshot=bind(k,'CreateToolhelp32Snapshot',P,D,D)
        self.first=bind(k,'Process32FirstW',B,P,C.POINTER(ENTRY))
        self.next=bind(k,'Process32NextW',B,P,C.POINTER(ENTRY))
        self.open=bind(k,'OpenProcess',P,D,B,D);self.close=bind(k,'CloseHandle',B,P)
        self.wait=bind(k,'WaitForSingleObject',D,P,D);self.pid=bind(k,'GetProcessId',D,P)
        self.path=bind(k,'QueryFullProcessImageNameW',B,P,D,W,C.POINTER(D))
    def names(self,candidates):
        h=self.snapshot(2,0)
        if not h or h==P(-1).value:raise OSError(C.get_last_error(),'process snapshot')
        found={}
        try:
            e=ENTRY();e.dwSize=C.sizeof(e)
            ok(self.first(h,C.byref(e)),'first process snapshot')
            while True:
                name=e.szExeFile.casefold();pid=int(e.th32ProcessID)
                if name in candidates:
                    if not pid or pid in found:raise PermissionError('Unexpected duplicate candidate PID')
                    found[pid]=name
                if not self.next(h,C.byref(e)):
                    if C.get_last_error()!=18:raise OSError(C.get_last_error(),'process snapshot enumeration')
                    break
            return found
        finally:ok(self.close(h),'close exact snapshot')
    def image(self,pid):
        h=self.open(0x101000,False,pid)
        if not h:
            if C.get_last_error()==87:raise CensusChanged('candidate changed during query')
            raise PermissionError('Candidate process inaccessible; do not assert absence')
        try:
            if self.pid(h)!=pid or self.wait(h,0)!=258:raise CensusChanged('candidate identity or liveness changed')
            buf=C.create_unicode_buffer(32768);n=D(len(buf))
            ok(self.path(h,0,buf,C.byref(n)),'exact process image')
            if not 0<n.value<len(buf) or self.wait(h,0)!=258:raise CensusChanged('candidate changed during image query')
            p=PureWindowsPath(buf.value)
            if not p.is_absolute() or p.drive=='' or '..' in p.parts:raise PermissionError('Nonexact process image path')
            return str(p)
        finally:ok(self.close(h),'close exact query handle')
    def observe(self,expected):
        names={PureWindowsPath(p).name.casefold() for p in expected};wanted={PureWindowsPath(p) for p in expected}
        if not wanted or len(wanted)!=len(expected):raise PermissionError('Exact distinct target images required')
        for _ in range(5):
            try:
                first=self.names(names)
                images={pid:self.image(pid) for pid in first}
                second=self.names(names)
                if first!=second or any(PureWindowsPath(images[p]).name.casefold()!=name for p,name in first.items()):raise CensusChanged('candidate snapshot changed')
                # Query again; require exact same observed image per PID.
                again={pid:self.image(pid) for pid in second}
                if images!=again:raise CensusChanged('candidate image changed')
                return {pid for pid,image in again.items() if PureWindowsPath(image) in wanted}
            except CensusChanged:time.sleep(.05)
        raise PermissionError('Stable process snapshot unavailable; do not assert absence')
def main():
    raw=Path(__file__).with_name('guardian_pipe_probe.py').read_bytes()
    if hashlib.sha256(raw).hexdigest()!='5400ab15dfdfaf0cb4f68b6ef97d1e662c0df17a97f492e9a18f2570b90cd4fe':raise PermissionError('Public fixture helper hash')
    helper=types.ModuleType('public_job_fixture');helper.__file__=str(Path(__file__).with_name('guardian_pipe_probe.py'));exec(compile(raw,helper.__file__,'exec'),helper.__dict__)
    a=helper.API()
    if a.arch!=int(sys.argv[1],16):raise PermissionError('Exact native lane')
    c=Census();target=a.child_image
    if c.observe((target,)):raise PermissionError('Fixture target already active')
    current=c.observe((str(Path(sys.executable)),))
    if os.getpid() not in current:raise PermissionError('Exact current image not found')
    # Same basename, exact different directory must not match.
    if c.observe((str(Path(target).parent/'different'/'pythonw.exe'),)):raise PermissionError('Wrong path matched')
    job=a.job(1,False);pi=None
    try:
        pi=a.spawn(('-c','import time;time.sleep(20)'),job)
        if not a.contains(pi.process,job) or a.counts(job)!=1 or c.observe((target,))!={pi.pid}:raise PermissionError('Exact live fixture not observed')
        pid=int(pi.pid)
        ok(a.term(job,74),'retire exact owned fixture job');a.reap(pi,already_terminated=True);pi=None
        for _ in range(50):
            if a.counts(job)==0 and not a.pids(job):break
            time.sleep(.05)
        if a.counts(job)!=0 or a.pids(job) or c.observe((target,)):raise PermissionError('Exact fixture retirement not observed')
        print(json.dumps({'result':'PASS_PUBLIC_READONLY_PROCESS_CENSUS','native_machine':hex(a.arch),'entry_bytes':C.sizeof(ENTRY),'current_exact_image_observed':True,'wrong_path_excluded':True,'owned_fixture_live_match':True,'owner_job_zero':True,'target_absence_after_retirement':True,'process_termination_scope':'owned fixture job only','whole_host_no_relaunch_proven':False},sort_keys=True))
    finally:
        if a.counts(job):ok(a.term(job,74),'retire exact owned fixture job')
        if pi is not None:a.reap(pi,already_terminated=True)
        ok(a.close(job),'close exact fixture job')
if __name__=='__main__':main()
