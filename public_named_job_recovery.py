"""Public synthetic outer supervisor crash and global Job recovery witness."""
import ctypes as C,json,os,queue,subprocess,sys,threading,time,uuid
from pathlib import Path
sys.path.insert(0,str(Path(__file__).absolute().parent))
from outer_job import OuterJob,ACCOUNT,EXT,bind,require,P,D,B,W
K=C.WinDLL('kernel32.dll',winmode=0x800,use_last_error=True)
A=C.WinDLL('advapi32.dll',winmode=0x800,use_last_error=True)
def close(h):require(bind(K,'CloseHandle',B,P)(h),'handle close')
def own_sd():
    tok=P();require(bind(A,'OpenProcessToken',B,P,D,C.POINTER(P))(bind(K,'GetCurrentProcess',P)(),8,C.byref(tok)),'own token')
    free=bind(K,'LocalFree',P,P)
    try:
        query=bind(A,'GetTokenInformation',B,P,C.c_int,P,D,C.POINTER(D));n=D();query(tok,1,None,0,C.byref(n))
        if not 1<=n.value<=65536:raise RuntimeError('SID extent')
        b=C.create_string_buffer(n.value);require(query(tok,1,b,len(b),C.byref(n)),'own SID')
        sid=C.cast(b,C.POINTER(P))[0];out=W()
        require(bind(A,'ConvertSidToStringSidW',B,P,C.POINTER(W))(sid,C.byref(out)),'SID text')
        try:text=out.value
        finally:free(C.cast(out,P))
    finally:close(tok)
    sd=P();n=D()
    require(bind(A,'ConvertStringSecurityDescriptorToSecurityDescriptorW',B,W,D,C.POINTER(P),C.POINTER(D))('D:P(A;;0x1f001f;;;SY)(A;;0x1f001f;;;'+text+')',1,C.byref(sd),C.byref(n)),'protected owner Job DACL')
    return sd
def dacl_view(sd):
    text=W();n=D()
    require(bind(A,'ConvertSecurityDescriptorToStringSecurityDescriptorW',B,P,D,D,C.POINTER(W),C.POINTER(D))(sd,1,4,C.byref(text),C.byref(n)),'DACL string')
    try:return text.value
    finally:bind(K,'LocalFree',P,P)(C.cast(text,P))
def job_dacl(h):
    f=bind(A,'GetKernelObjectSecurity',B,P,D,P,D,C.POINTER(D));n=D();f(h,4,None,0,C.byref(n))
    if not 1<=n.value<=65536:raise RuntimeError('Job DACL extent')
    raw=C.create_string_buffer(n.value);require(f(h,4,raw,len(raw),C.byref(n)),'read Job DACL')
    return dacl_view(raw)
def query_named(name):
    f=bind(K,'OpenJobObjectW',P,D,B,W);C.set_last_error(0);h=f(0x20004,False,name)
    if not h:
        err=C.get_last_error()
        if err!=2:raise OSError(err,'read-only global Job open refused')
        return {'absent':True,'active':0,'kill_on_close':None}
    try:
        sd=own_sd()
        try:
            if job_dacl(h)!=dacl_view(sd):raise RuntimeError('Recovery query owner DACL mismatch')
        finally:bind(K,'LocalFree',P,P)(sd)
        q=bind(K,'QueryInformationJobObject',B,P,C.c_int,P,D,P)
        stats=ACCOUNT();require(q(h,1,C.byref(stats),C.sizeof(stats),None),'global Job accounting')
        ext=EXT();require(q(h,9,C.byref(ext),C.sizeof(ext),None),'global Job flags')
        return {'absent':False,'active':int(stats.active),'kill_on_close':ext.basic.flags==0x2000}
    finally:close(h)
def main():
    mode=sys.argv[1]
    if mode=='--leaf':time.sleep(25);return
    if mode=='--child':
        p=subprocess.Popen([sys.executable,'-I','-B',str(Path(__file__).absolute()),'--leaf'],close_fds=True)
        try:time.sleep(25)
        finally:
            if p.poll() is None:p.terminate()
            p.wait(timeout=5)
        return
    if mode=='--recover-check':
        r=query_named(sys.argv[2]);print('PUBLIC_RESTART_JOB '+json.dumps(r),flush=True)
        if not r['absent'] and (r['active']!=0 or not r['kill_on_close']):raise RuntimeError('Recovery blocked: active/uncertain job')
        return
    if mode=='--guardian':
        name,stage=sys.argv[2:];sd=own_sd()
        class SA(C.Structure):_fields_=[('length',D),('descriptor',P),('inherit',B)]
        sa=SA(C.sizeof(SA),sd,False)
        try:
            job=OuterJob(name,C.byref(sa))
            if job_dacl(job.job)!=dacl_view(sd):raise RuntimeError('Protected Job DACL exact object-mask mismatch')
            try:
                duplicate=OuterJob(name,C.byref(sa))
            except RuntimeError as e:
                if 'already exists' not in str(e):raise
            except OSError as e:
                # Existing protected object denied CreateJobObjectW full-access
                # request on both actual lanes (WinError 5). Preserve denial.
                if e.errno!=5:raise
            else:
                duplicate.close();raise RuntimeError('Existing protected Job unexpectedly adopted')
        finally:bind(K,'LocalFree',P,P)(sd)
        env={k:os.environ[k] for k in ('SystemRoot','WINDIR','TEMP','TMP') if k in os.environ}
        try:
            job.start(sys.executable,['-I','-B',str(Path(__file__).absolute()),'--child'],stage,env)
            end=time.monotonic()+15
            while len(job.active_ids())<2 and time.monotonic()<end:time.sleep(.05)
            ids=job.active_ids()
            if len(ids)!=2:raise RuntimeError('Expected live synthetic child and descendant')
            print('PUBLIC_GUARDIAN_READY '+json.dumps(ids),flush=True)
            if sys.stdin.readline().strip()!='crash':raise RuntimeError('Crash witness command missing')
            # Intentional abrupt exit. No explicit job.close or process kill.
            # Kernel KILL_ON_JOB_CLOSE must do this alone.
            os._exit(9)
        finally:job.close()
    stage=mode
    name='Global\\PublicRecoveryJob.'+uuid.uuid4().hex
    if not query_named(name)['absent']:raise RuntimeError('Unexpected pre-existing private job')
    g=subprocess.Popen([sys.executable,'-I','-B',str(Path(__file__).absolute()),'--guardian',name,stage],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    witnesses=[]
    try:
        q=queue.Queue()
        threading.Thread(target=lambda:q.put(g.stdout.readline()),daemon=True).start()
        line=q.get(timeout=20)
        if not line.startswith('PUBLIC_GUARDIAN_READY '):raise RuntimeError('Guardian failed: '+g.stderr.read()[:3000])
        ids=json.loads(line.split(' ',1)[1])
        active=query_named(name)
        if active['absent'] or active['active']!=2 or not active['kill_on_close']:raise RuntimeError('Live recovery not refused')
        j=bind(K,'OpenJobObjectW',P,D,B,W)(4,False,name);require(j,'Open for membership witness')
        try:
            for pid in ids:
                h=bind(K,'OpenProcess',P,D,B,D)(0x101000,False,pid);require(h,'Open actual live descendant')
                witnesses.append(h);inside=B()
                require(bind(K,'IsProcessInJob',B,P,P,C.POINTER(B))(h,j,C.byref(inside)) and inside.value,'exact descendant membership')
        finally:close(j) # no outside Job handle can keep it alive on crash
        g.stdin.write('crash\n');g.stdin.flush()
        if g.wait(timeout=10)!=9:raise RuntimeError('Guardian did not crash as requested')
        wait=bind(K,'WaitForSingleObject',D,P,D)
        if not all(wait(h,10000)==0 for h in witnesses):raise RuntimeError('Kernel did not reap all held descendant witnesses')
        result=subprocess.run([sys.executable,'-I','-B',str(Path(__file__).absolute()),'--recover-check',name],capture_output=True,text=True,timeout=15)
        if result.returncode or 'PUBLIC_RESTART_JOB ' not in result.stdout:raise RuntimeError('Independent new-process recovery witness failed: '+result.stderr[:3000])
        final=json.loads(result.stdout.split('PUBLIC_RESTART_JOB ',1)[1].splitlines()[0])
        print('PUBLIC_GLOBAL_JOB_SUPERVISOR_CRASH '+json.dumps({'live_recovery_refused':True,'exact_descendant_witnesses':len(witnesses),'guardian_exit':9,'both_signaled':True,'fresh_recovery_process':final,'protected_job_dacl':True,'duplicate_job_refused':True,'read_control_query':True}),flush=True)
    finally:
        for h in witnesses:close(h)
        if g.poll() is None:g.kill();g.wait(timeout=10)
if __name__=='__main__':main()
