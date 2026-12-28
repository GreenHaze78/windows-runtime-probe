"""Generic public disposable test. Observer owns fresh fixture/ACL/profile.
Separate guardian owns sole outer job handle; deliberately terminate guardian.
Observer keeps exact process handles, not a Job handle. No private data or AI.
Proves last-handle job teardown vs persisting ACLs; NOT unattended recovery.
"""
import ctypes as C,sys,os,json,time,secrets,subprocess,threading,struct
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from guardian_query_pipe import API,Pipes,P,D,B,W,bind,ok
from guardian_query_appcontainer import token_proof
from public_profile_fixture import Fixture,aces

def bounded(get,timeout):
    result=[];fail=[]
    def run():
        try:result.append(get())
        except BaseException as e:fail.append(type(e).__name__)
    t=threading.Thread(target=run,daemon=True);t.start();t.join(timeout)
    if t.is_alive() or fail or len(result)!=1:raise RuntimeError('bounded response missing')
    return result[0]
def frame(raw):
    if not raw.endswith(b'\n') or not 0<len(raw)<=4096:raise PermissionError('bounded frame required')
    return json.loads(raw)
def raw(v):return (json.dumps(v,separators=(',',':'))+'\n').encode()
def process(a,pid,expected):
    if type(pid) is not int or pid<=0:raise PermissionError('invalid process witness')
    h=ok(bind(a.k,'OpenProcess',P,D,B,D)(0x101000,False,pid),'exact process observation')
    try:
        p=C.create_unicode_buffer(32768);n=D(len(p))
        ok(bind(a.k,'QueryFullProcessImageNameW',B,P,D,W,C.POINTER(D))(h,0,p,C.byref(n)),'actual image')
        if os.path.normcase(p.value)!=os.path.normcase(str(expected)) or a.wait(h,0)!=258:raise PermissionError('unexpected process image or lifetime')
        return h
    except BaseException:ok(a.close(h),'close refused observation');raise
def guardian():
    a=API();c=frame(sys.stdin.buffer.readline(4097))
    if set(c)!={'nonce','name','runtime','folder'} or len(c['nonce'])!=32 or not c['name'].startswith('PublicGuardFixture.'):raise PermissionError('exact public fixture only')
    outer=a.job(2,True);pipes=None;pi=None;wh=None
    try:
        q=P();ok(bind(a.k,'DuplicateHandle',B,P,P,P,C.POINTER(P),D,B,D)(a.current,outer,a.current,C.byref(q),4,True,0),'query only')
        pipes=Pipes(a.k,q.value)
        pi=a.spawn([str(Path(__file__).with_name('guardian_query_appcontainer.py').resolve()),'--controller'],outer,console_controller=True,pipes=pipes)
        nonce=c['nonce'];pipes.send(pipes.parent[0],raw(dict(c,op='fixture',query_handle=q.value)))
        response=frame(bounded(lambda:pipes.read_line(pipes.parent[1]),15))
        if response!={'op':'controller-ready','nonce':nonce,'query_closed':True}:raise PermissionError('query handle not closed')
        if a.counts(outer)!=1 or a.pids(outer)!={pi.pid}:raise PermissionError('exact one initial member')
        pipes.send(pipes.parent[0],raw({'op':'guardian-go','nonce':nonce}));pipes.release(pipes.parent[0])
        response=frame(bounded(lambda:pipes.read_line(pipes.parent[1]),15))
        if set(response)!={'op','nonce','worker'} or response['op']!='ready' or response['nonce']!=nonce:raise PermissionError('worker frame')
        wid=response['worker']
        if a.counts(outer)!=2 or a.pids(outer)!={pi.pid,wid}:raise PermissionError('exact controller/worker job')
        wh=process(a,wid,Path(c['runtime'])/'pythonw.exe')
        if not a.contains(wh,outer):raise PermissionError('worker not in outer job')
        sys.stdout.buffer.write(raw({'nonce':nonce,'controller':pi.pid,'worker':wid,'query_closed':True,'active':2}));sys.stdout.buffer.flush()
        # Observer kills guardian after independently seeing both exact processes.
        # Bounded fallback if observer dies; only own job is terminated.
        time.sleep(35)
    finally:
        if a.counts(outer):ok(a.term(outer,81),'retire exact owned outer')
        if pi:a.reap(pi,already_terminated=True)
        if wh:
            if a.wait(wh,10000)!=0:raise RuntimeError('worker still live')
            ok(a.close(wh),'close worker')
        ok(a.close(outer),'close outer')
        if pipes:pipes.finish()
def observer(base,arch):
    a=API()
    if a.arch!=arch:raise PermissionError('native architecture')
    f=Fixture(a,Path(base),Path(sys.executable).parent);g=None;h1=h2=None;dead=False;ready=False
    try:
        f.prepare();nonce=secrets.token_hex(16)
        g=subprocess.Popen([sys.executable,'-I','-S','-B',str(Path(__file__).resolve()),'--guardian'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,creationflags=0x8)
        g.stdin.write(raw({'nonce':nonce,'name':f.name,'runtime':str(f.root),'folder':str(f.apppath)}));g.stdin.flush();g.stdin.close()
        r=frame(bounded(lambda:g.stdout.readline(4097),25))
        if set(r)!={'nonce','controller','worker','query_closed','active'} or r['nonce']!=nonce or r['active']!=2 or r['query_closed'] is not True or r['controller']==r['worker']:raise PermissionError('unexpected guardian report')
        h1=process(a,r['controller'],Path(sys.executable))
        h2=process(a,r['worker'],f.root/'pythonw.exe')
        if token_proof(a,h2,f.sid) is not True:raise PermissionError('exact zero-capability token')
        ready=True
        # The observer never obtains a copy of the actual outer job handle.
        g.kill();g.wait(timeout=10)
        if a.wait(h1,10000)!=0 or a.wait(h2,10000)!=0:raise RuntimeError('last guardian job close did not stop live members')
        dead=True
        # ACLs are independent of job lifetime. Prove they persist without
        # restoring or changing any existing non-fixture security setting.
        sid=f.sidbytes(f.sid);grant=struct.pack('<BBHI',0,0,8+len(sid),0x001200a9)+sid
        for h,p,directory,ident,before in f.granted:
            cur=f.snapshot(h);v=aces(cur[3])
            if f.identity(h,directory)!=ident or cur[:3]!=before[:3] or v.count(grant)!=1:raise PermissionError('unexpected postmortem fixture ACL')
            v.remove(grant)
            if v!=aces(before[3]):raise PermissionError('unrelated ACL change')
        count=len(f.granted)
        # This observer owned the fixture from creation, retained exact native
        # object handles and atomic create receipt. It is NOT the dead guardian.
        f.retire(True)
        print(json.dumps({'result':'PASS_PUBLIC_HARD_GUARDIAN_LOSS_KERNEL_AND_ACL_BOUNDARY','native_machine':hex(arch),'guardian_forced_exit':True,'controller_and_worker_signaled':True,'observer-held-outer-job':False,'actual_zero_capability_worker':True,'acl_grants_persisted_after_guardian_loss':count,'observer_restored_exact_acl_objects':count,'observer_deleted_owned_profile':f.deleted,'unattended_recovery_proven':False,'production_admitted':False},sort_keys=True),flush=True)
    finally:
        if g and g.poll() is None:
            # Wait for guardian bounded own-job cleanup rather than assuming
            # exact census before the readiness handshake.
            try:g.wait(timeout=60)
            except subprocess.TimeoutExpired:g.kill();g.wait(timeout=10)
        if h1:ok(a.close(h1),'close controller witness')
        if h2:ok(a.close(h2),'close worker witness')
        # If no exact live census/termination proof, do not mutate grants.
        if dead and (f.handles or f.owned):f.retire(True)
        if g:
            g.stdout.close();g.stderr.close()
if __name__=='__main__':
    if sys.argv[1]=='--guardian':guardian()
    else:observer(sys.argv[1],int(sys.argv[2],16))
