"""Public disposable fixture: independent observer resumes a deliberately
interrupted exact DACL restoration. No model/private data. All mutation is
limited to freshly created fixture files and exact owned profile.
"""
import ctypes as C,sys,os,json,hashlib,struct,subprocess,time,re,threading
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from guardian_query_appcontainer import API,P,D,B,W,bind,ok
from public_profile_fixture import Fixture,aces
from public_sid_probe import spawn
def canonical(v):return json.dumps(v,sort_keys=True,separators=(',',':')).encode('ascii')
def digest(v):return hashlib.sha256(v).hexdigest()
def record(index,identity,baseline,previous,kind):
    body={'index':index,'identity':list(identity),'baseline_sha256':digest(baseline),'previous':previous,'kind':kind}
    return {'body':body,'sha256':digest(canonical(body))}
def append(path,row,mode):
    with path.open(mode) as f:
        raw=canonical(row)+b'\n'
        if f.write(raw)!=len(raw):raise RuntimeError('short public journal write')
        f.flush();os.fsync(f.fileno())
def bounded_read(stream):
    result=[];errors=[]
    def read():
        try:result.append(stream.readline(4097))
        except BaseException as e:errors.append(type(e).__name__)
    t=threading.Thread(target=read,daemon=True);t.start();t.join(10)
    if t.is_alive() or errors or len(result)!=1 or not result[0].endswith(b'\n') or len(result[0])>4096:raise RuntimeError('bounded restorer result absent')
    return json.loads(result[0])
def classify(f,h,d,identity,before,grant):
    cur=f.snapshot(h)
    if f.identity(h,d)!=identity or cur[:3]!=before[:3]:raise PermissionError('exact identity owner group or control changed')
    if cur==before:return 'baseline'
    v=aces(cur[3])
    if v.count(grant)!=1:raise PermissionError('unexpected DACL state')
    v.remove(grant)
    if v!=aces(before[3]):raise PermissionError('non-owned DACL change')
    return 'temporary'
def restorer():
    a=API();line=sys.stdin.buffer.readline(32769)
    if not line.endswith(b'\n') or len(line)>32768:raise ValueError('bounded frame')
    c=json.loads(line)
    if set(c)!={'nonce','journal','rows','grant'} or not re.fullmatch('[0-9a-f]{32}',c['nonce']) or len(c['rows'])!=2:raise ValueError('exact fixture frame')
    f=Fixture(a,Path(c['journal']).parent,Path(sys.executable).parent);grant=bytes.fromhex(c['grant']);previous='0'*64
    journal=Path(c['journal'])
    if journal.name!='public-restoration.jsonl' or not journal.parent.name.startswith('public-recovery-'):raise PermissionError('public fixture only')
    for i,r in enumerate(c['rows']):
        if set(r)!={'handle','directory','identity','owner','group','control','acl','index'} or r['index']!=i or r['directory'] is not False:raise ValueError('two exact fixture files only')
        h=r['handle'];identity=tuple(r['identity']);before=(bytes.fromhex(r['owner']),bytes.fromhex(r['group']),r['control'],bytes.fromhex(r['acl']))
        if classify(f,h,False,identity,before,grant)!='temporary':raise PermissionError('expected owned temporary grant')
        f.setacl(h,before[3])
        if classify(f,h,False,identity,before,grant)!='baseline':raise RuntimeError('exact restoration failed')
        if i==0:
            first=record(0,identity,before[3],previous,'restored');append(journal,first,'xb');previous=first['sha256']
        else:
            # Deliberate failure point: second DACL is restored but durable
            # journal has only first acknowledgment. Parent kills us here.
            sys.stdout.buffer.write(canonical({'nonce':c['nonce'],'phase':'applied-before-journal','index':1})+b'\n')
            sys.stdout.buffer.flush();time.sleep(90)
            raise RuntimeError('interruption not delivered')
def main(base,arch):
    a=API()
    if a.arch!=int(arch,16):raise PermissionError('native architecture mismatch')
    base=Path(base);f=Fixture(a,base,Path(sys.executable).parent)
    jdir=base.parent/('public-recovery-'+base.name.rsplit('-',1)[-1]);journal=jdir/'public-restoration.jsonl'
    job=None;pi=None;worker_dead=False;child=None;duplicates=[];restoration_started=False
    try:
        f.prepare();jdir.mkdir(exist_ok=False)
        # One actual AppContainer child, exact suspended token and child SID
        # verified; it must exit and exact Job zero BEFORE restoration.
        job=a.job(1,False);pi=spawn(a,job,f,f.sid_text(f.sid))
        if a.wait(pi.process,15000)!=0:raise RuntimeError('worker did not exit')
        code=D();ok(bind(a.k,'GetExitCodeProcess',B,P,C.POINTER(D))(pi.process,C.byref(code)),'worker exit')
        if code.value!=0:raise RuntimeError('worker SID self-check failed')
        a.reap(pi,already_terminated=True);pi=None
        for _ in range(100):
            if a.counts(job)==0 and not a.pids(job):break
            time.sleep(.05)
        if a.counts(job) or a.pids(job):raise RuntimeError('worker Job not zero')
        ok(a.close(job),'close worker Job');job=None;worker_dead=True
        selected=[r for r in f.granted if not r[2]][:2]
        if len(selected)!=2:raise RuntimeError('two fixture files needed')
        nonce=os.urandom(16).hex();sid=f.sidbytes(f.sid);grant=struct.pack('<BBHI',0,0,8+len(sid),0x001200a9)+sid
        rows=[]
        for i,(h,p,d,identity,before) in enumerate(selected):
            if classify(f,h,d,identity,before,grant)!='temporary':raise PermissionError('initial grant not exact')
            dup=P();ok(bind(a.k,'DuplicateHandle',B,P,P,P,C.POINTER(P),D,B,D)(a.current,h,a.current,C.byref(dup),0,True,2),'duplicate only exact owned object')
            duplicates.append(dup.value);rows.append({'handle':dup.value,'directory':d,'identity':list(identity),'owner':before[0].hex(),'group':before[1].hex(),'control':before[2],'acl':before[3].hex(),'index':i})
        si=subprocess.STARTUPINFO();si.lpAttributeList={'handle_list':duplicates}
        restoration_started=True
        child=subprocess.Popen([sys.executable,'-I','-S','-B',str(Path(__file__).resolve()),'--restorer'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,startupinfo=si,close_fds=True,creationflags=0x8)
        for h in duplicates:ok(a.close(h),'close parent duplicate')
        duplicates.clear()
        child.stdin.write(canonical({'nonce':nonce,'journal':str(journal),'rows':rows,'grant':grant.hex()})+b'\n');child.stdin.flush();child.stdin.close()
        r=bounded_read(child.stdout)
        if r!={'nonce':nonce,'phase':'applied-before-journal','index':1}:raise RuntimeError('exact interruption point not observed')
        child.kill();child.wait(timeout=10)
        # Independent observer already owns baseline and exact native handles.
        # Durable journal shows 1 completed row; actual DACL state shows 2.
        lines=journal.read_bytes().splitlines()
        first=record(0,selected[0][3],selected[0][4][3],'0'*64,'restored')
        if lines!=[canonical(first)]:raise PermissionError('journal durable prefix disagreement')
        observed={};selected_h={r[0] for r in selected}
        for h,p,d,identity,before in f.granted:observed[h]=classify(f,h,d,identity,before,grant)
        if {h for h,v in observed.items() if v=='baseline'}!=selected_h:raise PermissionError('unexpected observed partial restore state')
        previous=first['sha256'];second=record(1,selected[1][3],selected[1][4][3],previous,'observed-already-restored');append(journal,second,'ab');previous=second['sha256']
        # Do not replay either already-restored DACL. Restore every other
        # exact owned grant once using retained handle and original baseline.
        remaining=[r for r in f.granted if observed[r[0]]=='temporary']
        count=len(f.granted)
        for index,(h,p,d,identity,before) in enumerate(remaining,2):
            if classify(f,h,d,identity,before,grant)!='temporary':raise PermissionError('fresh expected grant changed')
            f.setacl(h,before[3])
            if classify(f,h,d,identity,before,grant)!='baseline':raise PermissionError('observer exact DACL restoration failed')
            row=record(index,identity,before[3],previous,'restored');append(journal,row,'ab');previous=row['sha256']
        # Cumulative chain and actual original descriptors independently checked.
        rows2=[json.loads(line) for line in journal.read_bytes().splitlines()]
        if len(rows2)!=count:raise RuntimeError('journal census mismatch')
        prev='0'*64
        for index,row in enumerate(rows2):
            if row['body']['index']!=index or row['body']['previous']!=prev or digest(canonical(row['body']))!=row['sha256']:raise PermissionError('journal chain mismatch')
            prev=row['sha256']
        for h,p,d,ident,before in f.granted:
            if classify(f,h,d,ident,before,grant)!='baseline':raise PermissionError('final baseline differs')
        f.granted.clear() # all exact baselines independently confirmed, no reapplication
        f.retire(True)
        print(json.dumps({'result':'PASS_PUBLIC_INTERRUPTED_RESTORATION','native_machine':hex(a.arch),'worker_zero_before_restore':True,'restorer_forced_exit':True,'journal_durable_rows_at_interrupt':1,'actual_baseline_rows_at_interrupt':2,'already_restored_rewritten':0,'observer_restored_remaining':len(remaining),'total_exact_baselines':count,'journal_chain_verified':True,'owned_profile_deleted':f.deleted,'model_executed':False},sort_keys=True),flush=True)
    finally:
        if child:
            if child.poll() is None:child.kill();child.wait(timeout=10)
            for stream in (child.stdin,child.stdout,child.stderr):stream.close()
        for h in duplicates:ok(a.close(h),'close untransferred duplicate')
        if job:
            if a.counts(job):ok(a.term(job,75),'stop exact job')
            if pi:a.reap(pi,already_terminated=True)
            for _ in range(100):
                if a.counts(job)==0 and not a.pids(job):break
                time.sleep(.05)
            worker_dead=a.counts(job)==0 and not a.pids(job)
            ok(a.close(job),'close exact Job')
        # Only before restoration starts may the original fixture routine
        # restore all. On ambiguous interrupted state, preserve evidence and
        # refuse further mutation; the hosted VM is disposable.
        if worker_dead and not restoration_started and (f.handles or f.owned):f.retire(True)
if __name__=='__main__':
    if len(sys.argv)==2 and sys.argv[1]=='--restorer':restorer()
    else:main(sys.argv[1],sys.argv[2])
