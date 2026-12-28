"""Public synthetic no-launch and partial-ownership fixture.
No product data, model, private source or installation. Reuses already-public
Win32 primitive bindings; tests generic state transitions, not private app acceptance.
All resources created here are disposable runner-local objects.
"""
import ctypes as C, os, sys, time, json, uuid, struct, subprocess, hashlib, msvcrt
from pathlib import Path
P=C.c_void_p; D=C.c_uint32; B=C.c_int32; W=C.c_wchar_p; S=C.c_size_t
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
class SA(C.Structure):
    _fields_=[('length',D),('descriptor',P),('inherit',B)]
class TRUSTEE(C.Structure):
    _fields_=[('multiple',P),('operation',C.c_int),('form',C.c_int),('type',C.c_int),('name',P)]
class ACCESS(C.Structure):
    _fields_=[('mask',D),('mode',C.c_int),('inherit',D),('trustee',TRUSTEE)]
class FINFO(C.Structure):
    _fields_=[('attrs',D),('times',D*6),('serial',D),('sizehi',D),('sizelo',D),('links',D),('indexhi',D),('indexlo',D)]
class COUNT_POINTER(C.Structure):
    _fields_=[('count',D),('pointer',P)]
class APP(C.Structure):
    _fields_=[('app_sid',P),('user_sid',P),('name',W),('display',W),('description',W),('capabilities',COUNT_POINTER),('binaries',COUNT_POINTER),('working',W),('package',W)]
def bind(lib,n,ret,*args):
    f=getattr(lib,n);f.restype=ret;f.argtypes=args;return f
def ok(v,label):
    if not v:raise OSError(C.get_last_error(),label)
    return v
def rc(v,label):
    if v!=0:raise OSError(int(v),label)
def acl_entries(raw):
    if len(raw)<8 or struct.unpack_from('<H',raw,2)[0]!=len(raw):raise ValueError('ACL extent')
    pos=8;out=[]
    for _ in range(struct.unpack_from('<H',raw,4)[0]):
        if pos+4>len(raw):raise ValueError('ACE header')
        n=struct.unpack_from('<H',raw,pos+2)[0]
        if n<4 or pos+n>len(raw):raise ValueError('ACE extent')
        out.append(raw[pos:pos+n]);pos+=n
    return out
def main(base,expected):
    if sys.platform!='win32' or C.sizeof(P)!=8:raise ValueError('Native 64-bit Windows only')
    k=C.WinDLL('kernel32',winmode=0x800,use_last_error=True);a=C.WinDLL('advapi32',winmode=0x800,use_last_error=True);u=C.WinDLL('userenv',winmode=0x800,use_last_error=True);fw=C.WinDLL('firewallapi',winmode=0x800,use_last_error=True);ole=C.WinDLL('ole32',winmode=0x800,use_last_error=True)
    current=bind(k,'GetCurrentProcess',P)();p=C.c_ushort();n=C.c_ushort()
    ok(bind(k,'IsWow64Process2',B,P,C.POINTER(C.c_ushort),C.POINTER(C.c_ushort))(current,C.byref(p),C.byref(n)),'arch')
    if p.value or n.value!=expected:raise PermissionError('Architecture mismatch')
    close=bind(k,'CloseHandle',B,P);free=bind(k,'LocalFree',P,P);sidfree=bind(a,'FreeSid',P,P)
    sidlen=bind(a,'GetLengthSid',D,P);sidvalid=bind(a,'IsValidSid',B,P)
    def sidbytes(s):
        ok(sidvalid(s),'valid SID');z=sidlen(s)
        if not 8<=z<=68:raise ValueError('SID length')
        return C.string_at(s,z)
    token=P()
    ok(bind(a,'OpenProcessToken',B,P,D,C.POINTER(P))(current,8,C.byref(token)),'current user token')
    try:
        gettoken=bind(a,'GetTokenInformation',B,P,C.c_int,P,D,C.POINTER(D))
        need=D();gettoken(token,1,None,0,C.byref(need))
        if not 1<=need.value<=65536:raise RuntimeError('token extent')
        user=C.create_string_buffer(need.value)
        ok(gettoken(token,1,user,need.value,C.byref(need)),'token user')
        user_sid=sidbytes(P.from_buffer(user).value)
    finally:ok(close(token),'close token')
    enum=bind(fw,'NetworkIsolationEnumAppContainers',D,D,C.POINTER(D),C.POINTER(C.POINTER(APP)))
    enumfree=bind(fw,'NetworkIsolationFreeAppContainers',D,C.POINTER(APP))
    def listed(name,raw=None):
        count=D();entries=C.POINTER(APP)()
        rc(enum(1,C.byref(count),C.byref(entries)),'enum')
        try:
            if count.value>100000 or count.value and not entries:raise RuntimeError('enum extent')
            result=0
            for i in range(count.value):
                row=entries[i]
                if row.name and row.name.casefold()==name.casefold():
                    if sidbytes(row.user_sid)!=user_sid or raw is not None and sidbytes(row.app_sid)!=raw:raise RuntimeError('same name different SID or user')
                    result+=1
            return result
        finally:
            if entries:rc(enumfree(entries),'free enumeration')
    get=bind(a,'GetSecurityInfo',D,P,C.c_int,D,C.POINTER(P),C.POINTER(P),C.POINTER(P),C.POINTER(P),C.POINTER(P))
    ctl=bind(a,'GetSecurityDescriptorControl',B,P,C.POINTER(C.c_ushort),C.POINTER(D))
    setacl=bind(a,'SetSecurityInfo',D,P,C.c_int,D,P,P,P,P)
    def rawacl(ptr):
        if not ptr:raise PermissionError('NULL ACL')
        size=struct.unpack('<H',C.string_at(ptr.value+2,2))[0]
        if not 8<=size<=65535:raise ValueError('ACL size')
        raw=C.string_at(ptr,size);acl_entries(raw);return raw
    def snap(h):
        owner=P();group=P();acl=P();sd=P();rc(get(h,1,7,C.byref(owner),C.byref(group),C.byref(acl),None,C.byref(sd)),'snapshot')
        try:
            c=C.c_ushort();rev=D();ok(ctl(sd,C.byref(c),C.byref(rev)),'control')
            return (sidbytes(owner),sidbytes(group),c.value&0x150c,rawacl(acl))
        finally:
            if sd and free(sd):raise RuntimeError('descriptor release')
    def writeacl(h,r):
        buf=C.create_string_buffer(r,len(r));ok(bind(a,'IsValidAcl',B,P)(buf),'valid ACL')
        rc(setacl(h,1,0x80000004,None,None,buf,None),'set protected DACL')
    info=bind(k,'GetFileInformationByHandle',B,P,C.POINTER(FINFO))
    def identity(h):
        z=FINFO();ok(info(h,C.byref(z)),'identity')
        if z.attrs&0x410 or z.links!=1:raise PermissionError('not ordinary single-link fixture')
        return (z.serial,z.indexhi,z.indexlo)
    create=bind(u,'CreateAppContainerProfile',C.c_int32,W,W,W,P,D,C.POINTER(P));delete=bind(u,'DeleteAppContainerProfile',C.c_int32,W)
    def folder_for(sid):
        x=P();f=P();ok(bind(a,'ConvertSidToStringSidW',B,P,C.POINTER(P))(sid,C.byref(x)),'SID text')
        try:
            rc(bind(u,'GetAppContainerFolderPath',C.c_int32,W,C.POINTER(P))(C.wstring_at(x),C.byref(f)),'folder')
            return Path(C.wstring_at(f))
        finally:
            if f:bind(ole,'CoTaskMemFree',None,P)(f)
            if x and free(x):raise RuntimeError('SID string release')
    query=bind(k,'QueryInformationJobObject',B,P,C.c_int,P,D,P)
    def census(job):
        q=ACCOUNTING();ok(query(job,1,C.byref(q),C.sizeof(q),None),'job accounting');return q
    wait=bind(k,'WaitForSingleObject',D,P,D)
    term=bind(k,'TerminateJobObject',B,P,D);kill=bind(k,'TerminateProcess',B,P,D)
    class Journal:
        def __init__(self,path):
            self.path=path;self.head='0'*64;self.seq=0
            with path.open('xb') as f:f.flush();os.fsync(f.fileno())
        @staticmethod
        def canon(v):return json.dumps(v,sort_keys=True,separators=(',',':')).encode('ascii')
        def append(self,event,**fields):
            row={'seq':self.seq,'prev':self.head,'event':event,**fields}
            digest=hashlib.sha256(self.canon(row)).hexdigest()
            with self.path.open('ab') as f:
                b=self.canon({**row,'sha256':digest})+b'\n'
                if f.write(b)!=len(b):raise RuntimeError('short journal write')
                f.flush();os.fsync(f.fileno())
            self.seq+=1;self.head=digest
        def validate(self,raw=None):
            raw=self.path.read_bytes() if raw is None else raw
            if not raw.endswith(b'\n') or len(raw)>1024**2:raise PermissionError('journal extent')
            head='0'*64;rows=[]
            for i,line in enumerate(raw.splitlines()):
                def unique(pairs):
                    d=dict(pairs)
                    if len(d)!=len(pairs):raise PermissionError('duplicate journal key')
                    return d
                row=json.loads(line,object_pairs_hook=unique);sig=row.pop('sha256')
                if self.canon({**row,'sha256':sig})!=line:raise PermissionError('noncanonical journal record')
                if row['seq']!=i or row['prev']!=head or hashlib.sha256(self.canon(row)).hexdigest()!=sig:raise PermissionError('journal chain mismatch')
                head=sig;rows.append(row)
            if self.seq!=len(rows) or self.head!=head:raise PermissionError('journal end mismatch')
            return rows
    class NoLaunch(RuntimeError):pass
    class Lifecycle:
        def __init__(self):self.attempted=False;self.inert_refusal=False;self.closed=False
        def begin(self,check,launch):
            try:check()
            except BaseException as e:
                self.inert_refusal=True
                raise NoLaunch('refused before native factory') from e
            self.attempted=True;return launch()
        def retire(self):
            if self.attempted or not self.inert_refusal:raise PermissionError('unverified native creation')
            self.closed=True
    class PipeOwner:
        """Generic ownership state. Fault returns are injected, not OS claims."""
        def __init__(self):
            self.known={};self.attempted=set();self.pending_crt={};self.unknown=False;self.closed=False
        def add(self,h):self.known[h]=True
        def release(self,h,call):
            if h not in self.known:return
            if h in self.attempted:raise RuntimeError('prior close uncertain')
            self.attempted.add(h)
            if not call(h):raise OSError('synthetic native close refusal')
            del self.known[h];self.attempted.remove(h)
        def retire(self,call):
            errors=[]
            for h in tuple(self.known):
                try:self.release(h,call)
                except Exception as e:errors.append(e)
            if errors or self.pending_crt or self.unknown:raise RuntimeError('partial ownership not retired')
            self.closed=True
    def desc_digest(desc):
        return hashlib.sha256(b'|'.join((desc[0],desc[1],desc[2].to_bytes(2,'little'),desc[3]))).hexdigest()
    base=Path(base);base.mkdir(exist_ok=False)
    count=24
    objects=[];owned=False;sid=P();delete_attempted=False;retired=False;sid_release_attempted=False
    name='PublicFixture.'+uuid.uuid4().hex
    before=listed(name)
    if before:raise PermissionError('random fixture profile already present')
    journal=Journal(base/'events.jsonl')
    # Independent pregrant binding contains only generic fixture identities
    # and baseline descriptor digests, never application paths or credentials.
    receipt=None;receipt_pin=None
    try:
        journal.append('begin',count=count)
        sidtext=P();sd=P();rawuser=C.create_string_buffer(user_sid,len(user_sid))
        ok(bind(a,'ConvertSidToStringSidW',B,P,C.POINTER(P))(rawuser,C.byref(sidtext)),'owner SID text')
        try:
            owner_text=C.wstring_at(sidtext)
            ok(bind(a,'ConvertStringSecurityDescriptorToSecurityDescriptorW',B,W,D,C.POINTER(P),P)('D:P(A;;FA;;;SY)(A;;FA;;;'+owner_text+')',1,C.byref(sd),None),'fresh fixture DACL')
            sa=SA(C.sizeof(SA),sd,False)
            for x in range(count):
                path=base/f'item-{x:03}.bin'
                h=bind(k,'CreateFileW',P,W,D,D,P,D,D,P)(str(path),0x40060080,1,C.byref(sa),1,0x200000,None)
                if h in (None,P(-1).value):raise OSError(C.get_last_error(),'fresh fixture handle')
                row={'h':h,'key':x,'changed':False,'base':None,'id':None,'close_attempted':False};objects.append(row)
                data=f'public fixture {x}'.encode();written=D()
                ok(bind(k,'WriteFile',B,P,P,D,C.POINTER(D),P)(h,C.create_string_buffer(data),len(data),C.byref(written),None),'fixture write')
                if written.value!=len(data):raise RuntimeError('fixture short write')
                ok(bind(k,'FlushFileBuffers',B,P)(h),'fixture flush')
                fid=identity(h);old=snap(h);writeacl(h,old[3]);baseline=snap(h)
                if baseline[:2]!=old[:2] or acl_entries(baseline[3])!=acl_entries(old[3]) or not baseline[2]&0x1000:raise PermissionError('normalization changed semantics')
                row['base']=baseline;row['id']=fid
                journal.append('pin_object',key=x,identity=list(fid),baseline=desc_digest(baseline))
        finally:
            if sd and free(sd):raise RuntimeError('descriptor release')
            if sidtext and free(sidtext):raise RuntimeError('SID text release')
        receipt=Journal.canon({'format':1,'objects':[{'key':r['key'],'identity':list(r['id']),'baseline':desc_digest(r['base'])} for r in objects],'head':journal.head})
        receipt_pin=hashlib.sha256(receipt).hexdigest()
        with (base/'receipt.json').open('xb') as f:
            if f.write(receipt)!=len(receipt):raise RuntimeError('short receipt')
            f.flush();os.fsync(f.fileno())
        if (base/'receipt.json').read_bytes()!=receipt or hashlib.sha256(receipt+b'!').hexdigest()==receipt_pin:raise PermissionError('receipt readback')
        journal.append('profile_intent')
        rc(create(name,'Public synthetic fixture','Disposable no-launch test',None,0,C.byref(sid)),'create exact fresh profile')
        owned=True;raw=sidbytes(sid);folder=folder_for(sid)
        journal.append('profile_created',profile_sid_sha256=hashlib.sha256(raw).hexdigest(),receipt_sha256=receipt_pin)
        during=listed(name,raw)
        if during>1:raise RuntimeError('duplicate profile')
        for row in objects:
            h=row['h'];baseline=row['base']
            if snap(h)!=baseline or identity(h)!=row['id']:raise PermissionError('baseline changed before grant')
            basebuf=C.create_string_buffer(baseline[3],len(baseline[3]));replacement=P()
            ent=ACCESS(0x001200a9,1,0,TRUSTEE(None,0,0,0,sid))
            rc(bind(a,'SetEntriesInAclW',D,D,C.POINTER(ACCESS),P,C.POINTER(P))(1,C.byref(ent),basebuf,C.byref(replacement)),'exact RX grant')
            try:
                grant=rawacl(replacement);actual=acl_entries(grant);extra=struct.pack('<BBHI',0,0,8+len(raw),0x001200a9)+raw
                if actual.count(extra)!=1:raise PermissionError('grant ACE mismatch')
                actual.remove(extra)
                if actual!=acl_entries(baseline[3]):raise PermissionError('prior ACE differs')
                journal.append('grant_intent',key=row['key'],baseline=desc_digest(baseline))
                row['changed']=True;writeacl(h,grant);now=snap(h)
                if now[:3]!=baseline[:3] or acl_entries(now[3])!=acl_entries(grant):raise RuntimeError('grant readback')
                row['granted']=now
                journal.append('grant_confirmed',key=row['key'],granted=desc_digest(now))
            finally:
                if replacement and free(replacement):raise RuntimeError('grant release')
        # Inject below-floor RAM reading; do not consume memory or claim
        # actual runner pressure. Native ACL grants and restores are real.
        launch_calls=[];life=Lifecycle()
        def guard():
            available=7*1024**3
            if available<8*1024**3:raise MemoryError('injected below-floor RAM')
        try:life.begin(guard,lambda:launch_calls.append('unexpected'))
        except NoLaunch:pass
        else:raise RuntimeError('no-launch test unexpectedly admitted')
        if not life.inert_refusal or life.attempted or launch_calls:raise RuntimeError('native invocation after prelaunch refusal')
        life.retire()
        journal.append('no_launch_confirmed',receipt_sha256=receipt_pin)
        # An ambiguous factory failure must not become a no-launch success.
        ambiguous=Lifecycle()
        try:ambiguous.begin(lambda:None,lambda:(_ for _ in ()).throw(OSError('injected factory failure')))
        except OSError:pass
        else:raise RuntimeError('factory fault not observed')
        try:ambiguous.retire()
        except PermissionError:pass
        else:raise RuntimeError('false retirement after ambiguous factory failure')
        # Reconfirm exact binding and durable chain before real ACL changes.
        if hashlib.sha256((base/'receipt.json').read_bytes()).hexdigest()!=receipt_pin:raise PermissionError('receipt mismatch')
        chain=journal.validate()
        if sum(r['event']=='grant_confirmed' for r in chain)!=count:raise RuntimeError('incomplete grant journal')
        corrupt=journal.path.read_bytes().replace(b'grant_confirmed',b'grant_corrupted',1)
        try:journal.validate(corrupt)
        except PermissionError:pass
        else:raise RuntimeError('tampered journal accepted')
        for row in reversed(objects):
            h=row['h']
            if identity(h)!=row['id'] or snap(h)!=row['granted']:raise PermissionError('restoration identity/descriptor changed')
            writeacl(h,row['base'][3])
            if snap(h)!=row['base'] or identity(h)!=row['id']:raise RuntimeError('exact ACL restoration failed')
            row['changed']=False;journal.append('restored',key=row['key'],baseline=desc_digest(row['base']))
        journal.append('profile_delete_intent')
        delete_attempted=True;rc(delete(name),'delete exact owned fixture profile');owned=False
        for q in (folder,folder.parent):
            try:q.lstat()
            except FileNotFoundError:pass
            else:raise RuntimeError('owned profile folder present')
        if listed(name,raw):raise RuntimeError('owned profile still listed')
        journal.append('profile_deleted')
        saved=json.loads((base/'receipt.json').read_bytes())
        if saved['objects']!=[{'key':r['key'],'identity':list(identity(r['h'])),'baseline':desc_digest(snap(r['h']))} for r in objects]:
            raise PermissionError('post-restoration receipt baseline differs')
        # Actual native pipe acquisition with injected uncertainty. A separate
        # fixture cleanup owner holds the original raw handles, and checks
        # that they are still live before closing them exactly once.
        getflags=bind(k,'GetHandleInformation',B,P,C.POINTER(D));gettype=bind(k,'GetFileType',D,P)
        createpipe=bind(k,'CreatePipe',B,C.POINTER(P),C.POINTER(P),C.POINTER(SA),D)
        def pipe_pair():
            r=P();w=P();sa=SA(C.sizeof(SA),None,False)
            ok(createpipe(C.byref(r),C.byref(w),C.byref(sa),0),'actual anonymous pipe creation')
            if not r or not w or r.value==w.value:raise RuntimeError('ambiguous native pipe identity')
            try:
                if gettype(r)!=3 or gettype(w)!=3:raise RuntimeError('pipe type')
                return r.value,w.value
            except BaseException:
                # Both handles came from one positively successful native call.
                errors=[]
                for h in (r.value,w.value):
                    try:ok(close(h),'close rejected exact pipe end')
                    except BaseException as e:errors.append(e)
                if errors:raise RuntimeError('rejected native pipe cleanup incomplete') from errors[0]
                raise
        p=PipeOwner();r,w=pipe_pair();p.add(r);p.add(w);actual_owned={r,w};close_calls=[];actual_close_attempted=set()
        def injected_close(h):
            close_calls.append(h)
            if h==r:return False
            actual_close_attempted.add(h);ok(close(h),'close known pipe end');actual_owned.remove(h);return True
        try:
            try:p.retire(injected_close)
            except RuntimeError:pass
            else:raise RuntimeError('false close success')
            if p.closed or r not in p.known or w in p.known:raise RuntimeError('partial pipe ownership lost')
            try:p.retire(injected_close)
            except RuntimeError:pass
            else:raise RuntimeError('ambiguous close accepted')
            if close_calls.count(r)!=1:raise RuntimeError('ambiguous handle close retried')
        finally:
            for h in actual_owned-actual_close_attempted:
                flags=D();ok(getflags(h,C.byref(flags)),'independent fixture live handle')
                ok(close(h),'independent fixture cleanup, no ambiguous native close occurred')
        # Simulate loss of pipe factory immediately after genuine acquisition.
        p=PipeOwner();r,w=pipe_pair();p.add(r);p.add(w);p.unknown=True
        try:
            try:p.retire(lambda h:ok(close(h),'close confirmed pair after injected factory fault'))
            except RuntimeError:pass
            else:raise RuntimeError('ambiguous pipe construction claimed retired')
            if p.closed or p.known:raise RuntimeError('known pipe ends not retired')
        finally:
            for h in p.known:
                if h not in p.attempted:ok(close(h),'independent untouched fixture fallback')
        # Real fresh empty Job and query-only duplicate: a pipe factory may
        # fail before launching a process. The no-breakaway Job is independent
        # of the duplicate and nothing is ever assigned to it in this case.
        job=ok(bind(k,'CreateJobObjectW',P,P,W)(None,None),'fresh synthetic outer job')
        duplicate=P();dup_owned=False
        try:
            limit=LIMIT();limit.basic.flags=0x2000|0x200|0x8;limit.basic.active_limit=2;limit.jobmem=256*1024**2
            ok(bind(k,'SetInformationJobObject',B,P,C.c_int,P,D)(job,9,C.byref(limit),C.sizeof(limit)),'exact synthetic outer limit')
            got=LIMIT();ok(query(job,9,C.byref(got),C.sizeof(got),None),'outer limit readback')
            if got.basic.flags!=limit.basic.flags or got.basic.active_limit!=2 or got.jobmem!=limit.jobmem:raise RuntimeError('outer Job limits differ')
            ok(bind(k,'DuplicateHandle',B,P,P,P,C.POINTER(P),D,B,D)(current,job,current,C.byref(duplicate),0x4,True,0),'actual query-only duplicate')
            dup_owned=True
            if census(duplicate).active!=0 or census(job).active!=0:raise RuntimeError('unexpected synthetic process')
            owner=PipeOwner();owner.add(duplicate.value);dup_owned=False
            try:
                pr,pw=pipe_pair();owner.add(pr);owner.add(pw);owner.unknown=True
                try:owner.retire(lambda h:ok(close(h),'known partial job/pipe owner closure'))
                except RuntimeError:pass
                else:raise RuntimeError('partial constructor claimed retired')
                if owner.known or owner.closed:raise RuntimeError('partial constructor ownership not proven')
            finally:
                for h in tuple(owner.known):
                    if h not in owner.attempted:ok(close(h),'independent untouched synthetic cleanup')
            if census(job).active!=0:raise RuntimeError('unexpected process in fresh job')
        finally:
            if dup_owned:ok(close(duplicate),'close exact remaining query duplicate')
            ok(close(job),'close exact empty job')
        # Real CRT fd transfer, inject fdopen constructor failure without
        # doing an actual ambiguous os.close; independent witness recovers
        # the known-open descriptor directly, not an arbitrary descriptor.
        p=PipeOwner();r,w=pipe_pair();p.add(r);p.add(w);fd=None
        try:
            fd=msvcrt.open_osfhandle(r,os.O_BINARY|os.O_RDONLY)
            if fd<0:fd=None;raise RuntimeError('actual CRT ownership transfer failed')
            del p.known[r];p.pending_crt[fd]=r
            if msvcrt.get_osfhandle(fd)!=r:raise RuntimeError('exact CRT descriptor identity differs')
            try:p.retire(lambda h:ok(close(h),'close other pipe end'))
            except RuntimeError:pass
            else:raise RuntimeError('partial stream transfer claimed complete')
            if p.closed or p.pending_crt!={fd:r}:raise RuntimeError('partial CRT descriptor lost')
        finally:
            if fd is not None:
                if msvcrt.get_osfhandle(fd)!=r:raise RuntimeError('independent descriptor identity mismatch')
                os.close(fd)
            for h in tuple(p.known):
                if h not in p.attempted:ok(close(h),'independent untouched raw pipe fixture cleanup')
        # No completion record before all confirmed object handles are
        # closed and the owned profile SID is freed. Never repeat uncertain
        # actual CloseHandle calls (injected refusal above never called it).
        for row in reversed(objects):
            row['close_attempted']=True
            ok(close(row['h']),'close exact restored fixture object')
            row['h']=None;journal.append('object_closed',key=row['key'])
        sid_release_attempted=True
        if sidfree(sid):raise RuntimeError('SID release')
        sid.value=None
        journal.append('complete')
        rows=journal.validate()
        actual=[r['key'] for r in rows if r['event']=='restored']
        if actual!=list(reversed(range(count))) or any(r['changed'] or r['h'] is not None for r in objects) or sum(r['event']=='object_closed' for r in rows)!=count:raise RuntimeError('incomplete reverse retirement')
        retired=True
    finally:
        errors=[]
        for row in reversed(objects):
            h=row['h']
            if h is None:continue
            try:
                if row['changed'] and row['base'] is not None:
                    if identity(h)!=row['id']:raise RuntimeError('emergency object identity differs')
                    writeacl(h,row['base'][3])
                    if snap(h)!=row['base']:raise RuntimeError('emergency exact ACL restoration failed')
                    row['changed']=False
                if row['close_attempted']:raise RuntimeError('prior native close unverified')
                row['close_attempted']=True;ok(close(h),'close exact emergency fixture object');row['h']=None
            except BaseException as e:errors.append(e)
        if owned and not delete_attempted and not any(r['changed'] for r in objects):
            try:rc(delete(name),'retire exact owned fixture profile')
            except BaseException as e:errors.append(e)
        if sid and not sid_release_attempted:
            try:
                if sidfree(sid):raise RuntimeError('SID release')
            except BaseException as e:errors.append(e)
        if errors:raise RuntimeError('public exact cleanup incomplete') from errors[0]
    if not retired:raise RuntimeError('public fixture incomplete')
    print(json.dumps({'result':'PASS_PUBLIC_NO_LAUNCH_AND_PARTIAL_OWNERSHIP','native_machine':hex(n.value),'real_acl_grants':count,'real_acl_restored':count,'exact_profile_absent':True,'ram_refusal_injected':True,'native_launch_called':False,'false_retirement_refused':True,'native_pipe_creation_exercised':True,'real_empty_job_query_duplicate_exercised':True,'uncertain_close_injected':True,'partial_crt_transfer_exercised':True,'journal_chain_valid':True,'tampered_journal_refused':True,'receipt_binding_verified':True,'guardian_death_qualified':False,'private_application_qualified':False},sort_keys=True),flush=True)
if __name__=='__main__':
    if len(sys.argv)!=3:raise SystemExit(2)
    main(sys.argv[1],int(sys.argv[2],16))
