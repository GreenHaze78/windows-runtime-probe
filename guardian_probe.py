"""Public synthetic crash-retirement test; no application data, model, or installation.
The outer guardian alone owns the disposable profile, exact file and job handles.
The simulated controller and worker are deliberately inert native Python processes.
This tests controller loss, not guardian loss, and is not application acceptance.
"""
import ctypes as C, os, sys, time, json, uuid, struct, subprocess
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
    h=None;job=None;children=[];sid=P();owned=False;baseline=None;fid=None;changed=False;retired=False;deletion_attempted=False
    name='PublicFixture.'+uuid.uuid4().hex
    base=Path(base);base.mkdir(exist_ok=False)
    path=base/'fixture.bin'
    def log(event):
        with (base/'guardian-events.jsonl').open('a',encoding='utf-8') as out:
            out.write(json.dumps({'event':event},sort_keys=True)+'\n');out.flush();os.fsync(out.fileno())
    before_enum=listed(name)
    if before_enum:raise PermissionError('unique fixture profile unexpectedly present')
    try:
        sidtext=P();sd=P();rawuser=C.create_string_buffer(user_sid,len(user_sid))
        ok(bind(a,'ConvertSidToStringSidW',B,P,C.POINTER(P))(rawuser,C.byref(sidtext)),'owner SID text')
        try:
            owner_text=C.wstring_at(sidtext)
            ok(bind(a,'ConvertStringSecurityDescriptorToSecurityDescriptorW',B,W,D,C.POINTER(P),P)('D:P(A;;FA;;;SY)(A;;FA;;;'+owner_text+')',1,C.byref(sd),None),'explicit fresh fixture DACL')
            sa=SA(C.sizeof(SA),sd,False)
            h=bind(k,'CreateFileW',P,W,D,D,P,D,D,P)(str(path),0x40060080,1,C.byref(sa),1,0x200000,None)
            if h in (None,P(-1).value):raise OSError(C.get_last_error(),'fixture handle')
            data=b'public fixture bytes';written=D()
            ok(bind(k,'WriteFile',B,P,P,D,C.POINTER(D),P)(h,C.create_string_buffer(data),len(data),C.byref(written),None),'fixture write')
            if written.value!=len(data):raise RuntimeError('fixture short write')
            ok(bind(k,'FlushFileBuffers',B,P)(h),'fixture flush')
        finally:
            if sd and free(sd):raise RuntimeError('fresh descriptor release')
            if sidtext and free(sidtext):raise RuntimeError('SID text release')
        fid=identity(h);old=snap(h);writeacl(h,old[3]);baseline=snap(h)
        if baseline[:2]!=old[:2] or acl_entries(baseline[3])!=acl_entries(old[3]) or not baseline[2]&0x1000:raise PermissionError('normalization changed fixture semantics')
        log('profile_create_intent')
        rc(create(name,'Public synthetic fixture','Disposable guardian crash test',None,0,C.byref(sid)),'create fresh profile')
        owned=True
        raw=sidbytes(sid);folder=folder_for(sid);log('profile_created')
        during_enum=listed(name,raw)
        # Enumeration may omit a registered unpackaged profile: record rather than infer absence.
        if during_enum>1:raise RuntimeError('duplicate exact profile enumeration')
        basebuf=C.create_string_buffer(baseline[3],len(baseline[3]));replacement=P()
        ent=ACCESS(0x001200a9,1,0,TRUSTEE(None,0,0,0,sid))
        rc(bind(a,'SetEntriesInAclW',D,D,C.POINTER(ACCESS),P,C.POINTER(P))(1,C.byref(ent),basebuf,C.byref(replacement)),'build exact RX grant')
        try:
            grant=rawacl(replacement);actual=acl_entries(grant);extra=struct.pack('<BBHI',0,0,8+len(raw),0x001200a9)+raw
            if actual.count(extra)!=1:raise PermissionError('unexpected grant')
            actual.remove(extra)
            if actual!=acl_entries(baseline[3]):raise PermissionError('baseline ACE changed')
            log('grant_intent');changed=True;writeacl(h,grant);now=snap(h)
            if now[:3]!=baseline[:3] or acl_entries(now[3])!=acl_entries(grant):raise RuntimeError('grant mismatch')
        finally:
            if replacement and free(replacement):raise RuntimeError('grant release')
        log('grant_confirmed')
        job=ok(bind(k,'CreateJobObjectW',P,P,W)(None,None),'job')
        limits=LIMIT();limits.basic.flags=0x2000|0x8|0x200;limits.basic.active_limit=2;limits.jobmem=256*1024**2
        ok(bind(k,'SetInformationJobObject',B,P,C.c_int,P,D)(job,9,C.byref(limits),C.sizeof(limits)),'job limits')
        got=LIMIT();ok(query(job,9,C.byref(got),C.sizeof(got),None),'job limits readback')
        if got.basic.flags&limits.basic.flags!=limits.basic.flags or got.basic.active_limit!=2 or got.jobmem!=limits.jobmem:raise RuntimeError('job limits mismatch')
        createproc=bind(k,'CreateProcessW',B,W,W,P,P,B,D,P,W,C.POINTER(SI),C.POINTER(PI))
        def child():
            si=SI();si.cb=C.sizeof(si);pi=PI()
            cmd=C.create_unicode_buffer(subprocess.list2cmdline([sys.executable,'-I','-S','-B','-c','import time;time.sleep(90)']))
            ok(createproc(sys.executable,cmd,None,None,False,4|0x08000000,None,str(base),C.byref(si),C.byref(pi)),'create suspended inert process')
            children.append(pi)
            ok(bind(k,'AssignProcessToJobObject',B,P,P)(job,pi.process),'assign suspended')
            m=B();ok(bind(k,'IsProcessInJob',B,P,P,C.POINTER(B))(pi.process,job,C.byref(m)),'membership')
            if not m.value:raise RuntimeError('not in job')
            if bind(k,'ResumeThread',D,P)(pi.thread)==0xffffffff:raise OSError(C.get_last_error(),'resume')
            return pi
        controller=child();worker=child()
        before=census(job);print('PUBLIC_JOB_BEFORE',before.total,before.active,before.terminated,flush=True)
        if before.active!=2:raise RuntimeError('two live processes required')
        ok(kill(controller.process,73),'force controller termination')
        if wait(controller.process,10000)!=0 or wait(worker.process,0)!=258:raise RuntimeError('controller did not die independently')
        code=D();ok(bind(k,'GetExitCodeProcess',B,P,C.POINTER(D))(controller.process,C.byref(code)),'controller exit code')
        if code.value!=73:raise RuntimeError('controller forced exit differs')
        ok(close(controller.thread),'close terminated controller thread');controller.thread=None
        ok(close(controller.process),'close terminated controller process');controller.process=None
        for _ in range(100):
            if census(job).active==1:break
            time.sleep(.05)
        mid=census(job);print('PUBLIC_JOB_AFTER_CONTROLLER',mid.total,mid.active,mid.terminated,flush=True)
        if mid.active!=1:raise RuntimeError('independent remaining worker not proven')
        log('controller_dead_worker_alive')
        ok(term(job,74),'guardian terminates retained job')
        if wait(worker.process,10000)!=0:raise RuntimeError('worker not retired')
        ok(close(worker.thread),'close terminated worker thread');worker.thread=None
        ok(close(worker.process),'close terminated worker process');worker.process=None
        for _ in range(100):
            if census(job).active==0:break
            time.sleep(.05)
        final=census(job);print('PUBLIC_JOB_AFTER_WORKER',final.total,final.active,final.terminated,flush=True)
        if final.active!=0:raise RuntimeError('live job prevents restoration')
        log('job_zero')
        if identity(h)!=fid:raise RuntimeError('fixture identity changed')
        if snap(h)!=now:raise RuntimeError('unexpected descriptor changed')
        writeacl(h,baseline[3])
        if snap(h)!=baseline or identity(h)!=fid:raise RuntimeError('exact restore failed')
        changed=False;log('acl_restored');log('profile_delete_intent')
        deletion_attempted=True;rc(delete(name),'guardian deletes owned profile');owned=False
        for q in (folder,folder.parent):
            try:q.lstat()
            except FileNotFoundError:pass
            else:raise RuntimeError('profile folder still present')
        log('profile_deleted')
        after_enum=listed(name,raw)
        if after_enum:raise RuntimeError('owned name remains listed')
        retired=True;log('complete')
        print(json.dumps({'result':'PASS_PUBLIC_CONTROLLER_LOSS','native_machine':hex(n.value),'controller_forced_exit':True,'worker_alive_after_controller':True,'job_zero':True,'exact_acl_restored':True,'owned_profile_delete_success':True,'profile_folder_removed':True,'enumeration_before':before_enum,'enumeration_during':during_enum,'enumeration_after':after_enum,'appcontainer_worker_exercised':False,'guardian_death_qualified':False},sort_keys=True),flush=True)
    finally:
        # Fail closed: even on assertion failure, reap only handles created here.
        if job and census(job).active:ok(term(job,75),'stop exact owned job')
        for pi in children:
            if pi.process:
                if wait(pi.process,0)==258:ok(kill(pi.process,75),'stop owned inert child')
                if wait(pi.process,10000)!=0:raise RuntimeError('owned child still running')
                if pi.thread:ok(close(pi.thread),'close terminated thread');pi.thread=None
                ok(close(pi.process),'close terminated process');pi.process=None
        if job:
            for _ in range(100):
                if census(job).active==0:break
                time.sleep(.05)
            if census(job).active!=0:raise RuntimeError('unexpected active job')
        if h and changed and baseline is not None and identity(h)==fid:
            writeacl(h,baseline[3])
            if snap(h)!=baseline:raise RuntimeError('emergency fixture restoration failed')
        if owned and not deletion_attempted:rc(delete(name),'retire exact owned fixture profile')
        if sid and sidfree(sid):raise RuntimeError('SID release')
        if job:ok(close(job),'close job')
        if h and h!=P(-1).value:ok(close(h),'close fixture')
    if not retired:raise RuntimeError('not qualified')
if __name__=='__main__':
    if len(sys.argv)!=3:raise SystemExit(2)
    main(sys.argv[1],int(sys.argv[2],16))
