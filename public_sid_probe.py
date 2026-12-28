"""Public-only native Windows zero-capability token comparison fixture.
No private application, model, data, or host security modifications.
Three independent child cases, exact suspended parent SID verified each time.
"""
import ctypes as C,sys,os,re,json,subprocess,time,uuid
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from guardian_query_appcontainer import API,CAP,SIEX,PI,P,D,B,W,S,bind,ok,token_proof
from public_profile_fixture import Fixture,rc
CHILD=r'''
import ctypes as C,sys,re
P=C.c_void_p;D=C.c_uint32;B=C.c_int32;W=C.c_wchar_p
def bind(lib,n,r,*t):
 f=getattr(lib,n);f.restype=r;f.argtypes=t;return f
def ck(v):
 if not v:raise OSError(C.get_last_error())
 return v
k=C.WinDLL('kernel32.dll',winmode=0x800,use_last_error=True)
a=C.WinDLL('advapi32.dll',winmode=0x800,use_last_error=True)
current=bind(k,'GetCurrentProcess',P)();pm=C.c_ushort();nm=C.c_ushort()
ck(bind(k,'IsWow64Process2',B,P,C.POINTER(C.c_ushort),C.POINTER(C.c_ushort))(current,C.byref(pm),C.byref(nm)))
if pm.value or nm.value!=int(sys.argv[1],16):raise RuntimeError('native architecture mismatch')
t=P();ck(bind(a,'OpenProcessToken',B,P,D,C.POINTER(P))(current,8,C.byref(t)))
expected=P();result=1
try:
 info=bind(a,'GetTokenInformation',B,P,D,P,D,C.POINTER(D))
 flag=D();n=D();ck(info(t,29,C.byref(flag),4,C.byref(n)))
 if flag.value!=1:raise RuntimeError('not AppContainer')
 def dyn(kind):
  need=D();info(t,kind,None,0,C.byref(need))
  if not 1<=need.value<=65536:raise RuntimeError('token extent')
  b=C.create_string_buffer(need.value);ck(info(t,kind,b,need.value,C.byref(need)));return b
 if D.from_buffer(dyn(30)).value!=0:raise RuntimeError('unexpected capabilities')
 actual=dyn(31);a_sid=P.from_buffer(actual).value
 ck(bind(a,'IsValidSid',B,P)(a_sid))
 if len(sys.argv)!=3:result=42 # no expected SID is NOT a mismatch or a success
 else:
  s=sys.argv[2]
  if not re.fullmatch(r'S-1-15-2(?:-[0-9]{1,10}){7,12}',s):raise RuntimeError('unexpected SID format')
  ck(bind(a,'ConvertStringSidToSidW',B,W,C.POINTER(P))(s,C.byref(expected)))
  ck(bind(a,'IsValidSid',B,P)(expected))
  result=0 if bind(a,'EqualSid',B,P,P)(a_sid,expected) else 41
finally:
 if expected and bind(k,'LocalFree',P,P)(expected):raise RuntimeError('expected SID release')
 ck(bind(k,'CloseHandle',B,P)(t))
raise SystemExit(result)
'''
def spawn(a,job,fixture,expected):
    k=a.k;attrs=None;inited=False;pi=PI()
    init=bind(k,'InitializeProcThreadAttributeList',B,P,D,D,C.POINTER(S))
    update=bind(k,'UpdateProcThreadAttribute',B,P,D,S,P,S,P,P)
    length=S();init(None,2,0,C.byref(length))
    if not 1<=length.value<=65536:raise RuntimeError('attribute extent')
    try:
        attrs=C.create_string_buffer(length.value);ok(init(attrs,2,0,C.byref(length)),'init attributes');inited=True
        cap=CAP(fixture.sid,None,0,0);policy=D(1)
        ok(update(attrs,0,0x00020009,C.byref(cap),C.sizeof(cap),None,None),'zero capacity profile')
        ok(update(attrs,0,0x0002000e,C.byref(policy),C.sizeof(policy),None,None),'no children')
        si=SIEX();si.si.cb=C.sizeof(si);si.attributes=C.cast(attrs,P)
        folder=fixture.apppath
        env={'SystemRoot':os.environ['SystemRoot'],'WINDIR':os.environ['SystemRoot'],'LOCALAPPDATA':str(folder.parent.parent.parent),'TEMP':str(folder/'Temp'),'TMP':str(folder/'Temp')}
        envbuf=C.create_unicode_buffer('\0'.join(k+'='+v for k,v in sorted(env.items(),key=lambda x:x[0].casefold()))+'\0\0')
        exe=fixture.root/'pythonw.exe'
        args=[str(exe),'-I','-S','-B','-c',CHILD,hex(a.arch)]
        if expected is not None:args.append(expected)
        cmd=C.create_unicode_buffer(subprocess.list2cmdline(args))
        ok(a.create(str(exe),cmd,None,None,False,0x00080000|4|0x400|0x08000000,envbuf,str(exe.parent),C.byref(si),C.byref(pi)),'create suspended public child')
        try:
            ok(bind(k,'AssignProcessToJobObject',B,P,P)(job,pi.process),'assign exact job')
            if not a.contains(pi.process,job) or a.counts(job)!=1 or a.pids(job)!={pi.pid} or token_proof(a,pi.process,fixture.sid) is not True:raise PermissionError('parent suspended token/Job mismatch')
            if bind(k,'ResumeThread',D,P)(pi.thread)!=1:raise RuntimeError('unexpected resume')
            return pi
        except BaseException:a.reap(pi);raise
    finally:
        if inited:bind(k,'DeleteProcThreadAttributeList',None,P)(attrs)
def main(base,arch):
    a=API()
    if a.arch!=int(arch,16):raise PermissionError('unexpected native architecture')
    fixture=Fixture(a,Path(base),Path(sys.executable).parent)
    wrong=P();job=None;pi=None;zero=False
    try:
        fixture.prepare()
        expected=fixture.sid_text(fixture.sid)
        rc(bind(fixture.u,'DeriveAppContainerSidFromAppContainerName',C.c_int32,W,C.POINTER(P))('PublicUncreatedSid.'+uuid.uuid4().hex,C.byref(wrong)),'derive distinct uncreated SID')
        alternate=fixture.sid_text(wrong)
        if expected==alternate or bind(fixture.a,'EqualSid',B,P,P)(fixture.sid,wrong):raise RuntimeError('negative control not distinct')
        results=[]
        for label,value,code in [('match',expected,0),('wrong',alternate,41),('omitted',None,42)]:
            job=a.job(1,False)
            pi=spawn(a,job,fixture,value)
            if a.wait(pi.process,15000)!=0:raise RuntimeError('bounded child exit absent')
            got=D();ok(bind(a.k,'GetExitCodeProcess',B,P,C.POINTER(D))(pi.process,C.byref(got)),'exact child exit')
            a.reap(pi,already_terminated=True);pi=None
            for _ in range(100):
                if a.counts(job)==0 and not a.pids(job):break
                time.sleep(.05)
            if a.counts(job) or a.pids(job):raise RuntimeError('job retirement unconfirmed')
            ok(a.close(job),'close exact job');job=None
            if got.value!=code:raise RuntimeError('child comparison case '+label+' returned '+str(got.value))
            results.append({'case':label,'suspended_sid_matches':True,'child_sid_checked':value is not None,'child_sid_matches': True if label=='match' else False if label=='wrong' else None,'exit':got.value,'job_zero':True})
        zero=True;restored=len(fixture.granted);fixture.retire(zero)
        if not fixture.deleted:raise RuntimeError('profile not retired')
        print(json.dumps({'result':'PASS_PUBLIC_DUAL_SID_COMPARISON','native_machine':hex(a.arch),'cases':results,'acl_objects_restored':restored,'owned_profile_deleted':True,'model_executed':False},sort_keys=True),flush=True)
    finally:
        if job:
            if a.counts(job):ok(a.term(job,75),'stop exact job')
            if pi:a.reap(pi,already_terminated=True)
            for _ in range(100):
                if not a.counts(job) and not a.pids(job):break
                time.sleep(.05)
            zero=not a.counts(job) and not a.pids(job)
            ok(a.close(job),'close exact job')
        else:zero=True
        if wrong and fixture.sidfree(wrong):raise RuntimeError('distinct SID release')
        if fixture.handles or fixture.owned:fixture.retire(zero)
if __name__=='__main__':main(sys.argv[1],sys.argv[2])
