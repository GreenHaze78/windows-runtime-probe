"""Public-only creation-time AppContainer Job LIST test; no model/private data.
Uses only existing signed embedded CPython and native Windows System32 APIs.
"""
import ctypes as C,json,os,sys,subprocess,uuid,time
from pathlib import Path
from contextlib import ExitStack
P=C.c_void_p; D=C.c_uint32; S=C.c_size_t; B=C.c_int32; W=C.c_wchar_p
INVALID=P(-1).value; MARK=b'public-synthetic-readonly-section-v1'
class SA(C.Structure):
    _fields_=[('length',D),('descriptor',P),('inherit',B)]
class SI(C.Structure):
    _fields_=[('cb',D),('reserved',W),('desktop',W),('title',W),
      *[(n,D) for n in ('x','y','xsize','ysize','xcount','ycount','fill','flags')],
      ('show',C.c_ushort),('reserved2len',C.c_ushort),('reserved2',P),
      ('stdin',P),('stdout',P),('stderr',P)]
class SIEX(C.Structure):
    _fields_=[('si',SI),('attributes',P)]
class PI(C.Structure):
    _fields_=[('process',P),('thread',P),('pid',D),('tid',D)]
class CAP(C.Structure):
    _fields_=[('sid',P),('capabilities',P),('count',D),('reserved',D)]
class BASIC_LIMIT(C.Structure):
    _fields_=[('process_time',C.c_int64),('job_time',C.c_int64),('flags',D),
      ('min_ws',S),('max_ws',S),('active_limit',D),('affinity',S),('priority',D),('scheduling',D)]
class EXT_LIMIT(C.Structure):
    _fields_=[('basic',BASIC_LIMIT),('io',C.c_uint64*6),
      ('processmem',S),('jobmem',S),('peakprocessmem',S),('peakjobmem',S)]
class ACCOUNTING(C.Structure):
    _fields_=[('total_user',C.c_int64),('total_kernel',C.c_int64),('period_user',C.c_int64),('period_kernel',C.c_int64),
      ('faults',D),('total',D),('active',D),('terminated',D)]
def bind(lib,n,restype,*argtypes):
    f=getattr(lib,n); f.restype=restype; f.argtypes=argtypes; return f
def require(x,where):
    if not x: raise OSError(C.get_last_error(),where)
    return x
def api():
    if sys.platform!='win32' or C.sizeof(P)!=8:raise RuntimeError('Native Windows 64-bit required')
    k=C.WinDLL('kernel32.dll',winmode=0x800,use_last_error=True)
    current=bind(k,'GetCurrentProcess',P)()
    process_machine=C.c_ushort();native_machine=C.c_ushort()
    require(bind(k,'IsWow64Process2',B,P,C.POINTER(C.c_ushort),C.POINTER(C.c_ushort))(current,C.byref(process_machine),C.byref(native_machine)),'native architecture')
    wanted={'X64':0x8664,'ARM64':0xaa64}.get(os.environ.get('RUNNER_ARCH'))
    if process_machine.value or native_machine.value!=wanted:raise RuntimeError('Expected actual native runner architecture')
    return k,C.WinDLL('advapi32.dll',winmode=0x800,use_last_error=True),C.WinDLL('userenv.dll',winmode=0x800,use_last_error=True)
def token_info(a,k,process,expected=None):
    token=P();require(bind(a,'OpenProcessToken',B,P,D,C.POINTER(P))(process,8,C.byref(token)),'OpenProcessToken')
    close=bind(k,'CloseHandle',B,P); info=bind(a,'GetTokenInformation',B,P,D,P,D,C.POINTER(D))
    try:
        flag=D();n=D();require(info(token,29,C.byref(flag),4,C.byref(n)),'TokenIsAppContainer')
        if flag.value!=1:raise RuntimeError('Expected actual AppContainer token')
        def dynamic(kind):
            need=D(); info(token,kind,None,0,C.byref(need))
            if not 1<=need.value<=65536: raise RuntimeError('Unexpected token information size')
            buf=C.create_string_buffer(need.value)
            require(info(token,kind,buf,need.value,C.byref(need)),'GetTokenInformation variable')
            return buf
        data=dynamic(30);count=D.from_buffer(data).value
        if count!=0:raise RuntimeError('Unexpected capabilities')
        if expected:
            data=dynamic(31);actual=P.from_buffer(data).value
            require(bind(a,'EqualSid',B,P,P)(actual,expected),'Exact AppContainer SID')
        return {'appcontainer':True,'capability_count':count,'sid_matches':bool(expected)}
    finally:require(close(token),'Close token')
def profile_environment(system_root, appdata, seed=None):
    root=Path(appdata)
    if not root.is_absolute() or '\0' in str(root) or '\0' in system_root or (seed is not None and (not Path(seed).is_absolute() or '\0' in seed)):raise RuntimeError('Invalid AppContainer directory')
    temp=str(root/'Temp')
    # The native reroute appends Packages/<profile>/AC to the local-data seed.
    env={'SystemRoot':system_root,'WINDIR':system_root,'LOCALAPPDATA':seed if seed is not None else str(root),'TEMP':temp,'TMP':temp}
    return '\0'.join(k+'='+v for k,v in sorted(env.items(),key=lambda item:item[0].casefold()))+'\0\0'

def main(public_root):
 k,a,u=api();root=Path(public_root);root.mkdir()
 app=Path(sys.executable).parent;exe=app/'pythonw.exe';stage=app.parent
 if not exe.is_file():raise PermissionError('Exact qualified GUI sibling required')
 close=bind(k,'CloseHandle',B,P);wait=bind(k,'WaitForSingleObject',D,P,D)
 create=bind(u,'CreateAppContainerProfile',C.c_int32,W,W,W,P,D,C.POINTER(P))
 delete=bind(u,'DeleteAppContainerProfile',C.c_int32,W)
 profile='PublicJobList.'+uuid.uuid4().hex;sid=P()
 if create(profile,'Public creation-time job probe','Temporary zero capability',None,0,C.byref(sid))!=0 or not sid:raise RuntimeError('Fresh public profile refused')
 folder=None
 try:
  s=W();require(bind(a,'ConvertSidToStringSidW',B,P,C.POINTER(W))(sid,C.byref(s)),'SID string')
  try:sidtext=s.value
  finally:bind(k,'LocalFree',P,P)(C.cast(s,P))
  f=P()
  if bind(u,'GetAppContainerFolderPath',C.c_int32,W,C.POINTER(P))(sidtext,C.byref(f))!=0 or not f:raise RuntimeError('Profile path')
  try:folder=Path(C.wstring_at(f))
  finally:bind(C.WinDLL('ole32.dll',winmode=0x800),'CoTaskMemFree',None,P)(f)
  # Only fresh public disposable staging directories are granted. No user
  # profile/host files or security policy modified; wrapper deletes scratch.
  icacls=Path(os.environ['SystemRoot'])/'System32/icacls.exe'
  subprocess.run([str(icacls),str(stage),'/grant',f'*{sidtext}:(RX)','/Q'],check=True,capture_output=True,timeout=10)
  subprocess.run([str(icacls),str(app),'/grant',f'*{sidtext}:(OI)(CI)(RX)','/Q'],check=True,capture_output=True,timeout=10)
  if folder.name.casefold()!='ac' or folder.parent.parent.name.casefold()!='packages':raise RuntimeError('Exact container environment path')
  env=C.create_unicode_buffer(profile_environment(os.environ['SystemRoot'],str(folder),str(folder.parent.parent.parent)))
  for suspended_only in (False,True):
   with ExitStack() as st:
    job=bind(k,'CreateJobObjectW',P,P,W)(None,None);require(job,'Create private job')
    live_job=[job]
    def close_job():
     if live_job[0]:require(close(live_job[0]),'Close Job handle');live_job[0]=None
    st.callback(close_job)
    flags=D();require(bind(k,'GetHandleInformation',B,P,C.POINTER(D))(job,C.byref(flags)),'Job handle flags')
    if flags.value&1:raise PermissionError('Job handle must be noninheritable')
    wanted=EXT_LIMIT();wanted.basic.flags=0x2000|0x8|0x100;wanted.basic.active_limit=1;wanted.processmem=256*1024**2
    require(bind(k,'SetInformationJobObject',B,P,C.c_int,P,D)(job,9,C.byref(wanted),C.sizeof(wanted)),'Exact job limits')
    sa=SA(C.sizeof(SA),None,1);pipes=[];handles=[]
    def close_pipes():
     for h in reversed(handles):require(close(h),'Close public pipe')
    st.callback(close_pipes)
    for parent_reads in (False,True,True):
     x=P();y=P();require(bind(k,'CreatePipe',B,C.POINTER(P),C.POINTER(P),C.POINTER(SA),D)(C.byref(x),C.byref(y),C.byref(sa),0),'Create ordinary pipe')
     parent,child=(x.value,y.value) if parent_reads else (y.value,x.value)
     handles.extend((parent,child))
     require(bind(k,'SetHandleInformation',B,P,D,D)(parent,1,0),'Parent pipe noninherit')
     pipes.append((parent,child))
    si=SIEX();si.si.cb=C.sizeof(si);si.si.flags=0x100;si.si.stdin=pipes[0][1];si.si.stdout=pipes[1][1];si.si.stderr=pipes[2][1]
    init=bind(k,'InitializeProcThreadAttributeList',B,P,D,D,C.POINTER(S));update=bind(k,'UpdateProcThreadAttribute',B,P,D,S,P,S,P,P);destroy=bind(k,'DeleteProcThreadAttributeList',None,P)
    length=S();init(None,4,0,C.byref(length))
    if not 1<=length.value<=65536:raise RuntimeError('Attribute size')
    attrs=C.create_string_buffer(length.value);require(init(attrs,4,0,C.byref(length)),'Initialize four attributes');live_attrs=[True]
    def close_attrs():
     if live_attrs[0]:destroy(attrs);live_attrs[0]=False
    st.callback(close_attrs)
    cap=CAP(sid,None,0,0);exact_handles=(P*3)(*[x[1] for x in pipes]);child_policy=D(1);jobs=(P*1)(job)
    for tag,value in ((0x00020009,cap),(0x00020002,exact_handles),(0x0002000e,child_policy),(0x0002000d,jobs)):
     require(update(attrs,0,tag,C.byref(value),C.sizeof(value),None,None),'Exact job/capability/handle attribute')
    si.attributes=C.cast(attrs,P);pi=PI()
    cmd=C.create_unicode_buffer(subprocess.list2cmdline([str(exe),'-I','-S','-B','-c','import sys; sys.exit(0)']))
    require(bind(k,'CreateProcessW',B,W,W,P,P,B,D,P,W,C.POINTER(SIEX),C.POINTER(PI))(str(exe),cmd,None,None,True,0x00080000|4|0x400|0x08000000,env,str(app),C.byref(si),C.byref(pi)),'Create suspended AppContainer with Job LIST')
    def close_process():
     if wait(pi.process,0)!=0:
      require(bind(k,'TerminateProcess',B,P,D)(pi.process,1),'Terminate retained synthetic process')
      if wait(pi.process,5000)!=0:raise RuntimeError('Process exit unconfirmed')
     require(close(pi.thread),'Close child thread');require(close(pi.process),'Close child process')
    st.callback(close_process)
    close_attrs()
    member=B();require(bind(k,'IsProcessInJob',B,P,P,C.POINTER(B))(pi.process,job,C.byref(member)),'Actual pre-resume job membership')
    q=bind(k,'QueryInformationJobObject',B,P,C.c_int,P,D,P);actual=EXT_LIMIT();acct=ACCOUNTING()
    require(q(job,9,C.byref(actual),C.sizeof(actual),None),'Exact job limit readback')
    require(q(job,1,C.byref(acct),C.sizeof(acct),None),'Pre-resume job accounting')
    if not member.value or actual.basic.flags!=wanted.basic.flags or actual.basic.active_limit!=1 or actual.processmem!=wanted.processmem or acct.active!=1:raise PermissionError('Actual creation-time policy mismatch')
    print('PUBLIC_JOB_LIST_PRE_RESUME_MEMBERSHIP '+json.dumps(token_info(a,k,pi.process,sid)),flush=True)
    if suspended_only:
     close_job()
     if wait(pi.process,5000)!=0:raise RuntimeError('Last job-handle close did not terminate suspended process')
     print('PUBLIC_JOB_LIST_KILL_ON_CLOSE_SUSPENDED_EXIT_PASS',flush=True)
    else:
     if bind(k,'ResumeThread',D,P)(pi.thread)!=1:raise RuntimeError('Unexpected suspended initial thread')
     if wait(pi.process,8000)!=0:raise RuntimeError('Generic child did not exit')
     code=D();require(bind(k,'GetExitCodeProcess',B,P,C.POINTER(D))(pi.process,C.byref(code)),'Exit code')
     for attempt in range(101):
      require(q(job,1,C.byref(acct),C.sizeof(acct),None),'Actual zero accounting')
      if acct.active==0:break
      time.sleep(.05)
     print('PUBLIC_JOB_LIST_EXIT_WITNESS',hex(code.value),acct.active,flush=True)
     if code.value!=0 or acct.active!=0:raise RuntimeError('Actual child/Job zero failure')
     print('PUBLIC_JOB_LIST_RESUMED_EXIT_AND_ZERO_PASS',flush=True)
 finally:
  if delete(profile)!=0 or (folder is not None and folder.exists()):raise RuntimeError('Public profile cleanup failed')
  bind(a,'FreeSid',P,P)(sid)
 print('PUBLIC_JOB_LIST_CLEAN_EXIT',flush=True)
if __name__=='__main__':
 if len(sys.argv)!=2:raise SystemExit('Exact generic path required')
 main(sys.argv[1])
