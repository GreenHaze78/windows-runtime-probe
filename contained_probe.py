"""Independent, public synthetic Windows AppContainer qualification.
No AI assets, application source, private data or policy changes.
Only one temporary app-specific profile and temporary test directory grants.
"""
import ctypes as C
import hashlib, errno, json, os, socket, subprocess, sys, time, uuid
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
    if process_machine.value or native_machine.value!=0xaa64:raise RuntimeError('Native ARM64 host required')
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
def child_output(value):
    # GUI-subsystem Python has no console by design. Use only the already
    # inherited standard output handle, writing a bounded public marker.
    k,_,_=api()
    h=bind(k,'GetStdHandle',P,D)(0xfffffff5)
    if h in (None,INVALID):raise RuntimeError('Inherited output handle unavailable')
    b=(value+'\n').encode('utf-8')
    if not 1<=len(b)<=8192:raise RuntimeError('Output witness outside bound')
    data=C.create_string_buffer(b);written=D()
    require(bind(k,'WriteFile',B,P,P,D,C.POINTER(D),P)(h,data,len(b),C.byref(written),None),'Write bounded witness')
    if written.value!=len(b):raise RuntimeError('Incomplete output witness')
def permission_witness(exc,expected_winerrors):
    # CPython CRT/socket wrappers may expose POSIX EACCES with no winerror.
    # Count only an actual PermissionError with explicit access denial,
    # never a missing file, timeout, DNS failure or other generic error.
    if not isinstance(exc,PermissionError):raise RuntimeError('Expected explicit permission denial')
    win=getattr(exc,'winerror',None)
    if win not in expected_winerrors and not (win is None and exc.errno in (errno.EACCES,errno.EPERM)):
        raise exc
    return {'errno':exc.errno,'winerror':win}
class ChildSection:
    def __init__(self,k,handle,size):
        self.k=k;self.handle=handle;self.size=size;self.address=None
        if not 0<size<=5*1024**3:raise RuntimeError('Invalid section extent')
        mapv=bind(k,'MapViewOfFile',P,P,D,D,D,S)
        self.address=require(mapv(handle,4,0,0,size),'Read-only inherited public model view')
        C.set_last_error(0)
        bad=mapv(handle,2,0,0,min(size,4096))
        if bad:
            bind(k,'UnmapViewOfFile',B,P)(bad);raise RuntimeError('Writable inherited model section')
        if C.get_last_error()!=5:raise RuntimeError('Model write denial not demonstrated')
    def bytes(self):
        if self.size>64*1024**2:raise RuntimeError('Metadata bound')
        return C.string_at(self.address,self.size)
    def close(self):
        require(bind(self.k,'UnmapViewOfFile',B,P)(self.address),'Unmap public model')
        require(bind(self.k,'CloseHandle',B,P)(self.handle),'Close public model section')
def child(entries,secret,ip,appdata,root):
    k,a,_=api();current=bind(k,'GetCurrentProcess',P)()
    observations=token_info(a,k,current)
    norm=lambda v:os.path.normcase(os.path.normpath(v))
    declared={'LOCALAPPDATA':appdata,'TEMP':str(Path(appdata)/'Temp'),'TMP':str(Path(appdata)/'Temp')}
    mismatches={k:{'actual':os.environ.get(k,''),'expected':v} for k,v in declared.items() if norm(os.environ.get(k,''))!=norm(v)}
    if mismatches:
        # Only these deliberately constructed public runner paths, never the general environment.
        child_output('PUBLIC_PROFILE_PATH_DIAGNOSTIC '+json.dumps(mismatches))
        raise RuntimeError('Profile environment path mismatch')
    observations['profile_environment_matches']=True
    child_output('PUBLIC_PROFILE_ENVIRONMENT_MATCH')
    try:
        with Path(secret).open("rb") as f:f.read(1)
    except PermissionError as e:
        child_output('PUBLIC_FILE_DENIED '+json.dumps(permission_witness(e,(5,))))
    else:raise RuntimeError('Non-granted file was readable')
    try:
        with socket.create_connection((ip,443),timeout=5):pass
    except PermissionError as e:
        child_output('PUBLIC_TCP_DENIED '+json.dumps(permission_witness(e,(5,10013))))
    else:raise RuntimeError('Network capability restriction failed')
    from buffer_worker import main
    sections={}
    try:
        for name,handle,length in entries:
            if name in sections:raise RuntimeError('Duplicate section')
            sections[name]=ChildSection(k,handle,length)
        if set(sections)!=set(('model.onnx','model.onnx.data','genai_config.json','tokenizer_config.json','tokenizer.json')):raise RuntimeError('Missing sections')
        child_output('PUBLIC_READ_ONLY_SECTION_WITNESS')
        main(Path(root),'arm64','Name the color of a clear daytime sky. Answer with one word.',sections,lambda v,**kw:child_output(str(v)))
    finally:
        for section in reversed(list(sections.values())):section.close()
    child_output('PUBLIC_READ_ONLY_MAPPINGS_CLOSED')
    child_output(json.dumps(observations|{'section_read':True,'section_write_denied':True,'non_granted_file_denied':True,'direct_tcp_denied':True,'clean_mapping_close':True}))
def parent(root):
    k,a,u=api();root=Path(root).resolve(strict=True);app=root/'python';exe=app/'pythonw.exe';script=app/'contained_probe.py'
    if not exe.is_file() or not script.is_file():raise RuntimeError('Pinned GUI-subsystem interpreter and probe required')
    print('PUBLIC_GUI_SUBSYSTEM_WORKER_SELECTED',flush=True)
    secret=root/'not-granted.txt';secret.write_bytes(b'public synthetic non-granted file')
    if secret.read_bytes()!=b'public synthetic non-granted file':raise RuntimeError('Synthetic parent baseline read failed')
    ip=socket.getaddrinfo('github.com',443,socket.AF_INET,socket.SOCK_STREAM)[0][4][0]
    with socket.create_connection((ip,443),timeout=8):pass
    print('PUBLIC_PARENT_READ_AND_TCP_BASELINE_OK',flush=True)
    close=bind(k,'CloseHandle',B,P);wait=bind(k,'WaitForSingleObject',D,P,D)
    kill=bind(k,'TerminateProcess',B,P,D);free=bind(a,'FreeSid',P,P)
    profile='PublicRuntimeProbe.'+uuid.uuid4().hex
    sid=P();create=bind(u,'CreateAppContainerProfile',C.c_int32,W,W,W,P,D,C.POINTER(P))
    delete=bind(u,'DeleteAppContainerProfile',C.c_int32,W)
    hr=create(profile,'Public synthetic runtime probe','Temporary no-capability profile',None,0,C.byref(sid))
    if hr!=0 or not sid:raise RuntimeError(f'CreateAppContainerProfile HRESULT {hr:#x}')
    try:
      with ExitStack() as stack:
        stack.callback(free,sid)
        s=W();require(bind(a,'ConvertSidToStringSidW',B,P,C.POINTER(W))(sid,C.byref(s)),'SID string')
        try:sid_text=s.value
        finally:bind(k,'LocalFree',P,P)(C.cast(s,P))
        folder=P()
        hr=bind(u,'GetAppContainerFolderPath',C.c_int32,W,C.POINTER(P))(sid_text,C.byref(folder))
        if hr!=0 or not folder:raise RuntimeError(f'GetAppContainerFolderPath HRESULT {hr:#x}')
        try:appdata=C.wstring_at(folder)
        finally:bind(C.WinDLL('ole32.dll',winmode=0x800),'CoTaskMemFree',None,P)(folder)
        print('PUBLIC_EXACT_PROFILE_ENVIRONMENT_PREPARED',flush=True)
        icacls=Path(os.environ['SystemRoot'])/'System32/icacls.exe'
        for path,grant in ((root,f'*{sid_text}:(RX)'),(app,f'*{sid_text}:(OI)(CI)(RX)'),(root/'runtime',f'*{sid_text}:(OI)(CI)(RX)')):
            subprocess.run([str(icacls),str(path),'/grant',grant,'/Q'],check=True,capture_output=True,timeout=10)
        # Parent retains read-only file handles and section objects through
        # confirmed child exit. Child never receives model directory access.
        pins=json.loads((app/'model-hashes.json').read_text())
        names=('model.onnx','model.onnx.data','genai_config.json','tokenizer_config.json','tokenizer.json')
        current=bind(k,'GetCurrentProcess',P)()
        entries=[]
        for name in names:
            path=root/'model'/name
            h=bind(k,'CreateFileW',P,W,D,D,P,D,D,P)(str(path),0x80000000,1,None,3,0x08000000,None)
            if h in (None,INVALID):raise OSError(C.get_last_error(),'parent model file')
            stack.callback(close,h)
            length=C.c_int64();require(bind(k,'GetFileSizeEx',B,P,C.POINTER(C.c_int64))(h,C.byref(length)),'model length')
            with path.open('rb') as f:
                if hashlib.file_digest(f,'sha256').hexdigest()!=pins[name]:raise RuntimeError('Pinned public model changed')
            section=require(bind(k,'CreateFileMappingW',P,P,P,D,D,D,W)(h,None,2,0,0,None),'file-backed read-only section')
            stack.callback(close,section)
            rh=P()
            require(bind(k,'DuplicateHandle',B,P,P,P,C.POINTER(P),D,B,D)(current,section,current,C.byref(rh),4,True,0),'duplicate section read-only')
            stack.callback(close,rh)
            entries.append([name,rh.value,length.value])
        print('PUBLIC_PARENT_PINNED_MODEL_SECTIONS_READY',flush=True)
        sec=SA(C.sizeof(SA),None,1)
        open_file=bind(k,'CreateFileW',P,W,D,D,C.POINTER(SA),D,D,P)
        out=open_file(str(root/'child.log'),0x40000000,1,C.byref(sec),2,0x80,None)
        if out in (None,INVALID):raise OSError(C.get_last_error(),'create child output')
        stack.callback(close,out)
        inp=open_file('NUL',0x80000000,3,C.byref(sec),3,0x80,None)
        if inp in (None,INVALID):raise OSError(C.get_last_error(),'create child stdin')
        stack.callback(close,inp)
        # Documented process security capability and exact inherited handle-list attributes.
        init=bind(k,'InitializeProcThreadAttributeList',B,P,D,D,C.POINTER(S))
        update=bind(k,'UpdateProcThreadAttribute',B,P,D,S,P,S,P,P)
        destroy=bind(k,'DeleteProcThreadAttributeList',None,P)
        length=S();init(None,3,0,C.byref(length))
        if not 1<=length.value<=65536:raise RuntimeError('Attribute storage bound')
        attrs=C.create_string_buffer(length.value);require(init(attrs,3,0,C.byref(length)),'Init attribute list');stack.callback(destroy,attrs)
        cap=CAP(sid,None,0,0);handles=(P*(len(entries)+2))(*[v[1] for v in entries],out,inp)
        require(update(attrs,0,0x00020009,C.byref(cap),C.sizeof(cap),None,None),'No-capability attribute')
        require(update(attrs,0,0x00020002,handles,C.sizeof(handles),None,None),'Exact handle list')
        child_policy=D(1)
        require(update(attrs,0,0x0002000e,C.byref(child_policy),C.sizeof(child_policy),None,None),'No child-process attribute')
        job=require(bind(k,'CreateJobObjectW',P,P,W)(None,None),'create private job');stack.callback(close,job)
        limits=EXT_LIMIT();limits.basic.flags=0x2000|0x8|0x200;limits.basic.active_limit=1;limits.jobmem=10*1024**3
        require(bind(k,'SetInformationJobObject',B,P,C.c_int,P,D)(job,9,C.byref(limits),C.sizeof(limits)),'kill-on-close single process job')
        si=SIEX();si.si.cb=C.sizeof(si);si.si.flags=0x100;si.si.stdin=inp;si.si.stdout=out;si.si.stderr=out;si.attributes=C.cast(attrs,P)
        pi=PI();cmd=C.create_unicode_buffer(subprocess.list2cmdline([str(exe),'-I','-B',str(script),'--child',json.dumps(entries,separators=(',',':')),str(root/'model'/'model.onnx'),ip,appdata,str(root)]))
        # The previous actual child showed a duplicated Packages/<profile>/AC
        # suffix. Derive the single local-data base from the documented API
        # path instead of inheriting any caller environment variables.
        profile_path=Path(appdata)
        if profile_path.name.casefold()!='ac' or profile_path.parent.parent.name.casefold()!='packages':
            raise RuntimeError('Unexpected profile path structure')
        base=str(profile_path.parent.parent.parent)
        env=C.create_unicode_buffer(profile_environment(os.environ['SystemRoot'],appdata,base))
        proc=bind(k,'CreateProcessW',B,W,W,P,P,B,D,P,W,C.POINTER(SIEX),C.POINTER(PI))
        require(proc(str(exe),cmd,None,None,True,0x00080000|0x4|0x400|0x08000000,env,str(app),C.byref(si),C.byref(pi)),'CreateProcess suspended AppContainer')
        try:
            require(bind(k,'AssignProcessToJobObject',B,P,P)(job,pi.process),'assign suspended process')
            member=B()
            require(bind(k,'IsProcessInJob',B,P,P,C.POINTER(B))(pi.process,job,C.byref(member)),'job membership')
            current_limits=EXT_LIMIT()
            query=bind(k,'QueryInformationJobObject',B,P,C.c_int,P,D,P)
            require(query(job,9,C.byref(current_limits),C.sizeof(current_limits),None),'job readback')
            if not member.value or current_limits.basic.flags!=limits.basic.flags or current_limits.basic.active_limit!=1 or current_limits.jobmem!=limits.jobmem:raise RuntimeError('Job security readback mismatch')
            check=token_info(a,k,pi.process,sid);print('PUBLIC_SUSPENDED_TOKEN '+json.dumps(check),flush=True)
            if bind(k,'ResumeThread',D,P)(pi.thread)==0xffffffff:raise OSError(C.get_last_error(),'resume child')
            if wait(pi.process,180000)!=0:raise RuntimeError('Child timed out')
            code=D();require(bind(k,'GetExitCodeProcess',B,P,C.POINTER(D))(pi.process,C.byref(code)),'child exit')
            stats=ACCOUNTING()
            for _ in range(40):
                require(query(job,1,C.byref(stats),C.sizeof(stats),None),'job accounting')
                if stats.active==0:break
                time.sleep(.05)
            if code.value!=0 or stats.active!=0 or stats.total!=1:
                print('PUBLIC_CONTAINED_CHILD_DIAGNOSTIC '+(root/'child.log').read_text(encoding='utf-8',errors='replace')[-4096:],flush=True)
                raise RuntimeError(f'Child exit/job count {code.value}, {stats.active}, {stats.total}')
        finally:
            if wait(pi.process,0)!=0:
                require(kill(pi.process,9),'terminate failed child')
                if wait(pi.process,10000)!=0:raise RuntimeError('Unable to observe child termination')
            require(close(pi.thread),'close child thread');require(close(pi.process),'close child process')
        # All process handles closed; log read-only via parent, validate exact witness.
      lines=(root/'child.log').read_text(encoding='utf-8').splitlines()
      for prefix in ('PUBLIC_PROFILE_ENVIRONMENT_MATCH','PUBLIC_READ_ONLY_SECTION_WITNESS','PUBLIC_FILE_DENIED ','PUBLIC_TCP_DENIED '):
          witnesses=[line for line in lines if line.startswith(prefix)]
          if len(witnesses)!=1:raise RuntimeError('Exact child witness missing: '+prefix)
          print(witnesses[0],flush=True)
      for marker in ('PUBLIC_MEMORY_CONFIG_MODEL_CREATED','GENAI_SHUTDOWN_OK','PUBLIC_READ_ONLY_MAPPINGS_CLOSED'):
          if lines.count(marker)!=1:raise RuntimeError('Missing inference witness: '+marker)
      if lines.count('PUBLIC_LOADED_PATHS_MATCH')!=2:raise RuntimeError('Incomplete loaded path witness')
      responses=[json.loads(line) for line in lines if line.startswith('{') and '"answer"' in line]
      if len(responses)!=1 or responses[0]['answer'].strip().casefold().rstrip('.')!='blue' or not responses[0]['finished']:raise RuntimeError('Actual response failed')
      print('PUBLIC_CONTAINED_INFERENCE '+json.dumps(responses[0]),flush=True)
      result=json.loads(lines[-1])
      for field in ('section_read','section_write_denied','non_granted_file_denied','direct_tcp_denied','clean_mapping_close','appcontainer','profile_environment_matches'):
          if result.get(field) is not True:raise RuntimeError('Missing witness: '+field)
      if result['capability_count']!=0:raise RuntimeError('Unexpected child capability count')
      print('PUBLIC_CHILD_EVIDENCE '+json.dumps(result),flush=True)
      print('PUBLIC_JOB_EXIT '+json.dumps({'exit':0,'total':stats.total,'active':stats.active}),flush=True)
    finally:
      if delete(profile)!=0:raise RuntimeError('Temporary profile cleanup failed')
    print('PUBLIC_TEMPORARY_PROFILE_CLEANED',flush=True)
if __name__=='__main__':
    if len(sys.argv)==7 and sys.argv[1]=='--child':
        try:child(json.loads(sys.argv[2]),sys.argv[3],sys.argv[4],sys.argv[5],sys.argv[6])
        except BaseException as exc:
            # The probe uses no private model or user data. Do not log paths
            # or arbitrary exception text; only class and numeric Win32 code.
            child_output('PUBLIC_CHILD_FAILURE '+json.dumps({'kind':type(exc).__name__,'winerror':getattr(exc,'winerror',None),'errno':getattr(exc,'errno',None)}))
            raise SystemExit(1)
    elif len(sys.argv)==2:parent(sys.argv[1])
    else:raise SystemExit('Usage: appcontainer_probe.py <temporary public stage>')
