"""Independent, public synthetic Windows AppContainer qualification.
No AI assets, application source, private data or policy changes.
Only one temporary app-specific profile and temporary test directory grants.
"""
import ctypes as C
import hashlib, errno, msvcrt, threading, json, os, socket, subprocess, sys, time, uuid
from pathlib import Path


from contextlib import ExitStack
sys.path.insert(0,str(Path(__file__).absolute().parent))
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
    if process_machine.value or native_machine.value not in (0x8664,0xaa64):raise RuntimeError('Native Windows x64 or ARM64 required')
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
_out=None
def child_output(value):
    b=(value+'\n').encode('utf-8')
    if not 1<=len(b)<=8192:raise RuntimeError('Output witness outside bound')
    if _out is None:raise RuntimeError('No verified output pipe')
    _out.write(b);_out.flush()
def child_pipes(k):
    get=bind(k,'GetStdHandle',P,D);kind=bind(k,'GetFileType',D,P)
    handles=[get(n&0xffffffff) for n in (-10,-11,-12)]
    if len(set(handles))!=3 or any(h in (None,INVALID) or kind(h)!=3 for h in handles):
        raise RuntimeError('Expected three distinct inherited pipes')
    def dup(h,read):
        current=bind(k,'GetCurrentProcess',P)();copy=P()
        require(bind(k,'DuplicateHandle',B,P,P,P,C.POINTER(P),D,B,D)(current,h,current,C.byref(copy),0,False,2),'duplicate pipe')
        flags=D();require(bind(k,'GetHandleInformation',B,P,C.POINTER(D))(copy,C.byref(flags)),'pipe flags')
        if flags.value&1:raise RuntimeError('Duplicate unexpectedly inheritable')
        return os.fdopen(msvcrt.open_osfhandle(copy.value,os.O_BINARY|(os.O_RDONLY if read else os.O_WRONLY)),'rb' if read else 'wb')
    return dup(handles[0],True),dup(handles[1],False)
def path_witness(k,root):
    # Test, do not grant, traversal of the actual volume and ancestors.
    # A denial is reported separately; this is not a production admission.
    drive=Path(root).anchor;out=C.create_unicode_buffer(80)
    mount=bind(k,'GetVolumeNameForVolumeMountPointW',B,W,W,D)
    if not mount(drive,out,len(out)):
        return {'mount_guid':False,'error':C.get_last_error()}
    vol=out.value;open_=bind(k,'CreateFileW',P,W,D,D,P,D,D,P)
    final=bind(k,'GetFinalPathNameByHandleW',D,P,W,D,D)
    close=bind(k,'CloseHandle',B,P)
    observations=[]
    for folder in [Path(root).anchor,*[str(p) for p in reversed(Path(root).parents) if str(p)!=drive],str(Path(root)),str(Path(root)/'python'),str(Path(root)/'runtime')]:
        rel=str(Path(folder).relative_to(drive))
        guidpath=vol if rel=='.' else vol+rel
        C.set_last_error(0)
        h=open_(guidpath,0x81,1,None,3,0x02200000,None)
        if h in (None,INVALID):
            observations.append({'directory':len(observations),'opened':False,'error':C.get_last_error()});continue
        try:
            buf=C.create_unicode_buffer(1024);n=final(h,buf,len(buf),1)
            observations.append({'directory':len(observations),'opened':True,'canonical':0<n<len(buf),'error':0 if n else C.get_last_error()})
        finally:require(close(h),'close diagnostic dir')
    return {'mount_guid':True,'directory_checks':observations}
def permission_witness(exc,expected_winerrors):
    # CPython CRT/socket wrappers may expose POSIX EACCES with no winerror.
    # Count only an actual PermissionError with explicit access denial,
    # never a missing file, timeout, DNS failure or other generic error.
    if not isinstance(exc,PermissionError):raise RuntimeError('Expected explicit permission denial')
    win=getattr(exc,'winerror',None)
    if win not in expected_winerrors and not (win is None and exc.errno in (errno.EACCES,errno.EPERM)):
        raise exc
    return {'errno':exc.errno,'winerror':win}
class FileTime(C.Structure):
    _fields_=[('lo',D),('hi',D)]
class FileInfo(C.Structure):
    _fields_=[('attributes',D),('created',FileTime),('accessed',FileTime),('written',FileTime),
      ('serial',D),('size_hi',D),('size_lo',D),('links',D),('idx_hi',D),('idx_lo',D)]
def file_id(k,h):
    row=FileInfo()
    require(bind(k,'GetFileInformationByHandle',B,P,C.POINTER(FileInfo))(h,C.byref(row)),'Get pinned file identity')
    if row.attributes & (0x10|0x400|0x1000|0x40000|0x400000) or row.links!=1 or not (row.idx_hi or row.idx_lo):
        raise RuntimeError('Unexpected non-ordinary public runtime file')
    return [row.serial,row.idx_hi,row.idx_lo,row.size_hi,row.size_lo,row.written.hi,row.written.lo,row.attributes]
def direct_file(k,path):
    h=bind(k,'CreateFileW',P,W,D,D,P,D,D,P)(str(path),0x80000000,1,None,3,0x08200000,None)
    if h in (None,INVALID):raise OSError(C.get_last_error(),'Open exact public file')
    return h
def handle_hash(k,h,size):
    hsh=hashlib.sha256();buf=C.create_string_buffer(1024*1024);left=size
    read=bind(k,'ReadFile',B,P,P,D,C.POINTER(D),P)
    while left:
        n=D();require(read(h,buf,min(len(buf),left),C.byref(n),None),'read locked public file')
        if n.value<1 or n.value>left:raise RuntimeError('short locked file read')
        left-=n.value;hsh.update(memoryview(buf).cast('B')[:n.value])
    n=D();require(read(h,buf,1,C.byref(n),None),'check locked file EOF')
    if n.value:raise RuntimeError('locked file larger than recorded')
    return hsh.hexdigest()
def byte_count(row):return (row[3]<<32)|row[4]
def canonical(k,h):
    # Parent only. Restricted child cannot use this system-wide naming API.
    buf=C.create_unicode_buffer(1024)
    n=bind(k,'GetFinalPathNameByHandleW',D,P,W,D,D)(h,buf,len(buf),1)
    require(0<n<len(buf),'canonical parent GUID path')
    return buf.value.rstrip('\\').casefold()
def parent_directory_lease(k,root,folders,stack):
    # Parent holds ordinary directory ancestry and exact volume identity.
    # No ACL or network privileges are given to the AppContainer child.
    close=bind(k,'CloseHandle',B,P)
    drive=root.anchor;vol=C.create_unicode_buffer(80)
    require(bind(k,'GetVolumeNameForVolumeMountPointW',B,W,W,D)(drive,vol,len(vol)),'parent mount GUID')
    if not vol.value.startswith('\\\\?\\Volume{'):raise RuntimeError('Unexpected volume GUID')
    open_=bind(k,'CreateFileW',P,W,D,D,P,D,D,P)
    held={};serial=None
    for folder in (root,*folders):
        for path in reversed((folder,*folder.parents)):
            relative=str(path.relative_to(drive))
            target=vol.value if relative=='.' else vol.value+relative
            key=target.rstrip('\\').casefold()
            if key in held:continue
            h=open_(target,0x81,1,None,3,0x02200000,None)
            if h in (None,INVALID):raise OSError(C.get_last_error(),'parent canonical directory lease')
            stack.callback(close,h)
            info=FileInfo();require(bind(k,'GetFileInformationByHandle',B,P,C.POINTER(FileInfo))(h,C.byref(info)),'directory identity')
            if not info.attributes&0x10 or info.attributes&(0x400|0x1000|0x40000|0x400000):raise RuntimeError('Nonordinary directory')
            if serial is None:
                serial=info.serial;flags=D();serial_out=D();fs=C.create_unicode_buffer(32)
                require(bind(k,'GetVolumeInformationByHandleW',B,P,W,D,C.POINTER(D),P,C.POINTER(D),W,D)(h,None,0,C.byref(serial_out),None,C.byref(flags),fs,len(fs)),'parent volume attributes')
                if serial!=serial_out.value or fs.value!='NTFS' or not flags.value&8:raise RuntimeError('Persistent ACL volume required')
            if info.serial!=serial or canonical(k,h)!=key:raise RuntimeError('Wrong canonical directory')
            held[key]=(h,info.serial,info.idx_hi,info.idx_lo,info.attributes)
    def confirm():
        for key,(h,serial,hi,lo,attrs) in held.items():
            info=FileInfo();require(bind(k,'GetFileInformationByHandle',B,P,C.POINTER(FileInfo))(h,C.byref(info)),'recheck directory')
            if (info.serial,info.idx_hi,info.idx_lo,info.attributes)!=(serial,hi,lo,attrs) or canonical(k,h)!=key:raise RuntimeError('Directory custody changed')
    def file_path(path):return (vol.value+str(path.relative_to(drive))).casefold()
    confirm()
    print('PUBLIC_PARENT_CANONICAL_DIRECTORY_CUSTODY '+json.dumps({'directories':len(held),'persistent_acl':True,'filesystem':'NTFS'}),flush=True)
    return confirm,file_path
def exact_inventory(root):
    python=set(p.name for p in (root/'python').iterdir())
    runtime=set(p.name for p in (root/'runtime').iterdir())
    expected_count=35 if '_remote_debugging.pyd' not in python and 'vcruntime140_1.dll' not in python else 36
    if len(python)!=expected_count or '_remote_debugging.pyd' in python or not {'pythonw.exe','python.exe','python314.dll','python314._pth','python314.zip','_zstd.pyd'}<=python:
        raise RuntimeError('Unexpected exact official interpreter inventory')
    if runtime!={'onnxruntime.dll','onnxruntime-genai.dll','onnxruntime_providers_shared.dll','msvcp140.dll','msvcp140_1.dll','msvcp140_atomic_wait.dll'}:raise RuntimeError('Unexpected runtime file set')
    return {'python/'+n for n in python}|{'runtime/'+n for n in runtime}
def verify_runtime_receipt(k,root,receipt,loaded):
    root=Path(root)
    if set(receipt)!=exact_inventory(root):raise RuntimeError('Unexpected full runtime receipt')
    close=bind(k,'CloseHandle',B,P)
    for relative,(expected,digest) in receipt.items():
        path=root/relative;h=direct_file(k,path)
        try:
            if file_id(k,h)!=expected or handle_hash(k,h,byte_count(expected))!=digest:raise RuntimeError('Exact runtime identity or bytes mismatch')
            if loaded and path.suffix.lower() in ('.exe','.dll','.pyd'):
                name=path.name
                module=None if name=='pythonw.exe' else bind(k,'GetModuleHandleW',P,W)(name)
                if module or name=='pythonw.exe':
                    buf=C.create_unicode_buffer(1024)
                    n=bind(k,'GetModuleFileNameW',D,P,W,D)(module,buf,len(buf))
                    if not 0<n<len(buf):raise RuntimeError('Loaded public runtime path unavailable')
                    actual=direct_file(k,buf.value)
                    try:
                        if file_id(k,actual)!=expected:raise RuntimeError('Loaded public runtime identity mismatch: '+name)
                    finally:require(close(actual),'close actual loaded runtime')
                elif name in {'python314.dll','vcruntime140.dll'}:raise RuntimeError('Required public runtime DLL not loaded: '+name)
        finally:require(close(h),'close direct file handle')
    child_output('PUBLIC_PARENT_CHILD_RUNTIME_IDENTITIES '+json.dumps({'exact_files':len(receipt),'held_handle_hashes':True,'loaded':loaded}))
def exact_loaded_module(k,root,relative,receipt,module):
    if relative not in receipt or not module:raise RuntimeError('Missing exact local module: '+relative)
    expected,digest=receipt[relative]
    buf=C.create_unicode_buffer(1024)
    n=bind(k,'GetModuleFileNameW',D,P,W,D)(module,buf,len(buf))
    if not 0<n<len(buf):raise RuntimeError('Exact local module path unavailable')
    h=direct_file(k,buf.value);close=bind(k,'CloseHandle',B,P)
    try:
        if file_id(k,h)!=expected or handle_hash(k,h,byte_count(expected))!=digest:
            raise RuntimeError('Preexisting or loaded local CRT differs: '+relative)
    finally:require(close(h),'close verified local module')
def load_exact_crt(k,root,receipt,lane):
    # MSVCP's transitive vcruntime140_1 dependency would otherwise be found
    # in System32 because the explicitly loaded MSVCP lives in runtime/,
    # while the exact authenticated CPython CRT lives in python/. Preload
    # only the already verified same-lane binaries in dependency order.
    order=['python/vcruntime140.dll']
    if lane=='x64':order+=['python/vcruntime140_1.dll']
    order+=['runtime/msvcp140.dll','runtime/msvcp140_1.dll','runtime/msvcp140_atomic_wait.dll']
    get=bind(k,'GetModuleHandleW',P,W)
    keep=[]
    for relative in order:
        path=root/relative
        if relative not in receipt:raise RuntimeError('Missing approved CRT: '+relative)
        existing=get(path.name)
        if existing:exact_loaded_module(k,root,relative,receipt,existing)
        lib=C.WinDLL(str(path),winmode=0x100|0x800)
        exact_loaded_module(k,root,relative,receipt,lib._handle)
        if get(path.name)!=lib._handle:raise RuntimeError('Ambiguous exact CRT module: '+relative)
        keep.append(lib)
        child_output('PUBLIC_EXACT_CRT_PRELOAD '+relative)
    return keep
def child(entries,secret,ip,appdata,root,nonce):
    k,a,_=api();current=bind(k,'GetCurrentProcess',P)()
    global _out
    inp,_out=child_pipes(k)
    with inp:
        line=inp.readline(65537)
        if not line.endswith(b'\n') or len(line)>65536:raise RuntimeError('Invalid custody frame extent')
        def unique(pairs):
            values=dict(pairs)
            if len(values)!=len(pairs):raise RuntimeError('Duplicate custody key')
            return values
        frame=json.loads(line,object_pairs_hook=unique)
        if set(frame)!={'op','nonce','receipt','nlp_manifest','lane','system'} or frame['op']!='custody' or frame['nonce']!=nonce or len(nonce)!=32:raise RuntimeError('Invalid inherited readiness challenge')
        receipt=frame['receipt'];manifest_sha=frame['nlp_manifest'];lane=frame['lane']
    child_output('PUBLIC_DISTINCT_PIPE_HANDSHAKE')
    process_machine=C.c_uint16();native_machine=C.c_uint16()
    require(bind(k,'IsWow64Process2',B,P,C.POINTER(C.c_uint16),C.POINTER(C.c_uint16))(current,C.byref(process_machine),C.byref(native_machine)),'actual native process architecture')
    expected={'x64':0x8664,'arm64':0xaa64}.get(lane)
    if process_machine.value!=0 or native_machine.value!=expected:raise RuntimeError('Wrong native child architecture')
    # Independently test native GUI image access inside the no-capability child.
    # All paths refer only to this synthetic public runner's exact staged Python.
    native_path=C.create_unicode_buffer(1024)
    length=bind(k,'GetModuleFileNameW',D,P,W,D)(None,native_path,len(native_path))
    if not 0<length<len(native_path):raise RuntimeError('Actual native GUI image path unavailable')
    actual=Path(native_path.value)
    if actual.name.casefold()!='pythonw.exe' or actual.parent!=Path(root)/'python':raise RuntimeError('Public GUI executable location mismatch')
    def header(p):
        import struct
        with Path(p).open('rb') as source:
            dos=source.read(64)
            if len(dos)!=64 or dos[:2]!=b'MZ':raise ValueError('Public executable DOS header')
            offset=struct.unpack_from('<I',dos,60)[0]
            if not 64<=offset<=16777216:raise ValueError('Public PE offset')
            source.seek(offset);coff=source.read(26)
        if len(coff)!=26 or coff[:4]!=bytes((80,69,0,0)):raise ValueError('Public PE signature')
        machine,flags,kind=(struct.unpack_from('<H',coff,n)[0] for n in (4,22,24))
        return (machine, bool(flags&8192),kind)
    old_result=None
    try:old_result=header(sys.executable)==(expected,False,0x20b)
    except (OSError,ValueError) as error:old_result=type(error).__name__
    if header(actual)!=(expected,False,0x20b):raise RuntimeError('Actual native GUI PE header differs')
    module=bind(k,'GetModuleHandleW',P,W)(None)
    exact_loaded_module(k,Path(root),'python/pythonw.exe',receipt,module)
    # Resolve the complete narrow file API used later by the native read lease.
    required=('GetDriveTypeW','GetVolumeNameForVolumeMountPointW','CreateFileW','GetFileType','GetFileInformationByHandle','GetFinalPathNameByHandleW','GetVolumeInformationByHandleW','ReadFile','CloseHandle')
    for name in required:
        if not getattr(k,name):raise RuntimeError('Native file API binding missing')
    child_output('PUBLIC_ARCH_FILE_API_WITNESS '+json.dumps({'machine':hex(native_machine.value),'process_machine':process_machine.value,'actual_gui_header':True,'actual_loaded_identity':True,'all_file_api_symbols':True,'legacy_sys_executable_header':old_result}))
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
    child_output('PUBLIC_RESTRICTED_DIRECTORY_DIAGNOSTIC '+json.dumps(path_witness(k,root)))
    verify_runtime_receipt(k,root,receipt,False)
    if hashlib.sha256((Path(root)/'code'/'public_system_proof.py').read_bytes()).hexdigest()!=manifest_sha:raise RuntimeError('Held source hash differs')
    from public_system_receipt import check_child
    child_output('PUBLIC_CHILD_SOURCE_LOADED')
    if entries:raise RuntimeError('No model section expected')
    root=Path(root)
    seen=check_child(root/'python',frame['system'])
    # Strict preflight: every actual OS module must match a pre-load parent proof.
    keep=load_exact_crt(k,root,receipt,lane)
    for name in ('onnxruntime.dll','onnxruntime-genai.dll'):
        lib=C.WinDLL(str(root/'runtime'/name),winmode=0x100|0x800)
        exact_loaded_module(k,root,'runtime/'+name,receipt,lib._handle)
        keep.append(lib)
    from public_system_receipt import modules
    from public_system_proof import FileInfo as SystemInfo,UNSAFE as SYS_UNSAFE
    buf=C.create_unicode_buffer(1024);n=bind(k,'GetSystemDirectoryW',D,W,D)(buf,len(buf))
    if not 0<n<len(buf):raise RuntimeError('System folder unknown')
    system_root=Path(buf.value);rows=modules(k);observed={}
    for _,path in rows:
        path=Path(path)
        if path.parent in (root/'python',root/'runtime'):
            if (('python/' if path.parent==root/'python' else 'runtime/')+path.name).casefold() not in {n.casefold() for n in receipt}:raise RuntimeError('Unexpected app-local image')
            continue
        if path.parent!=system_root:raise RuntimeError('Image outside exact local or System32 roots')
        name=path.name.casefold()
        if name in observed or not name.endswith('.dll'):raise RuntimeError('Unexpected system image name')
        h=direct_file(k,path)
        try:
            info=SystemInfo();require(bind(k,'GetFileInformationByHandle',B,P,C.POINTER(SystemInfo))(h,C.byref(info)),'system image identity')
            if info.attrs&(SYS_UNSAFE|16) or not info.links or not(info.id_high|info.id_low):raise RuntimeError('Unordinary system file')
            ident=[info.attrs,info.serial,info.id_high,info.id_low,info.links,info.size_high,info.size_low,info.write.hi,info.write.lo]
            size=(ident[5]<<32)|ident[6]
            if not 0<size<=128*1024**2:raise RuntimeError('System image extent')
            actual_hash=handle_hash(k,h,size)
            proof=frame['system'].get(name)
            if not proof or proof['identity']!=ident or proof['sha256']!=actual_hash:raise PermissionError('Unproven or mismatched loaded OS image: '+name)
            observed[name]={'identity':ident,'sha256':actual_hash}
        finally:require(bind(k,'CloseHandle',B,P)(h),'close observed system file')
    if rows!=modules(k):raise RuntimeError('Loaded module inventory changed')
    if not set(seen)<=set(observed):raise RuntimeError('Baseline image disappeared')
    result={'system_images':len(observed),'baseline_proven':len(seen),'observed':observed,'preload_strict':True}
    verify_runtime_receipt(k,root,receipt,True)
    child_output('PUBLIC_SYSTEM_CLOSURE_RESULT '+json.dumps(result))
    child_output('PUBLIC_SYSTEM_SESSION_CLEAN_SHUTDOWN')
    child_output(json.dumps(observations|{'non_granted_file_denied':True,'direct_tcp_denied':True,'system_discovery_complete':True}))

def parent(root):
    k,a,u=api();root=Path(root).resolve(strict=True);app=root/'python';code=root/'code';exe=app/'pythonw.exe';script=code/'contained_probe.py'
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
        for path,grant in ((root,f'*{sid_text}:(RX)'),(app,f'*{sid_text}:(OI)(CI)(RX)'),(code,f'*{sid_text}:(OI)(CI)(RX)'),(root/'runtime',f'*{sid_text}:(OI)(CI)(RX)')):
            subprocess.run([str(icacls),str(path),'/grant',grant,'/Q'],check=True,capture_output=True,timeout=10)
        # Parent retains read-only file handles and section objects through
        # confirmed child exit. Child never receives model directory access.
        manifest_sha=hashlib.sha256((code/'public_system_proof.py').read_bytes()).hexdigest()
        lane=os.environ['PROBE_ARCH']
        pm=C.c_uint16();nm=C.c_uint16()
        require(bind(k,'IsWow64Process2',B,P,C.POINTER(C.c_uint16),C.POINTER(C.c_uint16))(bind(k,'GetCurrentProcess',P)(),C.byref(pm),C.byref(nm)),'exact parent architecture')
        if pm.value or nm.value!={'x64':0x8664,'arm64':0xaa64}.get(lane):raise RuntimeError('Wrong exact parent architecture')
        confirm_dirs,canonical_file=parent_directory_lease(k,root,(app,root/'runtime',code),stack)
        current=bind(k,'GetCurrentProcess',P)()
        entries=[];file_custody=[]
        for path in sorted(code.iterdir()):
            if path.name not in {'contained_probe.py','public_system_proof.py','public_system_receipt.py'}:raise RuntimeError('unexpected public code file')
            h=direct_file(k,path);stack.callback(close,h);row=file_id(k,h)
            if canonical(k,h)!=canonical_file(path):raise RuntimeError('Unexpected source file path')
            file_custody.append((h,canonical_file(path),row))
        receipt={}
        for relative in sorted(exact_inventory(root)):
            path=root/relative;h=direct_file(k,path);stack.callback(close,h)
            row=file_id(k,h)
            if canonical(k,h)!=canonical_file(path):raise RuntimeError('Wrong parent canonical runtime file')
            digest=handle_hash(k,h,byte_count(row))
            receipt[relative]=[row,digest];file_custody.append((h,canonical_file(path),row))
        def confirm_inputs():
            confirm_dirs()
            if set(receipt)!=exact_inventory(root):raise RuntimeError('Inventory changed')
            for h,key,row in file_custody:
                if canonical(k,h)!=key or file_id(k,h)!=row:raise RuntimeError('Parent file custody changed')
        confirm_inputs()
        from public_system_receipt import ParentWitness
        witness=ParentWitness(app);stack.callback(witness.close)
        system=witness.receipt()
        print('PUBLIC_PARENT_OS_RECEIPT '+json.dumps(system),flush=True)
        print('PUBLIC_PARENT_EXACT_CODE_AND_PYTHON_HELD',flush=True)
        sec=SA(C.sizeof(SA),None,1)
        createpipe=bind(k,'CreatePipe',B,C.POINTER(P),C.POINTER(P),C.POINTER(SA),D)
        setinfo=bind(k,'SetHandleInformation',B,P,D,D)
        live=set()
        def release(h):
            if h in live:
                require(close(h),'close pipe')
                live.remove(h)
        def pipe(parent_reads):
            r=P();w=P();require(createpipe(C.byref(r),C.byref(w),C.byref(sec),0),'create pipe')
            live.update((r.value,w.value))
            stack.callback(release,r.value);stack.callback(release,w.value)
            parent,child=(r.value,w.value) if parent_reads else (w.value,r.value)
            require(setinfo(parent,1,0),'clear parent pipe inheritance')
            return parent,child
        parent_in,inp=pipe(False);parent_out,out=pipe(True);parent_err,err=pipe(True)
        def drain(h,name):
            # Own the already non-inheritable parent end, bounded to 128 KiB.
            with (root/name).open('wb') as target:
                read=bind(k,'ReadFile',B,P,P,D,C.POINTER(D),P);data=C.create_string_buffer(4096);total=0
                while True:
                    n=D();ok=read(h,data,len(data),C.byref(n),None)
                    if not ok:
                        if C.get_last_error()==109:break
                        raise OSError(C.get_last_error(),'pipe read')
                    if not n.value:break
                    total+=n.value
                    if total>128*1024:raise RuntimeError('Public output exceeded bound')
                    target.write(data.raw[:n.value])
        failures=[]
        def supervised_drain(h,name):
            try:drain(h,name)
            except Exception as exc:failures.append(type(exc).__name__)
        # Documented process security capability and exact inherited handle-list attributes.
        init=bind(k,'InitializeProcThreadAttributeList',B,P,D,D,C.POINTER(S))
        update=bind(k,'UpdateProcThreadAttribute',B,P,D,S,P,S,P,P)
        destroy=bind(k,'DeleteProcThreadAttributeList',None,P)
        length=S();init(None,3,0,C.byref(length))
        if not 1<=length.value<=65536:raise RuntimeError('Attribute storage bound')
        attrs=C.create_string_buffer(length.value);require(init(attrs,3,0,C.byref(length)),'Init attribute list');stack.callback(destroy,attrs)
        cap=CAP(sid,None,0,0);handles=(P*(len(entries)+3))(*[v[1] for v in entries],out,inp,err)
        require(update(attrs,0,0x00020009,C.byref(cap),C.sizeof(cap),None,None),'No-capability attribute')
        require(update(attrs,0,0x00020002,handles,C.sizeof(handles),None,None),'Exact handle list')
        child_policy=D(1)
        require(update(attrs,0,0x0002000e,C.byref(child_policy),C.sizeof(child_policy),None,None),'No child-process attribute')
        job=require(bind(k,'CreateJobObjectW',P,P,W)(None,None),'create private job');stack.callback(close,job)
        limits=EXT_LIMIT();limits.basic.flags=0x2000|0x8|0x100;limits.basic.active_limit=1;limits.processmem=6*1024**3
        require(bind(k,'SetInformationJobObject',B,P,C.c_int,P,D)(job,9,C.byref(limits),C.sizeof(limits)),'kill-on-close single process job')
        si=SIEX();si.si.cb=C.sizeof(si);si.si.flags=0x100;si.si.stdin=inp;si.si.stdout=out;si.si.stderr=err;si.attributes=C.cast(attrs,P)
        nonce=uuid.uuid4().hex
        pi=PI();cmd=C.create_unicode_buffer(subprocess.list2cmdline([str(exe),'-I','-S','-B',str(script),'--child',json.dumps(entries,separators=(',',':')),str(secret),ip,appdata,str(root),nonce]))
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
            if not member.value or current_limits.basic.flags!=limits.basic.flags or current_limits.basic.active_limit!=1 or current_limits.processmem!=limits.processmem:raise RuntimeError('Job security readback mismatch')
            print('PUBLIC_PROCESS_MEMORY_CAP_6GIB_CONFIRMED',flush=True)
            check=token_info(a,k,pi.process,sid);print('PUBLIC_SUSPENDED_TOKEN '+json.dumps(check),flush=True)
            for h in (inp,out,err):release(h)
            readers=[threading.Thread(target=supervised_drain,args=(h,n),daemon=True) for h,n in ((parent_out,'child.log'),(parent_err,'stderr.log'))]
            for thread in readers:thread.start()
            if bind(k,'ResumeThread',D,P)(pi.thread)==0xffffffff:raise OSError(C.get_last_error(),'resume child')
            frame=(json.dumps({'op':'custody','nonce':nonce,'receipt':receipt,'nlp_manifest':manifest_sha,'lane':lane,'system':system},separators=(',',':'))+'\n').encode('utf-8')
            if len(frame)>65536:raise RuntimeError('Unbounded custody frame')
            offset=0
            while offset<len(frame):
                ready=C.create_string_buffer(frame[offset:]);written=D()
                require(bind(k,'WriteFile',B,P,P,D,C.POINTER(D),P)(parent_in,ready,len(frame)-offset,C.byref(written),None),'write custody challenge')
                if not 0<written.value<=len(frame)-offset:raise RuntimeError('Incomplete custody challenge')
                offset+=written.value
            release(parent_in)
            if wait(pi.process,420000)!=0:raise RuntimeError('Child timed out')
            for thread in readers:thread.join(10)
            if any(t.is_alive() for t in readers) or failures:raise RuntimeError('Pipe drain/closure failed')
            confirm_inputs();witness.confirm();print('PUBLIC_PARENT_CUSTODY_RECHECKED_AFTER_CHILD',flush=True)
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
      for prefix in ('PUBLIC_DISTINCT_PIPE_HANDSHAKE','PUBLIC_RESTRICTED_DIRECTORY_DIAGNOSTIC ','PUBLIC_PROFILE_ENVIRONMENT_MATCH','PUBLIC_FILE_DENIED ','PUBLIC_TCP_DENIED ','PUBLIC_SYSTEM_SESSION_CLEAN_SHUTDOWN','PUBLIC_SYSTEM_CLOSURE_RESULT '):
          witnesses=[line for line in lines if line.startswith(prefix)]
          if len(witnesses)!=1:raise RuntimeError('Exact child witness missing: '+prefix)
          print(witnesses[0],flush=True)
      for line in lines:
          if line.startswith('PUBLIC_ACTUAL_LOADED_SYSTEM '):print(line,flush=True)
      result=json.loads(lines[-1])
      for field in ('non_granted_file_denied','direct_tcp_denied','system_discovery_complete','appcontainer','profile_environment_matches'):
          if result.get(field) is not True:raise RuntimeError('Missing witness: '+field)
      if result['capability_count']!=0:raise RuntimeError('Unexpected child capability count')
      discovery=json.loads(next(line.split(' ',1)[1] for line in lines if line.startswith('PUBLIC_SYSTEM_CLOSURE_RESULT ')))
      observed=discovery['observed'];names=tuple(sorted(observed));print('PUBLIC_OBSERVED_OS_NAMES '+json.dumps(names),flush=True)
      if not 1<=len(names)<=128 or not set(names)<=set(system) or discovery.get('preload_strict') is not True:raise RuntimeError('Strict pre-load receipt mismatch')
      for name,row in observed.items():
          if system[name]['identity']!=row['identity'] or system[name]['sha256']!=row['sha256']:raise RuntimeError('Parent/child pre-load identity mismatch')
      witness.confirm()
      refused=[]
      for name,row in observed.items():
          try:
              proof=witness.v.verify(name,loaded_scope=names,expected_identity=tuple(row['identity']))
              ok=proof['approved'] and proof.get('embeddedStatus')=='0x0' and proof.get('sha256')==row['sha256']
              print('PUBLIC_OBSERVED_SIGNATURE '+json.dumps({'name':name,'verified':ok,'embedded':proof.get('embeddedStatus'),'catalog':proof.get('catalogStatus')}),flush=True)
              if not ok:refused.append(name)
          except (OSError,ValueError,PermissionError) as exc:
              refused.append(name);print('PUBLIC_OBSERVED_REFUSED '+json.dumps({'name':name,'kind':type(exc).__name__}),flush=True)
      arch_rows=[json.loads(line.split(' ',1)[1]) for line in lines if line.startswith('PUBLIC_ARCH_FILE_API_WITNESS ')]
      if len(arch_rows)!=1 or not all(arch_rows[0].get(n) is True for n in ('actual_gui_header','actual_loaded_identity','all_file_api_symbols')) or arch_rows[0]['process_machine']!=0:raise RuntimeError('Missing exact confined native architecture/file API proof')
      print('PUBLIC_ARCH_FILE_API_WITNESS '+json.dumps(arch_rows[0]),flush=True)
      print('PUBLIC_OS_DISCOVERY_RESULT '+json.dumps({'names':names,'not_embedded_verified':refused,'missing_from_preload':sorted(set(names)-set(system)),'preload_strict':True}),flush=True)
      if refused:raise RuntimeError('One or more loaded OS images failed the strict proof')
      print('PUBLIC_CHILD_EVIDENCE '+json.dumps(result),flush=True)
      print('PUBLIC_JOB_EXIT '+json.dumps({'exit':0,'total':stats.total,'active':stats.active}),flush=True)
    finally:
      if delete(profile)!=0:raise RuntimeError('Temporary profile cleanup failed')
    print('PUBLIC_TEMPORARY_PROFILE_CLEANED',flush=True)
if __name__=='__main__':
    if len(sys.argv)==8 and sys.argv[1]=='--child':
        try:child(json.loads(sys.argv[2]),sys.argv[3],sys.argv[4],sys.argv[5],sys.argv[6],sys.argv[7])
        except BaseException as exc:
            # The probe uses no private model or user data. Do not log paths
            # or arbitrary exception text; only class and numeric Win32 code.
            import traceback
            frames=[(Path(r.filename).name,r.lineno,r.name) for r in traceback.extract_tb(exc.__traceback__)[-12:]]
            # Only generic public runner inputs are present, never secrets,
            # product material, env vars, request headers, or arbitrary files.
            detail=str(exc).replace('\r',' ').replace('\n',' ')[:600]
            child_output('PUBLIC_CHILD_FAILURE '+json.dumps({'kind':type(exc).__name__,'winerror':getattr(exc,'winerror',None),'errno':getattr(exc,'errno',None),'detail':detail,'frames':frames},ensure_ascii=True))
            raise SystemExit(1)
        finally:
            if _out is not None:_out.close()
    elif len(sys.argv)==2:parent(sys.argv[1])
    else:raise SystemExit('Usage: appcontainer_probe.py <temporary public stage>')
