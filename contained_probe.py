"""Independent, public synthetic Windows AppContainer qualification.
No AI assets, application source, private data or policy changes.
Only one temporary app-specific profile and temporary test directory grants.
"""
import ctypes as C
import hashlib, errno, msvcrt, threading, json, os, socket, subprocess, sys, time, uuid
from pathlib import Path
PUBLIC_PROMPTS=['Explain, in three clear sentences, why a DNS resolver may return an old IP address after a record changes and what TTL controls.', 'Explain, in three clear sentences, why a DNS resolver may return an old IP address after a record changes and what TTL controls.', 'Python: a = [1, 2]; b = a; b.append(3); print(a). Give the exact printed output and briefly explain why.', 'Python: a = [1, 2]; b = a; b.append(3); print(a). Give the exact printed output and briefly explain why.', 'A workshop has four groups of 13 students. Six students leave and the remainder are split equally into two rooms. How many are in each room? Show a short calculation.', 'A workshop has four groups of 13 students. Six students leave and the remainder are split equally into two rooms. How many are in each room? Show a short calculation.', 'Use the following dated synthetic records, not outside facts.\nMonday 09:00: The Aster relay badge was amber. The north room contained three crates and the west room contained five.\nMonday 11:00: The workshop guide listed a twelve-minute safety briefing. The east cabinet contained blank forms.\nMonday 14:00: The delivery clerk counted seven sealed envelopes, then placed a blue label on the envelope box.\nTuesday 08:00: The maintenance log recorded normal power, a working fan, and no scheduled changes to the old badge.\nTuesday 10:00: The public notice listed two approved routes through the lobby. The spare keys remained in the cabinet.\nTuesday 13:00: The training schedule moved the networking session from the afternoon to the morning for Wednesday.\nWednesday 09:00: The inventory team counted four red markers, six pencils and three notebooks on the north table.\nWednesday 12:00: A technician replaced a worn cable on the Beryl relay. This task did not change any badge.\nWednesday 16:00: A committee reviewed the public schedule and confirmed the Thursday room booking.\nWednesday 12:30: The documentation desk filed a separate sample card; no relay badge change was recorded for this entry.\nWednesday 13:30: The documentation desk filed a separate sample card; no relay badge change was recorded for this entry.\nWednesday 14:30: The documentation desk filed a separate sample card; no relay badge change was recorded for this entry.\nWednesday 15:30: The documentation desk filed a separate sample card; no relay badge change was recorded for this entry.\nWednesday 16:30: The documentation desk filed a separate sample card; no relay badge change was recorded for this entry.\nWednesday 17:30: The documentation desk filed a separate sample card; no relay badge change was recorded for this entry.\nThursday 08:00: The Aster relay badge was still amber at the start of the morning. The east door was open.\nThursday 11:00: The technician changed the Aster relay badge to teal and recorded that it overrides all earlier entries.\nThursday 14:00: The Beryl relay badge was blue. A training poster described a violet sample marker, unrelated to Aster.\nFriday 09:00: The room schedule was updated again, with no further Aster relay badge changes.\nFriday 12:00: The inventory supervisor confirmed that the most recent explicit record for a badge should be used when older records conflict.\nWhat is the latest recorded Aster relay badge color, which entry establishes it, and why should the older amber entry not be used?', 'Use the following dated synthetic records, not outside facts.\nMonday 09:00: The Aster relay badge was amber. The north room contained three crates and the west room contained five.\nMonday 11:00: The workshop guide listed a twelve-minute safety briefing. The east cabinet contained blank forms.\nMonday 14:00: The delivery clerk counted seven sealed envelopes, then placed a blue label on the envelope box.\nTuesday 08:00: The maintenance log recorded normal power, a working fan, and no scheduled changes to the old badge.\nTuesday 10:00: The public notice listed two approved routes through the lobby. The spare keys remained in the cabinet.\nTuesday 13:00: The training schedule moved the networking session from the afternoon to the morning for Wednesday.\nWednesday 09:00: The inventory team counted four red markers, six pencils and three notebooks on the north table.\nWednesday 12:00: A technician replaced a worn cable on the Beryl relay. This task did not change any badge.\nWednesday 16:00: A committee reviewed the public schedule and confirmed the Thursday room booking.\nWednesday 12:30: The documentation desk filed a separate sample card; no relay badge change was recorded for this entry.\nWednesday 13:30: The documentation desk filed a separate sample card; no relay badge change was recorded for this entry.\nWednesday 14:30: The documentation desk filed a separate sample card; no relay badge change was recorded for this entry.\nWednesday 15:30: The documentation desk filed a separate sample card; no relay badge change was recorded for this entry.\nWednesday 16:30: The documentation desk filed a separate sample card; no relay badge change was recorded for this entry.\nWednesday 17:30: The documentation desk filed a separate sample card; no relay badge change was recorded for this entry.\nThursday 08:00: The Aster relay badge was still amber at the start of the morning. The east door was open.\nThursday 11:00: The technician changed the Aster relay badge to teal and recorded that it overrides all earlier entries.\nThursday 14:00: The Beryl relay badge was blue. A training poster described a violet sample marker, unrelated to Aster.\nFriday 09:00: The room schedule was updated again, with no further Aster relay badge changes.\nFriday 12:00: The inventory supervisor confirmed that the most recent explicit record for a badge should be used when older records conflict.\nWhat is the latest recorded Aster relay badge color, which entry establishes it, and why should the older amber entry not be used?']
PUBLIC_CASES=['dns-48', 'dns-128', 'python-alias-48', 'python-alias-128', 'workshop-48', 'workshop-128', 'long-context-48', 'long-context-128']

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
    if len(python)!=35 or 'vcruntime140_1.dll' in python or '_remote_debugging.pyd' in python or not {'pythonw.exe','python.exe','python314.dll','python314._pth','python314.zip'}<=python:
        raise RuntimeError('Unexpected exact official interpreter inventory')
    if runtime!={'onnxruntime.dll','onnxruntime-genai.dll','onnxruntime_providers_shared.dll','msvcp140.dll','msvcp140_1.dll','msvcp140_atomic_wait.dll'}:
        raise RuntimeError('Unexpected runtime file set')
    return {'python/'+n for n in python}|{'runtime/'+n for n in runtime}
def verify_runtime_receipt(k,root,receipt,loaded):
    root=Path(root)
    if set(receipt)!=exact_inventory(root):raise RuntimeError('Unexpected full runtime receipt')
    close=bind(k,'CloseHandle',B,P)
    mandatory={'pythonw.exe','python314.dll','vcruntime140.dll','onnxruntime.dll','onnxruntime-genai.dll','msvcp140.dll','msvcp140_1.dll','msvcp140_atomic_wait.dll'}
    loaded_count=0
    for relative,(expected,digest) in receipt.items():
        path=root/relative
        h=direct_file(k,path)
        try:
            if file_id(k,h)!=expected:raise RuntimeError('Exact direct file identity mismatch')
            if handle_hash(k,h,byte_count(expected))!=digest:raise RuntimeError('Exact direct locked file bytes mismatch')
            if loaded and path.suffix.lower() in ('.exe','.dll','.pyd'):
                name=path.name
                module=None if name=='pythonw.exe' else bind(k,'GetModuleHandleW',P,W)(name)
                if module or name=='pythonw.exe':
                    buf=C.create_unicode_buffer(1024)
                    n=bind(k,'GetModuleFileNameW',D,P,W,D)(module,buf,len(buf))
                    if not 0<n<len(buf):raise RuntimeError('Loaded module path unavailable')
                    actual=direct_file(k,buf.value)
                    try:
                        if file_id(k,actual)!=expected:raise RuntimeError('Loaded module identity mismatch')
                    finally:require(close(actual),'close loaded image handle')
                    loaded_count+=1
                elif name in mandatory:raise RuntimeError('Expected image not loaded')
        finally:require(close(h),'close direct file handle')
    child_output('PUBLIC_PARENT_CHILD_RUNTIME_IDENTITIES '+json.dumps({'loaded':loaded,'exact_files':len(receipt),'loaded_images':loaded_count,'held_handle_hashes':True}))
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
def child(entries,secret,ip,appdata,root,nonce):
    k,a,_=api();current=bind(k,'GetCurrentProcess',P)()
    global _out
    inp,_out=child_pipes(k)
    with inp:
        line=inp.readline(16385)
        if not line.endswith(b'\n') or len(line)>16384:raise RuntimeError('Invalid custody frame extent')
        def unique(pairs):
            values=dict(pairs)
            if len(values)!=len(pairs):raise RuntimeError('Duplicate custody key')
            return values
        frame=json.loads(line,object_pairs_hook=unique)
        if set(frame)!={'op','nonce','receipt'} or frame['op']!='custody' or frame['nonce']!=nonce or len(nonce)!=32:raise RuntimeError('Invalid inherited readiness challenge')
        receipt=frame['receipt']
    child_output('PUBLIC_DISTINCT_PIPE_HANDSHAKE')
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
    from buffer_worker import main
    sections={}
    try:
        for name,handle,length,digest in entries:
            if name in sections:raise RuntimeError('Duplicate section')
            sections[name]=ChildSection(k,handle,length)
            hsh=hashlib.sha256()
            for off in range(0,length,1024*1024):
                arr=(C.c_ubyte*min(1024*1024,length-off)).from_address(sections[name].address+off)
                hsh.update(memoryview(arr).cast('B'))
            if hsh.hexdigest()!=digest:raise RuntimeError('Child public section hash mismatch')
        if set(sections)!=set(('public-split.onnx','public-part-00.bin','public-part-01.bin','genai_config.json','tokenizer_config.json','tokenizer.json')):raise RuntimeError('Missing sections')
        child_output('PUBLIC_READ_ONLY_SECTION_WITNESS')
        child_output('PUBLIC_CHILD_ALL_MODEL_SECTION_HASHES_VERIFIED')
        main(Path(root),'arm64',PUBLIC_PROMPTS,sections,lambda v,**kw:child_output(str(v)),lambda:verify_runtime_receipt(k,root,receipt,True))
    finally:
        for section in reversed(list(sections.values())):section.close()
    child_output('PUBLIC_READ_ONLY_MAPPINGS_CLOSED')
    child_output(json.dumps(observations|{'section_read':True,'section_write_denied':True,'non_granted_file_denied':True,'direct_tcp_denied':True,'clean_mapping_close':True}))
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
        pins=json.loads((code/'model-hashes.json').read_text())
        from split_public_model import main as split_model
        derived=split_model(root/'model')
        if set(derived)!={'public-split.onnx','public-part-00.bin','public-part-01.bin'}:raise RuntimeError('Unexpected split set')
        pins.update({name:row[1] for name,row in derived.items()})
        # Remove only the disposable staged publisher originals after verified
        # lossless transformation, so the worker cannot depend on a >4GiB file.
        for name in ('model.onnx','model.onnx.data'):
            (root/'model'/name).unlink()
            del pins[name]
        if set(p.name for p in (root/'model').iterdir())!=set(pins) or any(p.stat().st_size>=2**32 for p in (root/'model').iterdir()):
            raise RuntimeError('Unexpected split-only public storage inventory')
        print('PUBLIC_SPLIT_ONLY_DIRECTORY_ALL_FILES_UNDER_4GIB',flush=True)
        names=('public-split.onnx','public-part-00.bin','public-part-01.bin','genai_config.json','tokenizer_config.json','tokenizer.json')
        confirm_dirs,canonical_file=parent_directory_lease(k,root,(app,root/'runtime',root/'model',code),stack)
        current=bind(k,'GetCurrentProcess',P)()
        entries=[];file_custody=[]
        for name in names:
            path=root/'model'/name
            h=direct_file(k,path)
            if h in (None,INVALID):raise OSError(C.get_last_error(),'parent model file')
            stack.callback(close,h)
            length=C.c_int64();require(bind(k,'GetFileSizeEx',B,P,C.POINTER(C.c_int64))(h,C.byref(length)),'model length')
            row=file_id(k,h)
            if canonical(k,h)!=canonical_file(path) or handle_hash(k,h,length.value)!=pins[name]:raise RuntimeError('Pinned public model changed')
            file_custody.append((h,canonical_file(path),row))
            section=require(bind(k,'CreateFileMappingW',P,P,P,D,D,D,W)(h,None,2,0,0,None),'file-backed read-only section')
            stack.callback(close,section)
            rh=P()
            require(bind(k,'DuplicateHandle',B,P,P,P,C.POINTER(P),D,B,D)(current,section,current,C.byref(rh),4,True,0),'duplicate section read-only')
            stack.callback(close,rh)
            entries.append([name,rh.value,length.value,pins[name]])
        for name in sorted(set(pins)-set(names)):
            path=root/'model'/name;h=direct_file(k,path);stack.callback(close,h)
            row=file_id(k,h)
            if canonical(k,h)!=canonical_file(path) or handle_hash(k,h,byte_count(row))!=pins[name]:raise RuntimeError('Unexpected public model metadata')
            file_custody.append((h,canonical_file(path),row))
        for path in sorted(code.iterdir()):
            if path.name not in {'contained_probe.py','buffer_worker.py','model-hashes.json','split_public_model.py','inspect_pe.py','vc_stage.py'}:raise RuntimeError('unexpected public code file')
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
            if set(receipt)!=exact_inventory(root) or set(p.name for p in (root/'model').iterdir())!=set(pins):raise RuntimeError('Inventory changed')
            for h,key,row in file_custody:
                if canonical(k,h)!=key or file_id(k,h)!=row:raise RuntimeError('Parent file custody changed')
        confirm_inputs()
        print('PUBLIC_PARENT_PINNED_MODEL_SECTIONS_READY',flush=True)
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
        pi=PI();cmd=C.create_unicode_buffer(subprocess.list2cmdline([str(exe),'-I','-B',str(script),'--child',json.dumps(entries,separators=(',',':')),str(root/'model'/'public-part-00.bin'),ip,appdata,str(root),nonce]))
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
            frame=(json.dumps({'op':'custody','nonce':nonce,'receipt':receipt},separators=(',',':'))+'\n').encode('utf-8')
            if len(frame)>16384:raise RuntimeError('Unbounded custody frame')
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
            confirm_inputs();print('PUBLIC_PARENT_CUSTODY_RECHECKED_AFTER_CHILD',flush=True)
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
      for prefix in ('PUBLIC_DISTINCT_PIPE_HANDSHAKE','PUBLIC_RESTRICTED_DIRECTORY_DIAGNOSTIC ','PUBLIC_PROFILE_ENVIRONMENT_MATCH','PUBLIC_READ_ONLY_SECTION_WITNESS','PUBLIC_FILE_DENIED ','PUBLIC_TCP_DENIED '):
          witnesses=[line for line in lines if line.startswith(prefix)]
          if len(witnesses)!=1:raise RuntimeError('Exact child witness missing: '+prefix)
          print(witnesses[0],flush=True)
      for marker in ('PUBLIC_CHILD_ALL_MODEL_SECTION_HASHES_VERIFIED','PUBLIC_TWO_INITIALIZER_BUFFERS_BOUND','PUBLIC_MEMORY_CONFIG_MODEL_CREATED','GENAI_SHUTDOWN_OK','PUBLIC_READ_ONLY_MAPPINGS_CLOSED'):
          if lines.count(marker)!=1:raise RuntimeError('Missing inference witness: '+marker)
      print('PUBLIC_CHILD_ALL_MODEL_SECTION_HASHES_VERIFIED',flush=True)
      print('PUBLIC_TWO_INITIALIZER_BUFFERS_BOUND',flush=True)
      if lines.count('PUBLIC_LOADED_PATHS_MATCH')!=len(PUBLIC_PROMPTS)+1:raise RuntimeError('Incomplete loaded path witness')
      id_lines=[line for line in lines if line.startswith('PUBLIC_PARENT_CHILD_RUNTIME_IDENTITIES ')]
      if len(id_lines)!=len(PUBLIC_PROMPTS)+2:raise RuntimeError('Missing exact runtime identity witnesses')
      for line in id_lines:print(line,flush=True)
      responses=[json.loads(line) for line in lines if line.startswith('{') and '"answer"' in line]
      if len(responses)!=len(PUBLIC_PROMPTS) or any(r['case_index']!=i or r['prompt']!=PUBLIC_PROMPTS[i] or not r['finished'] or r['budget']!=(48 if i%2==0 else 128) for i,r in enumerate(responses)):
          raise RuntimeError('Bounded independent response suite incomplete')
      for i,r in enumerate(responses):
          print('PUBLIC_CASE_RESULT '+json.dumps({'case':PUBLIC_CASES[i],**r}),flush=True)
      print('PUBLIC_EXPRESSION_PROBE '+json.dumps({'completed_cases':len(responses),'token_caps_reached':sum(r['token_cap_reached'] for r in responses),'unexpected_finish':sum(r['unexpected_finish'] for r in responses),'mode_order':'official-next-token-paired-budget'}),flush=True)
      if any(r['unexpected_finish'] or r['session_terminated'] or not (r['eos_step_observed'] or r['token_cap_reached']) for r in responses):raise RuntimeError('Unexpected actual model completion witness')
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
    if len(sys.argv)==8 and sys.argv[1]=='--child':
        try:child(json.loads(sys.argv[2]),sys.argv[3],sys.argv[4],sys.argv[5],sys.argv[6],sys.argv[7])
        except BaseException as exc:
            # The probe uses no private model or user data. Do not log paths
            # or arbitrary exception text; only class and numeric Win32 code.
            child_output('PUBLIC_CHILD_FAILURE '+json.dumps({'kind':type(exc).__name__,'winerror':getattr(exc,'winerror',None),'errno':getattr(exc,'errno',None)}))
            raise SystemExit(1)
        finally:
            if _out is not None:_out.close()
    elif len(sys.argv)==2:parent(sys.argv[1])
    else:raise SystemExit('Usage: appcontainer_probe.py <temporary public stage>')
