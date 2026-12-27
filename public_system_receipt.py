"""Generic parent-proven protected OS image custody, restricted child exact
direct-handle proof. No AppContainer root lookup, permission expansion or
acceptance based on path text alone."""
import ctypes as C,sys,hashlib
from pathlib import PureWindowsPath
from public_system_proof import Verifier,D,I,P,W,FileInfo,UNSAFE,BAD,bind,checked
def modules(k):
    bind(k,'GetCurrentProcess',P)
    bind(k,'K32EnumProcessModulesEx',I,P,C.POINTER(P),D,C.POINTER(D),D)
    bind(k,'GetModuleFileNameW',D,P,W,D)
    handles=(P*384)();used=D()
    checked(k.K32EnumProcessModulesEx(k.GetCurrentProcess(),handles,C.sizeof(handles),C.byref(used),3),'Current process loaded modules')
    if not 0<used.value<=C.sizeof(handles) or used.value%C.sizeof(P):raise PermissionError('Loaded module extent')
    rows=[]
    for h in handles[:used.value//C.sizeof(P)]:
        buf=C.create_unicode_buffer(1024);n=k.GetModuleFileNameW(h,buf,len(buf))
        if not h or not 0<n<len(buf):raise PermissionError('Module path unavailable')
        rows.append((h,PureWindowsPath(buf.value)))
    if len(set(h for h,_ in rows))!=len(rows):raise PermissionError('Repeated loaded handles')
    return rows
class ParentWitness:
    def __init__(self,app):
        import sqlite3,winreg,ssl
        self.v=Verifier();self.held={};self.app=PureWindowsPath(app)
        # Exact expected baseline from actual contained public ARM64 child,
        # before trust-provider libraries were loaded. Parent-only modules
        # must not cause an unrelated child requirement. Only successfully
        # verified members enter the receipt; child refuses every unknown.
        names=tuple(["ntdll.dll","kernel32.dll","kernelbase.dll","ucrtbase.dll","ws2_32.dll","rpcrt4.dll","advapi32.dll","msvcrt.dll","sechost.dll","version.dll","bcrypt.dll","bcryptprimitives.dll","ole32.dll","msvcp_win.dll","gdi32.dll","win32u.dll","gdi32full.dll","user32.dll","combase.dll","oleaut32.dll","imm32.dll","crypt32.dll","iphlpapi.dll","userenv.dll","mswsock.dll"])
        required=(*names,'dbghelp.dll','dxgi.dll','powrprof.dll','setupapi.dll','umpdc.dll','windowscodecs.dll','winhttp.dll')
        # Exact eight additional names observed through public model creation and generation.
        # Each still requires local canonical WRP, embedded Microsoft proof,
        # stable identity and hash before admission; no wildcard rule.
        model_candidates=('cfgmgr32.dll','devobj.dll','directxdatabasehelper.dll','dxcore.dll','kernel.appcore.dll','msasn1.dll','wintrust.dll','cryptbase.dll')
        names=(*required,*model_candidates,'shell32.dll')
        try:
            for name in names:
                h=None
                try:
                    h=self.v.open(str(self.v.root/name))
                    ident=self.v.identity(h);canonical=PureWindowsPath(self.v.canonical(h))
                    if canonical.parent!=self.v.canon or canonical.name.casefold()!=name:raise PermissionError('Parent canonical OS alias differs')
                    proof=self.v.verify(name,loaded_scope=names,expected_identity=ident)
                    if not proof['approved'] or proof['embeddedStatus']!='0x0':raise PermissionError('Parent protected embedded image proof refused')
                    if self.v.identity(h)!=ident or PureWindowsPath(self.v.canonical(h))!=canonical:raise PermissionError('Parent OS identity changed')
                    self.held[name]=(h,{'identity':list(ident),'sha256':proof['sha256'],'canonical':str(canonical),'links':proof['links']})
                    h=None
                except (PermissionError,OSError) as e:
                    print('PUBLIC_PARENT_OS_REFUSED '+name+' '+str(e),flush=True)
                finally:
                    if h is not None:checked(self.v.k.CloseHandle(h),'Close refused OS image')
            if not set(required)<=set(self.held):raise PermissionError('Required protected OS receipt incomplete')
            print('PUBLIC_PRELOAD_PROOF '+str(len(self.held)),flush=True)
            self.confirm()
        except BaseException:
            self.close();raise
    def confirm(self):
        for n,(h,row) in self.held.items():
            if list(self.v.identity(h))!=row['identity'] or self.v.canonical(h)!=row['canonical']:
                raise PermissionError('Parent retained protected OS image changed')
    def receipt(self):
        self.confirm();return {n:r for n,(_,r) in self.held.items()}
    def close(self):
        for name,(h,_) in reversed(tuple(self.held.items())):
            checked(self.v.k.CloseHandle(h),'Release exact parent OS image')
            del self.held[name]
def check_child(app,system,runtime=None,local_names=None):
    if type(system) is not dict or not 1<=len(system)<=128:raise PermissionError('Bounded parent OS receipt required')
    import sqlite3,winreg,ssl
    k=C.WinDLL('kernel32',winmode=0x800,use_last_error=True)
    for name,rest,args in (('GetSystemDirectoryW',D,(W,D)),('CreateFileW',P,(W,D,D,P,D,D,P)),('CloseHandle',I,(P,)),
        ('GetFileType',D,(P,)),('GetFileInformationByHandle',I,(P,C.POINTER(FileInfo))),('ReadFile',I,(P,P,D,C.POINTER(D),P))):
        bind(k,name,rest,*args)
    root=C.create_unicode_buffer(1024);n=k.GetSystemDirectoryW(root,len(root))
    if not 0<n<len(root):raise PermissionError('OS native directory unavailable')
    root=PureWindowsPath(root.value);app=PureWindowsPath(app);seen={}
    before=modules(k)
    for _,path in before:
        if path.parent==app or (runtime is not None and path.parent==PureWindowsPath(runtime)):
            relative=('python/' if path.parent==app else 'runtime/')+path.name
            if local_names is None or relative.casefold() not in {name.casefold() for name in local_names}:raise PermissionError('Unexpected local image')
            continue # exact module identity checked separately
        if path.parent!=root:raise PermissionError('Loaded image outside protected system and exact app-local Python')
        name=path.name.casefold()
        if name not in system:raise PermissionError('Unexpected actual loaded system image: '+name)
        row=system[name]
        if set(row)!={'identity','sha256','canonical','links'} or row['links']<1:raise PermissionError('Invalid parent OS receipt row')
        h=k.CreateFileW(str(path),0x80000000,1,None,3,0x00200000|0x08000000,None)
        if h in (None,0,BAD):raise OSError(C.get_last_error(),'Direct loaded system image')
        try:
            def identity():
                i=FileInfo();checked(k.GetFileInformationByHandle(h,C.byref(i)),'Exact child OS file identity')
                if k.GetFileType(h)!=1 or i.attrs&(UNSAFE|16) or not i.links or not(i.id_high|i.id_low):raise PermissionError('Unsafe child OS image')
                return [i.attrs,i.serial,i.id_high,i.id_low,i.links,i.size_high,i.size_low,i.write.hi,i.write.lo]
            got=identity()
            if got!=row['identity']:raise PermissionError('Child loaded OS identity differs from retained parent: '+name)
            size=(got[5]<<32)|got[6]
            if not 0<size<=128*1024**2:raise PermissionError('Child system image extent refused')
            dig=hashlib.sha256();buf=C.create_string_buffer(1024*1024);count=0;amount=D()
            while count<size:
                checked(k.ReadFile(h,buf,min(len(buf),size-count),C.byref(amount),None),'Read child system image')
                if not amount.value:raise PermissionError('Short system image')
                dig.update(buf.raw[:amount.value]);count+=amount.value
            if dig.hexdigest()!=row['sha256'] or identity()!=got:raise PermissionError('Child OS hash/identity differs')
            seen[name]={'sha256':dig.hexdigest(),'links':got[4]}
        finally:checked(k.CloseHandle(h),'Close direct child OS file')
    if before!=modules(k):raise PermissionError('Child loaded image inventory changed')
    return seen
