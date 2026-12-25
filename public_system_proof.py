"""Read-only public Windows system DLL qualification.
System protected hardlinks are explicitly separate from application custody.
No operating system changes, bypass, network lookup, or external dependency.
"""
import ctypes as C,sys,hashlib,json,uuid
from pathlib import PureWindowsPath
D=C.c_uint32;I=C.c_int32;P=C.c_void_p;W=C.c_wchar_p;B=C.c_uint8
BAD=P(-1).value
class GUID(C.Structure):
    _fields_=[('d1',D),('d2',C.c_uint16),('d3',C.c_uint16),('d4',B*8)]
    @classmethod
    def from_text(cls,s):return cls.from_buffer_copy(uuid.UUID(s).bytes_le)
class FILETIME(C.Structure):_fields_=[('lo',D),('hi',D)]
class FileInfo(C.Structure):
    _fields_=[('attrs',D),('created',FILETIME),('last_access',FILETIME),('write',FILETIME),
              ('serial',D),('size_high',D),('size_low',D),('links',D),('id_high',D),('id_low',D)]
class TrustFile(C.Structure):_fields_=[('size',D),('path',W),('file',P),('known',P)]
class TrustCatalog(C.Structure):
    _fields_=[('size',D),('version',D),('catalog',W),('tag',W),('member',W),('file',P),
              ('hash',P),('hash_size',D),('ctl',P),('admin',P)]
class TrustData(C.Structure):
    _fields_=[('size',D),('policy',P),('sip',P),('ui',D),('revocation',D),('choice',D),
              ('selected',P),('action',D),('state',P),('url',W),('flags',D),('context',D),('sigsettings',P)]
class ProviderSigner(C.Structure):
    _fields_=[('size',D),('asof',FILETIME),('cert_count',D),('certs',P),('type',D),
              ('signer_info',P),('error',D),('counter_count',D),('counters',P),('chain',P)]
class PolicyPara(C.Structure):_fields_=[('size',D),('flags',D),('extra',P)]
class PolicyStatus(C.Structure):_fields_=[('size',D),('error',D),('chain',I),('element',I),('extra',P)]
class CatalogInfo(C.Structure):_fields_=[('size',D),('catalog',C.c_wchar*260)]
ACTION=GUID.from_text('00AAC56B-CD44-11d0-8CC2-00C04FC295EE')
CACHE_ONLY=0x1000
REV_EXCLUDE_ROOT=0x80
UNSAFE=0x400|0x1000|0x40000|0x400000
SYSTEM_NAMES=('ntdll.dll','kernel32.dll','kernelbase.dll','advapi32.dll','bcrypt.dll','crypt32.dll','wintrust.dll','sfc.dll','msvcrt.dll','ucrtbase.dll','rpcrt4.dll','sechost.dll')
def bind(library,name,restype,*args):
    f=getattr(library,name);f.restype=restype;f.argtypes=list(args);return f
def checked(result,label):
    if not result:raise OSError(C.get_last_error(),label)
    return result
class Verifier:
    def __init__(self):
        if sys.platform!='win32' or C.sizeof(P)!=8:raise PermissionError('Native Windows only')
        self.k=C.WinDLL('kernel32',winmode=0x800,use_last_error=True)
        self.t=C.WinDLL('wintrust',winmode=0x800,use_last_error=True)
        self.c=C.WinDLL('crypt32',winmode=0x800,use_last_error=True)
        self.s=C.WinDLL('sfc',winmode=0x800,use_last_error=True)
        for name,rest,args in (
            ('GetSystemDirectoryW',D,(W,D)),('CreateFileW',P,(W,D,D,P,D,D,P)),('CloseHandle',I,(P,)),
            ('GetFileType',D,(P,)),('GetFileInformationByHandle',I,(P,C.POINTER(FileInfo))),
            ('GetFinalPathNameByHandleW',D,(P,W,D,D)),('ReadFile',I,(P,P,D,C.POINTER(D),P)),
            ('SetFilePointerEx',I,(P,C.c_int64,P,D)),('GetCurrentProcess',P,()),
            ('IsWow64Process2',I,(P,C.POINTER(C.c_uint16),C.POINTER(C.c_uint16)))):
            bind(self.k,name,rest,*args)
        bind(self.s,'SfcIsFileProtected',I,P,W)
        for name,rest,args in (
            ('WinVerifyTrust',I,(P,C.POINTER(GUID),C.POINTER(TrustData))),
            ('WTHelperProvDataFromStateData',P,(P,)),('WTHelperGetProvSignerFromChain',P,(P,D,I,D)),
            ('CryptCATAdminAcquireContext2',I,(C.POINTER(P),P,W,P,D)),
            ('CryptCATAdminCalcHashFromFileHandle2',I,(P,P,C.POINTER(D),P,D)),
            ('CryptCATAdminEnumCatalogFromHash',P,(P,P,D,D,P)),
            ('CryptCATCatalogInfoFromContext',I,(P,C.POINTER(CatalogInfo),D)),
            ('CryptCATAdminReleaseCatalogContext',I,(P,P,D)),('CryptCATAdminReleaseContext',I,(P,D))):
            bind(self.t,name,rest,*args)
        bind(self.c,'CertVerifyCertificateChainPolicy',I,P,P,C.POINTER(PolicyPara),C.POINTER(PolicyStatus))
        b=C.create_unicode_buffer(1024);n=self.k.GetSystemDirectoryW(b,len(b))
        if not 0<n<len(b):raise PermissionError('System directory unavailable')
        self.root=PureWindowsPath(b.value)
        if not self.root.is_absolute() or '..' in self.root.parts:raise PermissionError('System directory noncanonical')
        h=self.open(str(self.root),directory=True)
        try:self.canon=PureWindowsPath(self.canonical(h))
        finally:checked(self.k.CloseHandle(h),'Close system directory')
    def architecture(self):
        p=C.c_uint16();n=C.c_uint16()
        checked(self.k.IsWow64Process2(self.k.GetCurrentProcess(),C.byref(p),C.byref(n)),'Native architecture')
        if p.value or n.value not in (0x8664,0xaa64):raise PermissionError('Not native Windows process')
        return hex(n.value)
    def open(self,path,directory=False):
        access=0x81 if directory else 0x80000000
        flags=0x00200000| (0x02000000 if directory else 0x08000000)
        h=self.k.CreateFileW(path,access,1,None,3,flags,None)
        if h in (0,None,BAD):raise OSError(C.get_last_error(),'Read-only system handle')
        return h
    def canonical(self,h):
        b=C.create_unicode_buffer(1024);n=self.k.GetFinalPathNameByHandleW(h,b,len(b),1)
        if not 0<n<len(b):raise PermissionError('System file canonical name unavailable')
        return b.value
    def identity(self,h):
        if self.k.GetFileType(h)!=1:raise PermissionError('Not a normal disk image')
        i=FileInfo();checked(self.k.GetFileInformationByHandle(h,C.byref(i)),'System image identity')
        if i.attrs&(UNSAFE|16) or not i.links or not(i.id_high|i.id_low):raise PermissionError('Unsafe system image type')
        return (i.attrs,i.serial,i.id_high,i.id_low,i.links,i.size_high,i.size_low,i.write.hi,i.write.lo)
    def digest(self,h,size):
        if not 0<size<=128*1024**2:raise PermissionError('System image size out of scope')
        checked(self.k.SetFilePointerEx(h,0,None,0),'Rewind image')
        digest=hashlib.sha256();buf=C.create_string_buffer(1024*1024);count=0;n=D()
        while count<size:
            checked(self.k.ReadFile(h,buf,min(len(buf),size-count),C.byref(n),None),'Read image')
            if n.value==0:raise PermissionError('Short system image read')
            digest.update(buf.raw[:n.value]);count+=n.value
        checked(self.k.SetFilePointerEx(h,0,None,0),'Rewind image')
        return digest.hexdigest()
    def root_chain(self,state):
        provider=self.t.WTHelperProvDataFromStateData(state)
        if not provider:return False
        signer=self.t.WTHelperGetProvSignerFromChain(provider,0,0,0)
        if not signer:return False
        s=C.cast(signer,C.POINTER(ProviderSigner)).contents
        if s.size<C.sizeof(ProviderSigner) or s.error or not s.chain:return False
        p=PolicyPara(C.sizeof(PolicyPara),0,None);r=PolicyStatus(C.sizeof(PolicyStatus),0,0,0,None)
        return bool(self.c.CertVerifyCertificateChainPolicy(P(7),s.chain,C.byref(p),C.byref(r))) and r.error==0
    def trust(self,choice,info):
        t=TrustData();t.size=C.sizeof(t);t.ui=2;t.revocation=1;t.choice=choice
        t.selected=C.cast(C.byref(info),P);t.action=1;t.flags=CACHE_ONLY|REV_EXCLUDE_ROOT
        status=self.t.WinVerifyTrust(P(BAD),C.byref(ACTION),C.byref(t))
        try:
            ms=status==0 and bool(t.state) and self.root_chain(t.state)
            return int(status)&0xffffffff,ms
        finally:
            if t.state:
                t.action=2
                if self.t.WinVerifyTrust(P(BAD),C.byref(ACTION),C.byref(t))!=0:
                    raise PermissionError('Windows trust-state release failed')
    def catalog(self,h,path):
        admin=P();checked(self.t.CryptCATAdminAcquireContext2(C.byref(admin),None,'SHA256',None,0),'SHA256 catalog context')
        cat=None
        try:
            n=D();checked(self.k.SetFilePointerEx(h,0,None,0),'Rewind image')
            checked(self.t.CryptCATAdminCalcHashFromFileHandle2(admin,h,C.byref(n),None,0),'Catalog hash sizing')
            if n.value!=32:raise PermissionError('Unexpected catalog SHA256 length')
            buf=(B*n.value)();checked(self.k.SetFilePointerEx(h,0,None,0),'Rewind image')
            checked(self.t.CryptCATAdminCalcHashFromFileHandle2(admin,h,C.byref(n),buf,0),'Catalog image hash')
            if n.value!=32:raise PermissionError('Catalog hash extent changed')
            cat=self.t.CryptCATAdminEnumCatalogFromHash(admin,buf,n,0,None)
            if not cat:return None,False
            row=CatalogInfo();row.size=C.sizeof(row)
            checked(self.t.CryptCATCatalogInfoFromContext(cat,C.byref(row),0),'Read catalog info')
            if not row.catalog:raise PermissionError('Catalog path missing')
            info=TrustCatalog(C.sizeof(TrustCatalog),0,row.catalog,bytes(buf).hex().upper(),path,h,C.cast(buf,P),n.value,None,admin)
            return self.trust(2,info)
        finally:
            try:
                if cat:checked(self.t.CryptCATAdminReleaseCatalogContext(admin,cat,0),'Release catalog')
            finally:checked(self.t.CryptCATAdminReleaseContext(admin,0),'Release catalog admin')
    def verify(self,name,*,loaded_scope=None,expected_identity=None):
        if name not in (SYSTEM_NAMES if loaded_scope is None else loaded_scope) or not name.endswith('.dll') or PureWindowsPath(name).name!=name:raise PermissionError('System component outside exact generic scope')
        path=str(self.root/name);h=self.open(path)
        try:
            canonical=PureWindowsPath(self.canonical(h));iden=self.identity(h)
            if expected_identity is not None and iden!=expected_identity:raise PermissionError("Actual loaded system identity differs")
            if canonical.parent!=self.canon or canonical.name.casefold()!=name:raise PermissionError('System path did not resolve as expected')
            if not self.s.SfcIsFileProtected(None,path):return {'name':name,'links':iden[4],'protected':False,'approved':False}
            sz=(iden[5]<<32)|iden[6];digest=self.digest(h,sz)
            embedded,ms=self.trust(1,TrustFile(C.sizeof(TrustFile),path,h,None))
            catalog=None
            # Catalog trust is a distinct signature for the same exact file,
            # not a relaxation of a failed integrity or cached revocation check.
            # Do not attempt catalog if embedded verification actually found
            # an invalid/revoked signature: only TRUST_E_NOSIGNATURE.
            if embedded==0x800b0100:catalog,ms=self.catalog(h,path)
            if self.identity(h)!=iden or PureWindowsPath(self.canonical(h))!=canonical or self.digest(h,sz)!=digest:
                raise PermissionError('System file changed during proof')
            return {'name':name,'links':iden[4],'protected':True,'bytes':sz,'sha256':digest,
                    'embeddedStatus':hex(embedded),'catalogStatus':None if catalog is None else hex(catalog),
                    'microsoftRoot':ms,'approved':bool(ms and (embedded==0 or catalog==0))}
        finally:checked(self.k.CloseHandle(h),'Close image')
def loaded_modules(v,app_root):
    k=v.k
    bind(k,'K32EnumProcessModulesEx',I,P,C.POINTER(P),D,C.POINTER(D),D)
    bind(k,'GetModuleFileNameW',D,P,W,D)
    handles=(P*384)();used=D()
    checked(k.K32EnumProcessModulesEx(k.GetCurrentProcess(),handles,C.sizeof(handles),C.byref(used),3),'Loaded module inventory')
    if not 0<used.value<=C.sizeof(handles) or used.value%C.sizeof(P):raise PermissionError('Loaded image extent')
    observed={}
    for i in range(used.value//C.sizeof(P)):
        h=handles[i];buf=C.create_unicode_buffer(1024);n=k.GetModuleFileNameW(h,buf,len(buf))
        if not h or not 0<n<len(buf):raise PermissionError('Loaded module path unavailable')
        pp=PureWindowsPath(buf.value)
        if pp.parent==v.root:
            if pp.suffix.casefold()!='.dll':raise PermissionError('Unexpected system file extension')
            file=v.open(str(pp))
            try:
                canon=PureWindowsPath(v.canonical(file));ident=v.identity(file)
                if canon.parent!=v.canon or canon.name.casefold()!=pp.name.casefold():raise PermissionError('Actual loaded system alias mismatch')
            finally:checked(k.CloseHandle(file),'Close loaded system image')
            observed[h]=(str(pp),ident)
        elif pp.parent==PureWindowsPath(app_root):
            # Remaining exact staged Python members are independently verified
            # by the generic parent-child runtime receipt checker.
            observed[h]=(str(pp),None)
        else:raise PermissionError('Unexpected loaded image outside system or staged Python')
    return observed
def qualify_loaded(v,app_root,emit):
    # Additional OS providers loaded by the verifier itself must be covered.
    # Iterate until the exact live image set is stable; fail on churn.
    done={};old={}
    for attempt in range(4):
        rows=loaded_modules(v,app_root)
        if any(h in rows and rows[h]!=value for h,value in old.items()):raise PermissionError('Loaded image identity changed')
        names={PureWindowsPath(path).name.casefold() for path,identity in rows.values() if identity is not None}
        for h,(path,identity) in rows.items():
            if identity is None or h in done:continue
            n=PureWindowsPath(path).name.casefold()
            proof=v.verify(n,loaded_scope=names,expected_identity=identity)
            emit('PUBLIC_ACTUAL_LOADED_SYSTEM '+json.dumps(proof))
            if not proof['approved']:raise PermissionError('Loaded system image proof refused: '+n)
            current=v.open(path)
            try:
                if v.identity(current)!=identity or PureWindowsPath(v.canonical(current)).parent!=v.canon:
                    raise PermissionError('Actual system image identity differs after signature verification')
            finally:checked(v.k.CloseHandle(current),'Close verified loaded image')
            done[h]=proof
        after=loaded_modules(v,app_root)
        if rows==after:
            return {'system_images':sum(r[1] is not None for r in rows.values()),'local_python_images':sum(r[1] is None for r in rows.values()),
                    'all_system_images_approved':True,'stable_passes':attempt+1}
        old=rows
    raise PermissionError('System image inventory remained unstable')
def main():
    v=Verifier();print('PUBLIC_NATIVE_ARCH',v.architecture(),flush=True)
    rows=[]
    for n in SYSTEM_NAMES:
        try:r=v.verify(n)
        except Exception as e:r={'name':n,'approved':False,'error':type(e).__name__+': '+str(e)}
        rows.append(r);print('PUBLIC_SYSTEM_MODULE '+json.dumps(r),flush=True)
    if not all(r['approved'] for r in rows):raise SystemExit('One or more native OS signatures failed closed.')
if __name__=='__main__':main()
