"""Read-only exact named AppContainer enumeration; outputs only requested labels.
No profile creation/deletion, no ACL changes, model, files, or network requests.
A zero count is supplementary evidence, not exhaustive registration proof.
"""
import ctypes as C,sys,json,re
P=C.c_void_p;D=C.c_uint32;B=C.c_int32;W=C.c_wchar_p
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
def exact_match(rows,name,expected_sid,expected_user_sid):
    matched=0;wrong=0;other=0
    for label,sid,user in rows:
        if label.casefold()!=name.casefold():continue
        if user!=expected_user_sid:other+=1
        elif sid!=expected_sid:wrong+=1
        else:matched+=1
    if matched>1 or wrong or other:raise PermissionError('Ambiguous exact profile enumeration')
    return matched==1
def inspect(name,expected_sid,expected_user_sid):
    names=(name,)
    if sys.platform!='win32' or C.sizeof(P)!=8:raise PermissionError('Native 64-bit Windows required')
    if not 1<=len(names)<=8 or any(type(n) is not str or not re.fullmatch('[A-Za-z0-9.]{1,120}',n) for n in names) or len({n.casefold() for n in names})!=len(names):raise ValueError('Exact distinct profile names required')
    k=C.WinDLL('kernel32',winmode=0x800,use_last_error=True)
    a=C.WinDLL('advapi32',winmode=0x800,use_last_error=True)
    fw=C.WinDLL('firewallapi',winmode=0x800,use_last_error=True)
    current=bind(k,'GetCurrentProcess',P)();p=C.c_ushort();n=C.c_ushort()
    ok(bind(k,'IsWow64Process2',B,P,C.POINTER(C.c_ushort),C.POINTER(C.c_ushort))(current,C.byref(p),C.byref(n)),'native architecture')
    if p.value or n.value not in (0x8664,0xaa64):raise PermissionError('Emulated or unsupported process')
    close=bind(k,'CloseHandle',B,P)
    sidlen=bind(a,'GetLengthSid',D,P);sidvalid=bind(a,'IsValidSid',B,P)
    def sidbytes(s):
        ok(sidvalid(s),'valid SID');z=sidlen(s)
        if not 8<=z<=68:raise ValueError('SID extent')
        return C.string_at(s,z)
    token=P();ok(bind(a,'OpenProcessToken',B,P,D,C.POINTER(P))(current,8,C.byref(token)),'current user token')
    try:
        gettoken=bind(a,'GetTokenInformation',B,P,C.c_int,P,D,C.POINTER(D))
        need=D();gettoken(token,1,None,0,C.byref(need))
        if not 1<=need.value<=65536:raise RuntimeError('token extent')
        buf=C.create_string_buffer(need.value);ok(gettoken(token,1,buf,need.value,C.byref(need)),'token user')
        user_sid=sidbytes(P.from_buffer(buf).value)
    finally:ok(close(token),'close token')
    if expected_user_sid is not None and user_sid!=expected_user_sid:raise PermissionError('Exact current owner SID differs')
    enum=bind(fw,'NetworkIsolationEnumAppContainers',D,D,C.POINTER(D),C.POINTER(C.POINTER(APP)))
    enumfree=bind(fw,'NetworkIsolationFreeAppContainers',D,C.POINTER(APP))
    count=D();entries=C.POINTER(APP)();rc(enum(1,C.byref(count),C.byref(entries)),'read-only enumeration')
    observed=[]
    try:
        if count.value>100000 or count.value and not entries:raise RuntimeError('enumeration extent')
        for i in range(count.value):
            row=entries[i]
            if row.name and row.name.casefold()==name.casefold():
                observed.append((row.name,sidbytes(row.app_sid),sidbytes(row.user_sid)))
    finally:
        if entries:rc(enumfree(entries),'free enumeration')
    return exact_match(observed,name,expected_sid,user_sid),user_sid,int(n.value)
def main():
    import uuid
    name='PublicSidEnumFixture.'+uuid.uuid4().hex
    u=C.WinDLL('userenv',winmode=0x800,use_last_error=True);a=C.WinDLL('advapi32',winmode=0x800,use_last_error=True)
    create=bind(u,'CreateAppContainerProfile',C.c_int32,W,W,W,P,D,C.POINTER(P));delete=bind(u,'DeleteAppContainerProfile',C.c_int32,W)
    derive=bind(u,'DeriveAppContainerSidFromAppContainerName',C.c_int32,W,C.POINTER(P))
    free=bind(a,'FreeSid',P,P);length=bind(a,'GetLengthSid',D,P);valid=bind(a,'IsValidSid',B,P)
    def sidbytes(p):
        ok(valid(p),'valid derived SID');size=length(p)
        if not 8<=size<=68:raise PermissionError('Exact SID extent')
        return C.string_at(p,size)
    def get_sid(n):
        p=P();rc(derive(n,C.byref(p)),'derive exact fixture SID')
        try:return sidbytes(p)
        finally:
            if free(p):raise RuntimeError('Release derived fixture SID')
    expected=get_sid(name);wrong=get_sid(name+'Other')
    if wrong==expected:raise PermissionError('Distinct synthetic fixture SID required')
    before,owner,arch=inspect(name,expected,None)
    if before or arch!=int(sys.argv[1],16):raise PermissionError('Exact absent initial profile/native lane required')
    p=P();hr=create(name,'Public disposable SID fixture','Read-only exact enum SID control',None,0,C.byref(p))
    if hr!=0 or not p:raise OSError(hr,'Atomic create exact fixture')
    during=False;wrong_refused=False
    try:
        if sidbytes(p)!=expected:raise PermissionError('Atomic create SID differs from independent derivation')
        during,_,_=inspect(name,expected,owner)
        try:inspect(name,wrong,owner)
        except PermissionError:wrong_refused=True
        if not during or not wrong_refused:raise PermissionError('Exact enumeration failed to corroborate correct SID or reject wrong SID')
    finally:
        hr=delete(name)
        if free(p):raise RuntimeError('SID release')
        if hr!=0:raise OSError(hr,'Delete exact owned fixture')
    after,_,_=inspect(name,expected,owner)
    if after:raise PermissionError('Fixture still enumerated')
    print(json.dumps({'result':'PASS_PUBLIC_EXACT_PROFILE_SID_ENUM','native_machine':hex(arch),'before':before,'during_exact_sid':during,'wrong_sid_refused':wrong_refused,'after':after,'profile_deletion_only_fixture':True,'no_acl_mutation':True,'registration_absence_exhaustively_proven':False},sort_keys=True))
if __name__=='__main__':main()
