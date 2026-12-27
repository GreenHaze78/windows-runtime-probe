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
def inspect(names):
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
    enum=bind(fw,'NetworkIsolationEnumAppContainers',D,D,C.POINTER(D),C.POINTER(C.POINTER(APP)))
    enumfree=bind(fw,'NetworkIsolationFreeAppContainers',D,C.POINTER(APP))
    count=D();entries=C.POINTER(APP)();rc(enum(1,C.byref(count),C.byref(entries)),'read-only enumeration')
    mapping={x.casefold():x for x in names}
    matches={x:0 for x in names};other_user={x:0 for x in names}
    try:
        if count.value>100000 or count.value and not entries:raise RuntimeError('enumeration extent')
        for i in range(count.value):
            row=entries[i]
            if row.name and row.name.casefold() in mapping:
                label=mapping[row.name.casefold()]
                sidbytes(row.app_sid)
                if sidbytes(row.user_sid)==user_sid:matches[label]+=1
                else:other_user[label]+=1
    finally:
        if entries:rc(enumfree(entries),'free enumeration')
    return {'result':'PASS_READ_ONLY_ENUMERATION','current_user_matches':matches,'other_user_exact_name_matches':other_user,'native_machine':hex(n.value),'profile_or_acl_mutation':False,'registration_absence_exhaustively_proven':False}
if __name__=='__main__':
    print(json.dumps(inspect(sys.argv[1:]),sort_keys=True))
