"""Public-only disposable positive control for exact read-only CLI."""
import ctypes as C,sys,json,uuid,subprocess
from pathlib import Path
P=C.c_void_p;D=C.c_uint32;W=C.c_wchar_p
def bind(lib,n,ret,*args):
    f=getattr(lib,n);f.restype=ret;f.argtypes=args;return f
def main():
    name='PublicEnumFixture.'+uuid.uuid4().hex
    def read():
        r=subprocess.run([sys.executable,'-I','-S','-B',str(Path(__file__).with_name('enumerate_profiles.py')),name],capture_output=True,text=True,timeout=30,check=True)
        value=json.loads(r.stdout)
        if value['result']!='PASS_READ_ONLY_ENUMERATION' or value['profile_or_acl_mutation'] is not False or value['other_user_exact_name_matches'][name]!=0:raise RuntimeError('read-only result mismatch')
        return value['current_user_matches'][name],value['native_machine']
    before,arch=read()
    if before!=0:raise RuntimeError('unexpected fixture profile')
    u=C.WinDLL('userenv',winmode=0x800,use_last_error=True);a=C.WinDLL('advapi32',winmode=0x800,use_last_error=True)
    create=bind(u,'CreateAppContainerProfile',C.c_int32,W,W,W,P,D,C.POINTER(P));delete=bind(u,'DeleteAppContainerProfile',C.c_int32,W)
    sid=P();hr=create(name,'Public disposable fixture','Read-only enum positive control',None,0,C.byref(sid))
    if hr!=0 or not sid:raise OSError(hr,'create exact profile')
    during=None
    try:during,_=read()
    finally:
        hr=delete(name)
        if bind(a,'FreeSid',P,P)(sid):raise RuntimeError('SID release')
        if hr!=0:raise OSError(hr,'delete exact owned profile')
    after,_=read()
    if (before,during,after)!=(0,1,0):raise RuntimeError('positive control did not detect creation/deletion')
    print(json.dumps({'result':'PASS_PUBLIC_EXACT_ENUM_CLI','native_machine':arch,'before':before,'during':during,'after':after}))
if __name__=='__main__':main()
