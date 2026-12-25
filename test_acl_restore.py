"""Public disposable owner-scope ACL qualification. No system policy changes."""
import ctypes as C
import json,os,sys,subprocess,tempfile,uuid
from pathlib import Path
P=C.c_void_p;W=C.c_wchar_p;D=C.c_uint32;B=C.c_int32
def bind(lib,n,ret,*args):
    f=getattr(lib,n);f.restype=ret;f.argtypes=args;return f
def check(ok,where):
    if not ok:raise OSError(C.get_last_error(),where)
def main():
    k=C.WinDLL('kernel32.dll',winmode=0x800,use_last_error=True)
    a=C.WinDLL('advapi32.dll',winmode=0x800,use_last_error=True)
    u=C.WinDLL('userenv.dll',winmode=0x800,use_last_error=True)
    native=C.c_ushort();proc=C.c_ushort()
    check(bind(k,'IsWow64Process2',B,P,C.POINTER(C.c_ushort),C.POINTER(C.c_ushort))(bind(k,'GetCurrentProcess',P)(),C.byref(proc),C.byref(native)) and not proc.value and native.value=={'x64':0x8664,'arm64':0xaa64}[sys.argv[2]],'native host')
    get=bind(a,'GetFileSecurityW',B,W,D,P,D,C.POINTER(D))
    convert=bind(a,'ConvertSecurityDescriptorToStringSecurityDescriptorW',B,P,D,D,C.POINTER(W),C.POINTER(D))
    localfree=bind(k,'LocalFree',P,P)
    def snapshot(path):
        need=D();get(str(path),4,None,0,C.byref(need))
        if not 1<=need.value<=65536:raise RuntimeError('security descriptor extent')
        raw=C.create_string_buffer(need.value);check(get(str(path),4,raw,len(raw),C.byref(need)),'capture DACL')
        out=W();n=D();check(convert(raw,1,4,C.byref(out),C.byref(n)),'DACL string')
        try:return out.value
        finally:localfree(C.cast(out,P))
    icacls=Path(os.environ['SystemRoot'])/'System32/icacls.exe'
    def command(path,*flags):
        result=subprocess.run([str(icacls),str(path),*flags,'/Q'],timeout=15,capture_output=True)
        if result.returncode:raise RuntimeError('Scoped ACL operation refused')
    with tempfile.TemporaryDirectory(prefix='acl-public-',dir=sys.argv[1]) as t:
        parent=Path(t);root=parent/'test-tree';root.mkdir()
        granted=[root]
        for name in ('code','python','runtime','model','state'):
            p=root/name;p.mkdir();(p/'sub').mkdir();(p/'a.txt').write_bytes(b'public fixture');(p/'sub/b.txt').write_bytes(b'public fixture')
            if name in ('code','python','runtime'):granted.append(p)
        all_paths=[parent,root,*sorted(root.rglob('*'))]
        before={p:snapshot(p) for p in all_paths}
        name='PublicAclQualification.'+uuid.uuid4().hex;sid=P()
        create=bind(u,'CreateAppContainerProfile',C.c_int32,W,W,W,P,D,C.POINTER(P))
        delete=bind(u,'DeleteAppContainerProfile',C.c_int32,W)
        hr=create(name,'Public temporary ACL qualification','No capabilities',None,0,C.byref(sid))
        if hr or not sid:raise RuntimeError(f'Create profile {hr:#x}')
        completed=False
        try:
            out=W();check(bind(a,'ConvertSidToStringSidW',B,P,C.POINTER(W))(sid,C.byref(out)),'SID conversion')
            try:sid_text=out.value
            finally:localfree(C.cast(out,P))
            if any(sid_text in d for d in before.values()):raise RuntimeError('SID already present in original DACL')
            attempted=[]
            try:
                for i,p in enumerate(granted):
                    attempted.append(p)
                    command(p,'/grant',f'*{sid_text}:'+('(RX)' if i==0 else '(OI)(CI)(RX)'))
                active={p:snapshot(p) for p in all_paths}
                inside=lambda p:any(p==g or p.is_relative_to(g) for g in granted[1:]) or p==root
                for p in all_paths:
                    if inside(p):
                        if sid_text not in active[p] or active[p]==before[p]:raise RuntimeError('Scoped grant absent')
                    elif active[p]!=before[p]:raise RuntimeError('Unrelated DACL changed')
                print('PUBLIC_MINIMAL_ACL_SCOPE '+json.dumps({'granted_directories':len(granted),'ungranted_unchanged':sum(not inside(p) for p in all_paths),'total_dacls':len(all_paths)}),flush=True)
                completed=True
            finally:
                failures=[]
                for p in reversed(attempted):
                    try:command(p,'/remove:g',f'*{sid_text}')
                    except Exception as exc:failures.append(type(exc).__name__)
                after={p:snapshot(p) for p in all_paths}
                if failures or after!=before or any(sid_text in d for d in after.values()):
                    raise RuntimeError('Exact original DACL restoration not confirmed')
                print('PUBLIC_ALL_ORIGINAL_DACLS_RESTORED '+json.dumps({'exact_original_dacls':len(after)}),flush=True)
        finally:
            bind(a,'FreeSid',P,P)(sid)
            if delete(name)!=0:raise RuntimeError('Temporary AppContainer removal failed')
        if not completed:raise RuntimeError('No successful scoped grant witness')
        print('PUBLIC_ACL_PROFILE_CLEANUP_CONFIRMED',flush=True)
if __name__=='__main__':main()
