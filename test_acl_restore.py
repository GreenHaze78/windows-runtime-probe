"""Public disposable owner-scope ACL qualification. No system policy changes."""
import ctypes as C
import json,os,sys,subprocess,tempfile,uuid,hashlib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).absolute().parent))
from sealed_tree import TreeLease,WindowsAPI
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
    def raw_descriptor(path):
        need=D();get(str(path),4,None,0,C.byref(need))
        if not 1<=need.value<=65536:raise RuntimeError('security descriptor extent')
        raw=C.create_string_buffer(need.value);check(get(str(path),4,raw,len(raw),C.byref(need)),'capture DACL')
        return raw
    def snapshot(path):
        raw=raw_descriptor(path)
        out=W();n=D();check(convert(raw,1,4,C.byref(out),C.byref(n)),'DACL string')
        try:return out.value
        finally:localfree(C.cast(out,P))
    set_file=bind(a,'SetFileSecurityW',B,W,D,P)
    get_dacl=bind(a,'GetSecurityDescriptorDacl',B,P,C.POINTER(B),C.POINTER(P),C.POINTER(B))
    init_sd=bind(a,'InitializeSecurityDescriptor',B,P,D)
    set_dacl=bind(a,'SetSecurityDescriptorDacl',B,P,B,P,B)
    get_control=bind(a,'GetSecurityDescriptorControl',B,P,C.POINTER(C.c_ushort),C.POINTER(D))
    set_control=bind(a,'SetSecurityDescriptorControl',B,P,C.c_ushort,C.c_ushort)
    def preview_view(sd):
        out=W();n=D();check(convert(sd,1,4,C.byref(out),C.byref(n)),'preview DACL string')
        try:text=out.value
        finally:localfree(C.cast(out,P))
        ctl=C.c_ushort();rev=D();check(get_control(sd,C.byref(ctl),C.byref(rev)),'preview DACL control')
        return text,ctl.value&0x150c
    class Trustee(C.Structure):
        _fields_=[('multiple',P),('operation',D),('form',D),('kind',D),('name',P)]
    class Entry(C.Structure):
        _fields_=[('access',D),('mode',D),('inherit',D),('trustee',Trustee)]
    merge=bind(a,'SetEntriesInAclW',D,D,C.POINTER(Entry),P,C.POINTER(P))
    def direct_grant(path,old,sid):
        present=B();defaulted=B();dacl=P();check(get_dacl(old,C.byref(present),C.byref(dacl),C.byref(defaulted)),'original DACL')
        if not present.value or not dacl:raise RuntimeError('Null or absent DACL refused')
        new=P();entry=Entry(0x1200A9,1,0,Trustee(None,0,0,0,sid))
        if merge(1,C.byref(entry),dacl,C.byref(new))!=0 or not new:raise RuntimeError('Direct ACL merge failed')
        try:
            sd=C.create_string_buffer(64);check(init_sd(sd,1),'absolute descriptor')
            check(set_dacl(sd,True,new,False),'assign merged DACL')
            ctl=C.c_ushort();rev=D();check(get_control(old,C.byref(ctl),C.byref(rev)),'DACL controls')
            # Preserve these existing controls, never change inheritance policy.
            mask=0x1000|0x0400|0x0100
            check(set_control(sd,mask,ctl.value&mask),'retain DACL controls')
            expected=preview_view(sd)
            check(set_file(str(path),4,sd),'nonpropagating direct file grant')
            observed=preview_view(raw_descriptor(path))
            if observed!=expected:
                print('PUBLIC_PREVIEW_MISMATCH '+json.dumps({'expected':expected,'observed':observed}),flush=True)
                raise RuntimeError('Merged descriptor preview did not match actual grant')
            return expected
        finally:localfree(new)
    def restore(path,raw):
        check(set_file(str(path),4,raw),'restore exact saved DACL')
    with tempfile.TemporaryDirectory(prefix='acl-public-',dir=sys.argv[1]) as t:
        parent=Path(t);root=parent/'test-tree';root.mkdir()
        granted=[root]
        for name in ('code','python','runtime','model','state'):
            p=root/name;p.mkdir();(p/'sub').mkdir();(p/'a.txt').write_bytes(b'public fixture');(p/'sub/b.txt').write_bytes(b'public fixture')
            if name in ('code','python','runtime'):granted.append(p)
        pins={p.relative_to(root).as_posix():[p.stat().st_size,hashlib.sha256(p.read_bytes()).hexdigest()] for p in root.rglob('*') if p.is_file()}
        with TreeLease(WindowsAPI(),str(root),pins) as source:
            all_paths=[parent,root,*sorted(root.rglob('*'))]
            def canonical(p):
                return source.api.join(source.base,p.relative_to(root).parts) if p.is_relative_to(root) else str(p)
            before={p:snapshot(canonical(p)) for p in all_paths}
            raw_before={p:raw_descriptor(canonical(p)) for p in all_paths}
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
                    # Individual non-inheritable grants. Avoid propagation to any
                    # other object: every direct path is explicitly inventoried.
                    wanted=[root,*[p for p in all_paths if any(p==g or p.is_relative_to(g) for g in granted[1:])]]
                    for p in wanted:
                        attempted.append(p)
                        direct_grant(canonical(p),raw_before[p],sid)
                        source.confirm()
                    active={p:snapshot(p) for p in all_paths}
                    inside=lambda p:any(p==g or p.is_relative_to(g) for g in granted[1:]) or p==root
                    for p in all_paths:
                        if inside(p):
                            if sid_text not in active[p] or active[p]==before[p]:raise RuntimeError('Scoped grant absent')
                        elif active[p]!=before[p]:
                            print('PUBLIC_UNRELATED_DACL_CHANGED '+str(p.relative_to(parent)),flush=True)
                            raise RuntimeError('Unrelated DACL changed')
                    print('PUBLIC_MINIMAL_ACL_SCOPE '+json.dumps({'granted_directories':len(granted),'ungranted_unchanged':sum(not inside(p) for p in all_paths),'total_dacls':len(all_paths)}),flush=True)
                    print('PUBLIC_PREVIEW_MATCH_ALL '+json.dumps({'exact_grant_previews':len(wanted)}),flush=True)
                    completed=True
                finally:
                    failures=[]
                    for p in reversed(attempted):
                        try:restore(canonical(p),raw_before[p])
                        except Exception as exc:failures.append(type(exc).__name__)
                    after={p:snapshot(p) for p in all_paths}
                    source.confirm()
                    if failures or after!=before or any(sid_text in d for d in after.values()):
                        print('PUBLIC_DACL_RESTORE_DIFF '+json.dumps([str(p.relative_to(parent)) for p in all_paths if after[p]!=before[p]]),flush=True)
                        raise RuntimeError('Exact original DACL restoration not confirmed')
                    print('PUBLIC_ALL_ORIGINAL_DACLS_RESTORED '+json.dumps({'exact_original_dacls':len(after)}),flush=True)
            finally:
                bind(a,'FreeSid',P,P)(sid)
                if delete(name)!=0:raise RuntimeError('Temporary AppContainer removal failed')
            if not completed:raise RuntimeError('No successful scoped grant witness')
            source.confirm()
            print('PUBLIC_ACL_PROFILE_CLEANUP_CONFIRMED_WITH_SOURCE_CUSTODY',flush=True)
if __name__=='__main__':main()
