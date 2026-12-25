"""Public synthetic durable owner-only recovery file, disposable runner only."""
import ctypes as C,hashlib,json,os,subprocess,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).absolute().parent))
from sealed_tree import WindowsAPI
P=C.c_void_p;W=C.c_wchar_p;D=C.c_uint32;B=C.c_int32
def bind(lib,n,t,*a):
    f=getattr(lib,n);f.restype=t;f.argtypes=a;return f
def check(ok,label):
    if not ok:raise OSError(C.get_last_error(),label)
def main():
    if sys.argv[1]=='--verify':
        p=Path(sys.argv[2]);raw=p.read_bytes()
        if len(raw)>4096 or hashlib.sha256(raw).hexdigest()!=sys.argv[3]:raise RuntimeError('Independent restart hash mismatch')
        print('PUBLIC_FRESH_PROCESS_RECORD_READBACK',flush=True);return
    api=WindowsAPI();k=api.k;a=C.WinDLL('advapi32.dll',winmode=0x800,use_last_error=True)
    free=bind(k,'LocalFree',P,P)
    token=P()
    current=bind(k,'GetCurrentProcess',P)()
    check(bind(a,'OpenProcessToken',B,P,D,C.POINTER(P))(current,8,C.byref(token)),'open own token')
    try:
        info=bind(a,'GetTokenInformation',B,P,C.c_int,P,D,C.POINTER(D));need=D();info(token,1,None,0,C.byref(need))
        if not 1<=need.value<=65536:raise RuntimeError('Invalid user SID extent')
        data=C.create_string_buffer(need.value);check(info(token,1,data,len(data),C.byref(need)),'read own SID')
        sid=C.cast(data,C.POINTER(P))[0];out=W()
        check(bind(a,'ConvertSidToStringSidW',B,P,C.POINTER(W))(sid,C.byref(out)),'SID text')
        try:uid=out.value
        finally:free(C.cast(out,P))
    finally:api.close(token)
    expected='D:P(A;;FA;;;SY)(A;;FA;;;'+uid+')'
    sd=P();n=D()
    check(bind(a,'ConvertStringSecurityDescriptorToSecurityDescriptorW',B,W,D,C.POINTER(P),C.POINTER(D))(expected,1,C.byref(sd),C.byref(n)),'private protected file DACL')
    convert=bind(a,'ConvertSecurityDescriptorToStringSecurityDescriptorW',B,P,D,D,C.POINTER(W),C.POINTER(D))
    ctrl=bind(a,'GetSecurityDescriptorControl',B,P,C.POINTER(C.c_ushort),C.POINTER(D))
    def view(raw):
        s=W();size=D();check(convert(raw,1,4,C.byref(s),C.byref(size)),'DACL string')
        try:text=s.value
        finally:free(C.cast(s,P))
        c=C.c_ushort();rev=D();check(ctrl(raw,C.byref(c),C.byref(rev)),'controls')
        return text,c.value&0x150c
    wanted=view(sd)
    if 'D:P' not in wanted[0] or not wanted[1]&0x1000:raise RuntimeError('Expected protected DACL')
    class SA(C.Structure):
        _fields_=[('length',D),('descriptor',P),('inherit',B)]
    attr=SA(C.sizeof(SA),sd,False)
    getsec=bind(a,'GetKernelObjectSecurity',B,P,D,P,D,C.POINTER(D))
    def actual(h):
        needed=D();getsec(h,4,None,0,C.byref(needed))
        if not 1<=needed.value<=65536:raise RuntimeError('Invalid descriptor extent')
        b=C.create_string_buffer(needed.value);check(getsec(h,4,b,len(b),C.byref(needed)),'read actual object DACL')
        return view(b)
    payload=b'{"data":"public synthetic bounded recovery record","schema":1}\n'
    pin=hashlib.sha256(payload).hexdigest()
    try:
        with tempfile.TemporaryDirectory(prefix='public-journal-',dir=sys.argv[1]) as t:
            root=Path(t);base,paths=api.root(str(root));held=api.open(base,True)
            try:
                if not api.matches(base,held) or api.volume(held)[0].upper()!='NTFS' or not api.volume(held)[1]&8:raise RuntimeError('Protected ordinary recovery storage required')
                parent_id=api.identity(held,True)
                target=api.join(base,('synthetic-recovery.json',))
                h=k.CreateFileW(target,0xc0020000,1,C.byref(attr),1,0x80200080,None)
                check(h not in (None,0,P(-1).value),'exclusive owner-only durable file creation')
                try:
                    if not api.matches(target,h) or actual(h)!=wanted:raise RuntimeError('Unexpected file identity or DACL')
                    ident0=api.identity(h,False)
                    written=D();write=bind(k,'WriteFile',B,P,P,D,C.POINTER(D),P)
                    buf=C.create_string_buffer(payload);check(write(h,buf,len(payload),C.byref(written),None),'write independent record')
                    if written.value!=len(payload):raise RuntimeError('Short record write')
                    check(bind(k,'FlushFileBuffers',B,P)(h),'durable record flush')
                    check(bind(k,'SetFilePointerEx',B,P,C.c_int64,P,D)(h,0,None,0),'rewind')
                    if api.digest(h,len(payload))!=pin:raise RuntimeError('Immediate readback mismatch')
                    if actual(h)!=wanted:raise RuntimeError('File DACL changed after write')
                    ident=api.identity(h,False)
                    if ident[1:4]!=ident0[1:4]:raise RuntimeError('File identity changed')
                finally:api.close(h)
                duplicate=k.CreateFileW(target,0xc0020000,1,C.byref(attr),1,0x80200080,None)
                if duplicate not in (None,0,P(-1).value):
                    api.close(duplicate);raise RuntimeError('Existing recovery record overwritten')
                h=api.open(target,False)
                try:
                    if not api.matches(target,h) or api.identity(h,False)!=ident or actual(h)!=wanted or api.digest(h,len(payload))!=pin:
                        raise RuntimeError('Independent reopen mismatch')
                    api.streams(target)
                finally:api.close(h)
                if api.identity(held,True)!=parent_id or not api.matches(base,held):raise RuntimeError('Recovery parent changed')
                p=subprocess.run([sys.executable,'-I','-B',str(Path(__file__).absolute()),'--verify',target,pin],capture_output=True,text=True,timeout=20)
                if p.returncode or 'PUBLIC_FRESH_PROCESS_RECORD_READBACK' not in p.stdout:raise RuntimeError('Independent process readback failed: '+p.stderr[:200])
                print('PUBLIC_OWNER_ONLY_DURABLE_RECORD '+json.dumps({'protected_dacl_exact':True,'flush':True,'native_identity_reopened':True,'duplicate_refused':True,'independent_process_readback':True,'bytes':len(payload),'sha256':pin}),flush=True)
            finally:api.close(held)
    finally:free(sd)
if __name__=='__main__':main()
