"""Public-only guardian-owned disposable runtime copy and zero-capability profile.
All ACL grants confined to new, direct protected fixture objects. No existing
runtime/source, policy, OS settings, private data or model is modified.
"""
import ctypes as C,os,struct,uuid,hashlib
from pathlib import Path
from guardian_pipe_probe import P,D,B,W,SA,bind,ok
class TRUSTEE(C.Structure):
    _fields_=[('multiple',P),('operation',C.c_int),('form',C.c_int),('type',C.c_int),('name',P)]
class ACCESS(C.Structure):
    _fields_=[('mask',D),('mode',C.c_int),('inherit',D),('trustee',TRUSTEE)]
class FI(C.Structure):
    _fields_=[('attrs',D),('times',D*6),('serial',D),('sizehi',D),('sizelo',D),('links',D),('indexhi',D),('indexlo',D)]
def rc(v,label):
    if v!=0:raise OSError(int(v),label)
def aces(raw):
    if len(raw)<8 or struct.unpack_from('<H',raw,2)[0]!=len(raw):raise ValueError('ACL extent')
    pos=8;out=[]
    for _ in range(struct.unpack_from('<H',raw,4)[0]):
        if pos+4>len(raw):raise ValueError('ACE header')
        z=struct.unpack_from('<H',raw,pos+2)[0]
        if z<4 or pos+z>len(raw):raise ValueError('ACE extent')
        out.append(raw[pos:pos+z]);pos+=z
    return out
class Fixture:
    def __init__(self,api,root,original):
        self.api=api;self.k=api.k;self.a=C.WinDLL('advapi32',winmode=0x800,use_last_error=True);self.u=C.WinDLL('userenv',winmode=0x800,use_last_error=True)
        self.root=Path(root);self.original=Path(original);self.handles=[];self.granted=[];self.sid=P();self.owned=False;self.deleted=False;self.delete_attempted=False
        self.name='PublicGuardFixture.'+uuid.uuid4().hex
        self.free=bind(self.k,'LocalFree',P,P);self.sidfree=bind(self.a,'FreeSid',P,P)
        self.get=bind(self.a,'GetSecurityInfo',D,P,C.c_int,D,C.POINTER(P),C.POINTER(P),C.POINTER(P),C.POINTER(P),C.POINTER(P))
        self.set=bind(self.a,'SetSecurityInfo',D,P,C.c_int,D,P,P,P,P)
        self.open=bind(self.k,'CreateFileW',P,W,D,D,P,D,D,P)
        self.info=bind(self.k,'GetFileInformationByHandle',B,P,C.POINTER(FI))
    def sidbytes(self,s):
        ok(bind(self.a,'IsValidSid',B,P)(s),'valid SID');n=bind(self.a,'GetLengthSid',D,P)(s)
        if not 8<=n<=68:raise ValueError('SID extent')
        return C.string_at(s,n)
    def identity(self,h,directory):
        q=FI();ok(self.info(h,C.byref(q)),'fixture identity')
        if bool(q.attrs&16)!=directory or q.attrs&0x400 or not directory and q.links!=1:raise PermissionError('ordinary direct fixture required')
        return (q.serial,q.indexhi,q.indexlo)
    def rawacl(self,p):
        if not p:raise ValueError('null ACL')
        n=struct.unpack('<H',C.string_at(p.value+2,2))[0]
        if not 8<=n<=65535:raise ValueError('ACL extent')
        v=C.string_at(p,n);aces(v);return v
    def snapshot(self,h):
        owner=P();group=P();acl=P();sd=P()
        rc(self.get(h,1,7,C.byref(owner),C.byref(group),C.byref(acl),None,C.byref(sd)),'snapshot')
        try:
            control=C.c_ushort();rev=D()
            ok(bind(self.a,'GetSecurityDescriptorControl',B,P,C.POINTER(C.c_ushort),C.POINTER(D))(sd,C.byref(control),C.byref(rev)),'control')
            return self.sidbytes(owner),self.sidbytes(group),control.value&0x150c,self.rawacl(acl)
        finally:
            if sd and self.free(sd):raise RuntimeError('descriptor release')
    def setacl(self,h,raw):
        b=C.create_string_buffer(raw,len(raw))
        ok(bind(self.a,'IsValidAcl',B,P)(b),'valid ACL')
        rc(self.set(h,1,0x80000004,None,None,b,None),'set exact DACL')
    def _owner_sid(self):
        token=P();ok(bind(self.a,'OpenProcessToken',B,P,D,C.POINTER(P))(self.api.current,8,C.byref(token)),'token')
        try:
            info=bind(self.a,'GetTokenInformation',B,P,C.c_int,P,D,C.POINTER(D));need=D();info(token,1,None,0,C.byref(need))
            if not 1<=need.value<=65536:raise ValueError('token extent')
            b=C.create_string_buffer(need.value);ok(info(token,1,b,need.value,C.byref(need)),'token user')
            return self.sidbytes(P.from_buffer(b).value)
        finally:ok(self.api.close(token),'close token')
    def sid_text(self,sid):
        p=P();ok(bind(self.a,'ConvertSidToStringSidW',B,P,C.POINTER(P))(sid,C.byref(p)),'SID string')
        try:return C.wstring_at(p)
        finally:
            if self.free(p):raise RuntimeError('SID string release')
    def folder(self,sid):
        f=P();rc(bind(self.u,'GetAppContainerFolderPath',C.c_int32,W,C.POINTER(P))(self.sid_text(sid),C.byref(f)),'profile folder')
        try:return Path(C.wstring_at(f))
        finally:bind(C.WinDLL('ole32',winmode=0x800),'CoTaskMemFree',None,P)(f)
    def prepare(self):
        owner=self._owner_sid();owner_text=self.sid_text(C.create_string_buffer(owner,len(owner)));sd=P()
        ok(bind(self.a,'ConvertStringSecurityDescriptorToSecurityDescriptorW',B,W,D,C.POINTER(P),P)('O:'+owner_text+'D:P(A;;FA;;;SY)(A;;FA;;;'+owner_text+')',1,C.byref(sd),None),'fresh DACL')
        try:
            sa=SA(C.sizeof(SA),sd,False)
            ok(bind(self.k,'CreateDirectoryW',B,W,C.POINTER(SA))(str(self.root),C.byref(sa)),'fresh root')
            def hold(p,directory):
                h=self.open(str(p),0x60080,1,None,3,0x200000|(0x02000000 if directory else 0),None)
                if h in (None,P(-1).value):raise OSError(C.get_last_error(),'exact direct fixture handle')
                try:
                    ident=self.identity(h,directory);initial=self.snapshot(h);self.setacl(h,initial[3]);before=self.snapshot(h)
                    if before[:2]!=initial[:2] or aces(before[3])!=aces(initial[3]) or not before[2]&0x1000 or before[0]!=owner:
                        print('PUBLIC_BASELINE_DIAGNOSTIC',directory,before[:2]==initial[:2],aces(before[3])==aces(initial[3]),bool(before[2]&0x1000),before[0]==owner,flush=True)
                        raise PermissionError('fresh baseline differs')
                    self.handles.append((h,p,directory,ident,before))
                except BaseException:ok(self.api.close(h),'close unowned handle');raise
            hold(self.root,True)
            files=sorted(self.original.iterdir())
            if not 1<=len(files)<=64 or any(not f.is_file() or f.is_symlink() or f.stat().st_nlink!=1 for f in files):raise PermissionError('exact public original inventory')
            for f in files:
                data=f.read_bytes()
                if len(data)>64*1024**2:raise ValueError('public fixture file bound')
                p=self.root/f.name
                h=self.open(str(p),0x40000000,0,C.byref(sa),1,0x200000,None)
                if h in (None,P(-1).value):raise OSError(C.get_last_error(),'fresh public payload')
                try:
                    off=0
                    while off<len(data):
                        chunk=data[off:off+1048576];n=D()
                        ok(bind(self.k,'WriteFile',B,P,P,D,C.POINTER(D),P)(h,C.create_string_buffer(chunk),len(chunk),C.byref(n),None),'copy exact payload')
                        if n.value!=len(chunk):raise RuntimeError('short copy')
                        off+=n.value
                    ok(bind(self.k,'FlushFileBuffers',B,P)(h),'flush payload')
                finally:ok(self.api.close(h),'close copied payload')
                hold(p,False)
                if hashlib.sha256(p.read_bytes()).digest()!=hashlib.sha256(data).digest():raise RuntimeError('copy mismatch')
        finally:
            if sd and self.free(sd):raise RuntimeError('fresh descriptor release')
        rc(bind(self.u,'CreateAppContainerProfile',C.c_int32,W,W,W,P,D,C.POINTER(P))(self.name,'Public guarded runtime fixture','Zero capability disposable test',None,0,C.byref(self.sid)),'create exact profile')
        if not self.sid:raise RuntimeError('missing created SID')
        self.owned=True;raw=self.sidbytes(self.sid);self.apppath=self.folder(self.sid)
        if self.apppath.name.casefold()!='ac' or self.apppath.parent.parent.name.casefold()!='packages':raise RuntimeError('unexpected profile folder')
        for h,p,directory,ident,before in self.handles:
            if self.identity(h,directory)!=ident or self.snapshot(h)!=before:raise PermissionError('fresh fixture custody changed')
            old=C.create_string_buffer(before[3],len(before[3]));new=P();entry=ACCESS(0x001200a9,1,0,TRUSTEE(None,0,0,0,self.sid))
            rc(bind(self.a,'SetEntriesInAclW',D,D,C.POINTER(ACCESS),P,C.POINTER(P))(1,C.byref(entry),old,C.byref(new)),'exact RX')
            try:
                replacement=self.rawacl(new);actual=aces(replacement);extra=struct.pack('<BBHI',0,0,8+len(raw),0x001200a9)+raw
                if actual.count(extra)!=1:raise PermissionError('unexpected exact ACE')
                actual.remove(extra)
                if actual!=aces(before[3]):raise PermissionError('baseline ACEs differ')
                self.granted.append((h,p,directory,ident,before))
                self.setacl(h,replacement);after=self.snapshot(h)
                if after[:3]!=before[:3] or aces(after[3])!=aces(replacement):raise PermissionError('exact granted DACL differs')
            finally:
                if new and self.free(new):raise RuntimeError('grant release')
    def retire(self,zero):
        if zero is not True:raise PermissionError('No ACL retirement without exact outer job zero')
        for h,p,directory,ident,before in reversed(self.granted):
            if self.identity(h,directory)!=ident:raise RuntimeError('fixture identity lost')
            self.setacl(h,before[3])
            if self.snapshot(h)!=before:raise RuntimeError('exact restore failed')
        self.granted.clear()
        if self.owned:
            if self.delete_attempted:raise RuntimeError('ambiguous profile retirement retained')
            self.delete_attempted=True
            rc(bind(self.u,'DeleteAppContainerProfile',C.c_int32,W)(self.name),'delete exact owned profile')
            self.owned=False;self.deleted=True
            for p in (self.apppath,self.apppath.parent):
                try:p.lstat()
                except FileNotFoundError:pass
                else:raise PermissionError('profile folder not absent')
        if self.sid and self.sidfree(self.sid):raise RuntimeError('SID release')
        self.sid=P()
        for h,*_ in reversed(self.handles):ok(self.api.close(h),'close fixture hold')
        self.handles.clear()
