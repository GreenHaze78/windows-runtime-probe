"""Generic public Windows disposable AppContainer DACL restoration proof.
Never use on existing application/user data. No policy changes or elevation.
One fresh synthetic file/directory, one freshly created zero-cap profile."""
import ctypes as C,os,sys,struct,json,uuid
from pathlib import Path
P=C.c_void_p;D=C.c_uint32;B=C.c_int32;W=C.c_wchar_p;H=C.c_void_p
INVALID=C.c_void_p(-1).value
READ_CONTROL=0x20000;WRITE_DAC=0x40000;READ_ATTRIBUTES=0x80
RX=0x001200a9;DACL=0x4;OWNER_GROUP_DACL=0x7;SE_FILE_OBJECT=1
class SA(C.Structure):_fields_=[('length',D),('descriptor',P),('inherit',B)]
class TRUSTEE(C.Structure):
 _fields_=[('multiple',P),('operation',C.c_int),('form',C.c_int),('type',C.c_int),('name',P)]
class ACCESS(C.Structure):
 _fields_=[('mask',D),('mode',C.c_int),('inherit',D),('trustee',TRUSTEE)]
class FILETIME(C.Structure):_fields_=[('low',D),('high',D)]
class FI(C.Structure):
 _fields_=[('attrs',D),('created',FILETIME),('accessed',FILETIME),('written',FILETIME),('serial',D),('sizehi',D),('sizelo',D),('links',D),('indexhi',D),('indexlo',D)]
def bind(lib,n,ret,*args):
 f=getattr(lib,n);f.restype=ret;f.argtypes=args;return f
def ok(v,n):
 if not v:raise OSError(C.get_last_error(),n)
def rc(v,n):
 if v!=0:raise OSError(int(v),n)
def aces(raw):
 if len(raw)<8 or struct.unpack_from('<H',raw,2)[0]!=len(raw):raise ValueError('Unexpected ACL extent')
 n=struct.unpack_from('<H',raw,4)[0];pos=8;rows=[]
 for i in range(n):
  if pos+4>len(raw):raise ValueError('ACE header truncated')
  size=struct.unpack_from('<H',raw,pos+2)[0]
  if size<4 or pos+size>len(raw):raise ValueError('ACE invalid extent')
  rows.append(raw[pos:pos+size]);pos+=size
 return rows
class API:
 def __init__(self):
  if sys.platform!='win32':raise OSError('Native Windows required')
  self.k=C.WinDLL('kernel32',winmode=0x800,use_last_error=True)
  self.a=C.WinDLL('advapi32',winmode=0x800,use_last_error=True)
  self.u=C.WinDLL('userenv',winmode=0x800,use_last_error=True)
  self.open=bind(self.k,'CreateFileW',H,W,D,D,P,D,D,H)
  self.make_dir=bind(self.k,'CreateDirectoryW',B,W,C.POINTER(SA))
  self.write_file=bind(self.k,'WriteFile',B,H,P,D,C.POINTER(D),P)
  self.current=bind(self.k,'GetCurrentProcess',H)
  self.open_token=bind(self.a,'OpenProcessToken',B,H,D,C.POINTER(H))
  self.token_info=bind(self.a,'GetTokenInformation',B,H,C.c_int,P,D,C.POINTER(D))
  self.sddl=bind(self.a,'ConvertStringSecurityDescriptorToSecurityDescriptorW',B,W,D,C.POINTER(P),P)
  self.info=bind(self.k,'GetFileInformationByHandle',B,H,C.POINTER(FI))
  self.close=bind(self.k,'CloseHandle',B,H);self.free=bind(self.k,'LocalFree',P,P)
  self.get=bind(self.a,'GetSecurityInfo',D,H,C.c_int,D,C.POINTER(P),C.POINTER(P),C.POINTER(P),C.POINTER(P),C.POINTER(P))
  self.set=bind(self.a,'SetSecurityInfo',D,H,C.c_int,D,P,P,P,P)
  self.length=bind(self.a,'GetLengthSid',D,P)
  self.valid_sid=bind(self.a,'IsValidSid',B,P)
  self.valid_acl=bind(self.a,'IsValidAcl',B,P)
  self.control=bind(self.a,'GetSecurityDescriptorControl',B,P,C.POINTER(C.c_ushort),C.POINTER(D))
  self.entries=bind(self.a,'SetEntriesInAclW',D,D,C.POINTER(ACCESS),P,C.POINTER(P))
  self.create=bind(self.u,'CreateAppContainerProfile',C.c_int32,W,W,W,P,D,C.POINTER(P))
  self.delete=bind(self.u,'DeleteAppContainerProfile',C.c_int32,W)
  self.derive=bind(self.u,'DeriveAppContainerSidFromAppContainerName',C.c_int32,W,C.POINTER(P))
  self.free_sid=bind(self.a,'FreeSid',P,P);self.equal_sid=bind(self.a,'EqualSid',B,P,P)
  self.sid_text=bind(self.a,'ConvertSidToStringSidW',B,P,C.POINTER(P))
  self.folder=bind(self.u,'GetAppContainerFolderPath',C.c_int32,W,C.POINTER(P))
  self.ole=C.WinDLL('ole32',winmode=0x800,use_last_error=True)
  self.co_free=bind(self.ole,'CoTaskMemFree',None,P)
 def sid_bytes(self,p):
  ok(self.valid_sid(p),'Invalid SID');n=self.length(p)
  if not 8<=n<=68:raise ValueError('Unexpected SID length')
  return C.string_at(p,n)
 def create_fresh_protected_objects(self,directory,file):
  token=H();sd=P();sid_text=P()
  ok(self.open_token(self.current(),8,C.byref(token)),'Current token query')
  try:
   size=D();self.token_info(token,1,None,0,C.byref(size))
   if not 8<=size.value<=4096:raise ValueError('Current token user extent')
   data=C.create_string_buffer(size.value)
   ok(self.token_info(token,1,data,size.value,C.byref(size)),'Actual current token user')
   ok(self.sid_text(P.from_buffer(data).value,C.byref(sid_text)),'Current user SID')
   user=C.wstring_at(sid_text)
   # Explicit protected DACL at NEW object creation only. Current owner,
   # SYSTEM and Administrators retained; no grants to existing paths.
   ok(self.sddl('D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;'+user+')',1,C.byref(sd),None),'Fresh protected security descriptor')
   sa=SA(C.sizeof(SA),sd,False)
   ok(self.make_dir(str(directory),C.byref(sa)),'Create fresh protected directory')
   f=self.open(str(file),0x40000000,0,C.byref(sa),1,0x80,None)
   if f in (None,0,INVALID):raise OSError(C.get_last_error(),'Create fresh protected file')
   try:
    raw=b'generic synthetic sentinel';written=D()
    ok(self.write_file(f,C.create_string_buffer(raw),len(raw),C.byref(written),None),'Write generic sentinel')
    if written.value!=len(raw):raise RuntimeError('Short sentinel write')
   finally:ok(self.close(f),'Close initialized file')
  finally:
   if sd and self.free(sd):raise RuntimeError('Security descriptor release failed')
   if sid_text and self.free(sid_text):raise RuntimeError('SID text release failed')
   if token:ok(self.close(token),'Close token')
 def profile_path(self,sid):
  sp=P();folder=P()
  ok(self.sid_text(sid,C.byref(sp)),'SID string')
  try:
   hr=self.folder(C.wstring_at(sp),C.byref(folder))
   if hr!=0 or not folder:raise OSError(hr,'Profile folder path')
   return Path(C.wstring_at(folder))
  finally:
   if folder:self.co_free(folder)
   if sp and self.free(sp):raise RuntimeError('SID string release failed')
 def identity(self,h,directory):
  i=FI();ok(self.info(h,C.byref(i)),'File identity')
  if bool(i.attrs&0x10)!=directory or i.attrs&0x400 or (not directory and i.links!=1):raise PermissionError('Unexpected/reparse/hardlinked object')
  return (i.serial,i.indexhi,i.indexlo)
 def open_direct(self,p,directory):
  h=self.open(str(p),READ_CONTROL|WRITE_DAC|READ_ATTRIBUTES,1,None,3,0x200000|0x02000000,None)
  if h in (None,0,INVALID):raise OSError(C.get_last_error(),'Open exact synthetic security handle')
  try:return h,self.identity(h,directory)
  except BaseException:ok(self.close(h),'Close failed identity');raise
 def snapshot(self,h):
  owner=P();group=P();acl=P();sd=P()
  rc(self.get(h,SE_FILE_OBJECT,OWNER_GROUP_DACL,C.byref(owner),C.byref(group),C.byref(acl),None,C.byref(sd)),'Read exact security descriptor')
  try:
   if not sd or not acl:raise PermissionError('Absent/null DACL refused')
   ok(self.valid_acl(acl),'Invalid DACL')
   ct=C.c_ushort();rev=D();ok(self.control(sd,C.byref(ct),C.byref(rev)),'Descriptor control')
   if not ct.value&4 or ct.value&8:raise PermissionError('Absent/defaulted DACL refused')
   size=struct.unpack('<H',C.string_at(acl.value+2,2))[0]
   if not 8<=size<=65535:raise ValueError('ACL size')
   raw=C.string_at(acl,size);aces(raw)
   return (self.sid_bytes(owner),self.sid_bytes(group),ct.value&0x150c,raw)
  finally:
   if sd and self.free(sd):raise RuntimeError('SD release failed')
 def set_acl(self,h,raw):
  if len(raw)<8:raise ValueError('Bad original ACL')
  buf=C.create_string_buffer(raw,len(raw))
  ok(self.valid_acl(buf),'Invalid replacement ACL')
  rc(self.set(h,SE_FILE_OBJECT,DACL|0x80000000,None,None,buf,None),'Set exact protected DACL only')
 def grant_rx(self,h,sid,original):
  if not original[2]&0x1000 or self.snapshot(h)!=original:raise PermissionError('Fresh originally protected ACL required')
  raw=original[3];sidbytes=self.sid_bytes(sid)
  if sidbytes in raw:raise PermissionError('Fresh SID unexpectedly present in existing ACL')
  old=C.create_string_buffer(raw,len(raw));new=P();ent=ACCESS(RX,1,0,TRUSTEE(None,0,0,0,sid))
  rc(self.entries(1,C.byref(ent),old,C.byref(new)),'Merge noninheriting exact RX ACE')
  try:
   if not new:raise RuntimeError('No replacement ACL')
   size=struct.unpack('<H',C.string_at(new.value+2,2))[0]
   replacement=C.string_at(new,size)
   expected=struct.pack('<BBHI',0,0,8+len(sidbytes),RX)+sidbytes
   rr=aces(replacement);base=aces(raw)
   if rr.count(expected)!=1:raise PermissionError('New ACE is not exact noninherited RX')
   rr.remove(expected)
   if rr!=base:raise PermissionError('Existing ACE order or contents changed')
   self.set_acl(h,replacement)
   after=self.snapshot(h)
   if after[:3]!=original[:3] or aces(after[3])!=aces(replacement):
    print('PUBLIC_DACL_GRANT_DIFFERENCE',hex(original[2]),hex(after[2]),len(aces(raw)),len(aces(after[3])),flush=True)
    raise PermissionError('Actual DACL/owner/control readback differs')
   return after
  finally:
   if new and self.free(new):raise RuntimeError('Merged ACL release failed')
 def restore(self,h,original):
  if self.snapshot(h)==original:return
  self.set_acl(h,original[3])
  after=self.snapshot(h)
  if after!=original:
   print('PUBLIC_DACL_RESTORE_DIFFERENCE',hex(original[2]),hex(after[2]),len(aces(original[3])),len(aces(after[3])),len(original[3]),len(after[3]),flush=True)
   raise RuntimeError('Exact security restoration not confirmed')
def test(root):
 import hashlib
 api=API();root=Path(root).absolute()
 if root.exists():raise PermissionError('Fresh public synthetic root required')
 root.mkdir()
 close=[];security_handles=[];profile=None;sid=P();folder=None
 sd=P();token=H();text=P()
 final=bind(api.k,'GetFinalPathNameByHandleW',D,H,W,D,D)
 flush=bind(api.k,'FlushFileBuffers',B,H)
 read=bind(api.k,'ReadFile',B,H,P,D,C.POINTER(D),P)
 getdacl=bind(api.a,'GetSecurityDescriptorDacl',B,P,C.POINTER(B),C.POINTER(P),C.POINTER(B))
 def path(h):
  out=C.create_unicode_buffer(1024);n=final(h,out,len(out),1)
  ok(0<n<len(out),'Canonical direct path');return out.value
 def info(h,d):
  f=FI();ok(api.info(h,C.byref(f)),'Actual identity');identity=api.identity(h,d)
  return identity,f.attrs,(f.sizehi<<32)|f.sizelo
 try:
  ok(api.open_token(api.current(),8,C.byref(token)),'Current user token')
  size=D();api.token_info(token,1,None,0,C.byref(size));ok(8<=size.value<=4096,'Owner token extent')
  data=C.create_string_buffer(size.value);ok(api.token_info(token,1,data,size,C.byref(size)),'Token user')
  owner=P.from_buffer(data).value;owner_bytes=api.sid_bytes(owner)
  ok(api.sid_text(owner,C.byref(text)),'Current user SID');user=C.wstring_at(text)
  ok(api.sddl('O:'+user+'D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;'+user+')',1,C.byref(sd),None),'Fresh explicit owner and DACL')
  present=B();defaulted=B();acl=P();ok(getdacl(sd,C.byref(present),C.byref(acl),C.byref(defaulted)),'Expected DACL')
  if not present.value or defaulted.value or not acl:raise PermissionError('Fresh DACL refused')
  extent=struct.unpack('<H',C.string_at(acl.value+2,2))[0];expected=C.string_at(acl,extent)
  sa=SA(C.sizeof(SA),sd,False)
  def check_sd(h):
   snap=api.snapshot(h)
   if snap[0]!=owner_bytes or not snap[2]&0x1000 or aces(snap[3])!=aces(expected):raise PermissionError('Exact fresh owner/DACL mismatch')
   return snap
  def created_dir(p):
   ok(api.make_dir(str(p),C.byref(sa)),'Create new explicit protected directory')
   h=api.open(str(p),0x80000000|READ_CONTROL,3,None,3,0x200000|0x02000000,None)
   if h in (None,0,INVALID):raise OSError(C.get_last_error(),'Retain fresh dir with share read/write no delete')
   close.append(h);check_sd(h);return h
  parent=root/'public-stage';child=parent/'nested';f=child/'sample.bin'
  ph=created_dir(parent);ch=created_dir(child);parent_stamp=info(ph,True);child_stamp=info(ch,True)
  if path(ch).casefold()!=path(ph).casefold()+'\\nested':raise PermissionError('Canonical direct child mismatch')
  wh=api.open(str(f),0x40000000|READ_CONTROL,0,C.byref(sa),1,0x200000|0x80,None)
  if wh in (None,0,INVALID):raise OSError(C.get_last_error(),'CREATE_NEW protected file')
  close.append(wh);check_sd(wh);before=info(wh,False);payload=(b'public synthetic exact stream\n'*131072)
  for pos in range(0,len(payload),1024*1024):
   b=payload[pos:pos+1024*1024];n=D();ok(api.write_file(wh,C.create_string_buffer(b,len(b)),len(b),C.byref(n),None),'Native write exact chunk')
   if n.value!=len(b):raise OSError('Short write')
  ok(flush(wh),'FlushFileBuffers');after=info(wh,False)
  if after[:2]!=before[:2] or after[2]!=len(payload):raise PermissionError('Fresh file immutable identity/attributes changed')
  ok(api.close(wh),'Close writer');close.remove(wh)
  rh=api.open(str(f),0x80000000,1,None,3,0x200000,None)
  if rh in (None,0,INVALID):raise OSError(C.get_last_error(),'Reopen actual exact file')
  close.append(rh);check_sd(rh)
  if info(rh,False)!=after or path(rh).casefold()!=path(ch).casefold()+'\\sample.bin':raise PermissionError('Reopened identity differs')
  digest=hashlib.sha256();count=0
  while True:
   b=C.create_string_buffer(1024*1024);n=D();ok(read(rh,b,len(b),C.byref(n),None),'Read back exact fresh bytes')
   if not n.value:break
   count+=n.value;digest.update(b.raw[:n.value])
  if count!=len(payload) or digest.digest()!=hashlib.sha256(payload).digest():raise PermissionError('Actual fresh bytes differ')
  if info(ph,True)[:2]!=parent_stamp[:2] or info(ch,True)[:2]!=child_stamp[:2]:raise PermissionError('Retained parent identity changed')
  print('PUBLIC_NESTED_PROTECTED_CREATE_WRITE_FLUSH_READBACK_PASS',count,flush=True)
  for p,d in ((parent,True),(child,True),(f,False)):
   h,key=api.open_direct(p,d);security_handles.append((h,key,d,None))
   orig=check_sd(h);api.set_acl(h,orig[3]);base=api.snapshot(h)
   if base[:2]!=orig[:2] or base[3]!=orig[3] or base[2]!=(orig[2]|0x400):raise PermissionError('Fresh normalized baseline mismatch')
   security_handles[-1]=(h,key,d,base)
  name='PublicNested.'+uuid.uuid4().hex
  if api.create(name,'Public fresh nested stage','Temporary generic profile',None,0,C.byref(sid))!=0 or not sid:raise PermissionError('Create new public profile')
  profile=name;folder=api.profile_path(sid)
  for h,identity,d,base in security_handles:api.grant_rx(h,sid,base)
  for h,identity,d,base in reversed(security_handles):
   if api.identity(h,d)!=identity:raise PermissionError('Exact ACL handle identity changed')
   api.restore(h,base)
  if api.snapshot(rh)!=security_handles[-1][3] or info(rh,False)!=after:raise PermissionError('Retained read handle security/identity mismatch')
  print('PUBLIC_NESTED_ACL_LEASE_WITH_HELD_READ_HANDLES_PASS',flush=True)
 finally:
  failures=[]
  for h,identity,d,base in reversed(security_handles):
   try:
    if base is not None:api.restore(h,base)
    ok(api.close(h),'Close retained ACL handle')
   except BaseException:failures.append('ACL restoration')
  for h in reversed(close):
   try:ok(api.close(h),'Close direct stage handle')
   except BaseException:failures.append('Direct close')
  if profile:
   if api.delete(profile)!=0 or (folder is not None and folder.exists()):failures.append('Generic profile delete')
  if sid:api.free_sid(sid)
  if sd and api.free(sd):failures.append('Descriptor release')
  if text and api.free(text):failures.append('SID text release')
  if token:ok(api.close(token),'Close token')
  if failures:raise RuntimeError('; '.join(failures))
 print('PUBLIC_NESTED_STAGE_CLEAN_EXIT',flush=True)
if __name__=='__main__':
 if len(sys.argv)!=2 or sys.platform!='win32' or sys.version_info[:3]!=(3,14,11):raise SystemExit('Exact authenticated native Python and explicit fresh generic root required')
 test(sys.argv[1])
