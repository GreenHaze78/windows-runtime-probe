"""Read-only integrity gate for externally authenticated application inventories.
This is not an executable admission decision, installer, ACL modifier or launcher.
It requires an independent trusted interpreter and expected inventory digest.
"""
import argparse
import ctypes as C
import hashlib
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import stat
import sys
import zipfile

MAX_FILES=2048
MAX_TOTAL=512*1024**2
MAX_FILE=64*1024**2
MAX_MANIFEST=512*1024
HEX=re.compile(r'[0-9a-f]{64}\Z')
RESERVED=re.compile(r'(?i)(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])\Z')
UNSAFE_FLAGS=0x400|0x1000|0x40000|0x400000
class Refusal(ValueError):pass

def component(s):
    if (not isinstance(s,str) or not 1<=len(s)<=255 or s[-1] in '. ' or s in ('.','..')
            or any(ord(c)<32 or 0xD800<=ord(c)<=0xDFFF or c in '<>:"/\\|?*~' for c in s)
            or RESERVED.fullmatch(s.split('.',1)[0].rstrip(' '))):
        raise Refusal('Unsafe path component')
    return s

def parts(name):
    if not isinstance(name,str) or len(name)>210:raise Refusal('Unsafe member path')
    p=PurePosixPath(name)
    if p.is_absolute() or p.as_posix()!=name or not p.parts:raise Refusal('Unsafe member path')
    return tuple(component(x) for x in p.parts)

def validate_files(files):
    if not isinstance(files,dict) or not 1<=len(files)<=MAX_FILES:raise Refusal('Unexpected inventory size')
    shape={():{}}
    identities={}
    total=0
    for name,row in files.items():
        p=parts(name)
        if not isinstance(row,list) or len(row)!=2 or type(row[0]) is not int or not 0<=row[0]<=MAX_FILE or not isinstance(row[1],str) or not HEX.fullmatch(row[1]):
            raise Refusal('Invalid member pin')
        total+=row[0]
        for i in range(1,len(p)+1):
            entry=p[:i];fold=tuple(x.casefold() for x in entry);is_dir=i<len(p)
            claimed=identities.setdefault(fold,(entry,is_dir))
            if claimed!=(entry,is_dir):raise Refusal('Case alias or file-directory collision')
            shape.setdefault(entry[:-1],{})[entry[-1]]=is_dir
            if is_dir:shape.setdefault(entry,{})
    if total>MAX_TOTAL:raise Refusal('Inventory exceeds total bound')
    return shape

def strict_object(rows):
    out=dict(rows)
    if len(out)!=len(rows):raise Refusal('Duplicate JSON keys')
    return out

def sha_file(path):
    with open(path,'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def read_inventory(path,expected):
    if not isinstance(expected,str) or not HEX.fullmatch(expected):raise Refusal('Expected externally supplied inventory digest')
    with open(path,'rb') as f:raw=f.read(MAX_MANIFEST+1)
    if not raw or len(raw)>MAX_MANIFEST or hashlib.sha256(raw).hexdigest()!=expected:raise Refusal('Inventory digest mismatch')
    record=json.loads(raw,object_pairs_hook=strict_object)
    if set(record)!={'format','archive_sha256','files'} or record['format']!=1 or not isinstance(record['archive_sha256'],str) or not HEX.fullmatch(record['archive_sha256']):
        raise Refusal('Invalid external inventory')
    validate_files(record['files'])
    return record

def zip_inventory(path,expected):
    if not HEX.fullmatch(expected):raise Refusal('Expected archive digest')
    with open(path,'rb') as raw:
        if hashlib.file_digest(raw,'sha256').hexdigest()!=expected:raise Refusal('Archive digest mismatch')
        raw.seek(0)
        with zipfile.ZipFile(raw) as z:
            members=z.infolist()
            if not 1<=len(members)<=MAX_FILES:raise Refusal('Too many archive members')
            pins={}
            total=0
            for info in members:
                name=info.filename;parts(name)
                mode=(info.external_attr>>16)&0xffff
                if info.is_dir() or info.flag_bits&1 or (stat.S_IFMT(mode) not in (0,stat.S_IFREG)) or name in pins or getattr(info,'orig_filename',name)!=name:
                    raise Refusal('Unexpected archive member')
                if not 0<=info.file_size<=MAX_FILE:raise Refusal('Archive member size exceeds bound')
                total+=info.file_size
                if total>MAX_TOTAL:raise Refusal('Archive exceeds bound')
                with z.open(info) as f:
                    digest=hashlib.file_digest(f,'sha256').hexdigest()
                pins[name]=[info.file_size,digest]
            validate_files(pins)
    return {'format':1,'archive_sha256':expected,'files':pins}

def create_inventory(archive,expected,destination):
    record=zip_inventory(archive,expected)
    raw=(json.dumps(record,sort_keys=True,separators=(',',':'))+'\n').encode()
    if len(raw)>MAX_MANIFEST:raise Refusal('Inventory exceeds bound')
    with open(destination,'xb') as f:f.write(raw)
    return hashlib.sha256(raw).hexdigest()

class TreeLease:
    """Retain read handles, exact ancestry and inventory. Never modifies ACLs.
    NTFS persistent ACL support is necessary, not proof of effective ACL policy.
    Directory handles deny rename/delete, but do not prevent new additions;
    inventory recheck is required at boundaries. A read-only static check alone
    does not authorize any subsequent process launch.
    """
    def __init__(self,api,root,files):
        self.api=api;self.files=dict(files);self.shape=validate_files(files)
        self.live=[];self.rows=[];self.dirs={};self.retiring=False
        try:
            base,ancestry=api.root(root)
            self.base=base
            for path in ancestry:self._take(path,True)
            self.anchor=self.rows[-1][0]
            self.volume=api.volume(self.anchor)
            if self.volume[0].upper()!='NTFS' or not self.volume[1]&8:raise Refusal('Code tree needs NTFS persistent ACL support')
            for prefix,children in sorted(self.shape.items(),key=lambda item:(len(item[0]),item[0])):
                path=api.join(base,prefix)
                if prefix:self._take(path,True)
                self.dirs[prefix]=path
                self._names(prefix,children)
                for name,is_dir in sorted(children.items()):
                    if is_dir:continue
                    path=api.join(base,(*prefix,name))
                    h=self._take(path,False);size,digest=self.files['/'.join((*prefix,name))]
                    if api.size(h)!=size or api.digest(h,size)!=digest:raise Refusal('Pinned file bytes differ')
            self.confirm()
        except BaseException:
            self.close()
            raise
    def _take(self,path,directory):
        h=self.api.open(path,directory)
        self.live.append(h)
        observed=self.api.identity(h,directory)
        if not self.api.matches(path,h):raise Refusal('Canonical identity mismatch')
        if not directory:self.api.streams(path)
        self.rows.append((h,path,directory,observed))
        return h
    def _names(self,prefix,children):
        names=self.api.names(self.dirs.get(prefix,self.api.join(self.base,prefix)),len(children))
        if len(names)!=len(children) or set(names)!=set(children):raise Refusal('Unexpected or missing tree member')
    def confirm(self):
        if self.retiring:raise Refusal('Retiring tree lease')
        if self.api.volume(self.anchor)!=self.volume:raise Refusal('Tree volume changed')
        for h,path,directory,observed in self.rows:
            if self.api.identity(h,directory)!=observed or not self.api.matches(path,h):raise Refusal('Held source changed')
            if not directory:self.api.streams(path)
        for prefix,children in self.shape.items():self._names(prefix,children)
    def close(self):
        self.retiring=True
        fail=None
        for h in reversed(tuple(self.live)):
            try:self.api.close(h)
            except OSError as e:
                if fail is None:fail=e
            else:self.live.remove(h)
        if fail:raise fail
    def __enter__(self):return self
    def __exit__(self,*_):self.close()

class WindowsAPI:
    """Independent System32 read-only Win32 bindings. No process launch."""
    def __init__(self):
        if sys.platform!='win32':raise Refusal('Native Windows required')
        self.k=C.WinDLL('kernel32.dll',winmode=0x800,use_last_error=True)
        P=C.c_void_p;W=C.c_wchar_p;D=C.c_uint32;B=C.c_int32
        class Info(C.Structure):
            _fields_=[(x,D) for x in ('attrs','created_low','created_high','access_low','access_high','write_low','write_high','serial','size_high','size_low','links','id_high','id_low')]
        self.Info=Info
        class Stream(C.Structure):
            _fields_=[('size',C.c_int64),('name',C.c_wchar*296)]
        self.Stream=Stream
        for name,ret,params in (
            ('GetDriveTypeW',D,[W]),('GetVolumeNameForVolumeMountPointW',B,[W,W,D]),
            ('CreateFileW',P,[W,D,D,P,D,D,P]),('GetFileType',D,[P]),
            ('GetFileInformationByHandle',B,[P,C.POINTER(Info)]),
            ('GetFinalPathNameByHandleW',D,[P,W,D,D]),
            ('GetVolumeInformationByHandleW',B,[P,W,D,C.POINTER(D),C.POINTER(D),C.POINTER(D),W,D]),
            ('ReadFile',B,[P,P,D,C.POINTER(D),P]),('CloseHandle',B,[P]),
            ('FindFirstStreamW',P,[W,D,C.POINTER(Stream),D]),('FindNextStreamW',B,[P,C.POINTER(Stream)]),('FindClose',B,[P])):
            f=getattr(self.k,name);f.restype=ret;f.argtypes=params
    @staticmethod
    def check(ok):
        if not ok:raise OSError(C.get_last_error(),'Native read-only custody failed')
    def root(self,root):
        p=PureWindowsPath(root);drive=p.drive
        if str(root)!=str(p) or not re.fullmatch('[A-Za-z]:',drive) or not p.is_absolute() or len(p.parts)<2 or len(str(p))>210:raise Refusal('Direct local Windows root required')
        pieces=tuple(component(n) for n in p.parts[1:])
        if self.k.GetDriveTypeW(drive+'\\') not in (2,3):raise Refusal('Local volume required')
        out=C.create_unicode_buffer(80)
        self.check(self.k.GetVolumeNameForVolumeMountPointW(drive+'\\',out,len(out)))
        guid=out.value
        if not re.fullmatch(r'\\\\\?\\Volume\{[0-9A-Fa-f-]{36}\}\\',guid,re.I):raise Refusal('Unexpected mounted volume identifier')
        paths=[guid]+[guid+'\\'.join(pieces[:i]) for i in range(1,len(pieces)+1)]
        return paths[-1],paths
    @staticmethod
    def join(base,pieces):return base+('\\'+'\\'.join(pieces) if pieces else '')
    def open(self,path,directory):
        h=self.k.CreateFileW(path,0x81 if directory else 0x80000000,1,None,3,0x00200000|(0x02000000 if directory else 0x08000000),None)
        self.check(h not in (None,0,C.c_void_p(-1).value))
        try:self.check(self.k.GetFileType(h)==1)
        except BaseException:self.close(h);raise
        return h
    def info(self,h):
        v=self.Info();self.check(self.k.GetFileInformationByHandle(h,C.byref(v)));return v
    def identity(self,h,directory):
        v=self.info(h)
        if v.attrs&UNSAFE_FLAGS or bool(v.attrs&16)!=directory or (not directory and (v.links!=1 or not(v.id_high|v.id_low))):raise Refusal('Unsafe file type, reparse point or hardlink')
        base=(v.attrs,v.serial,v.id_high,v.id_low)
        return base if directory else base+(v.links,v.size_high,v.size_low,v.write_high,v.write_low)
    def size(self,h):
        v=self.info(h);return (v.size_high<<32)|v.size_low
    def matches(self,path,h):
        out=C.create_unicode_buffer(1024)
        n=self.k.GetFinalPathNameByHandleW(h,out,len(out),1)
        self.check(0<n<len(out))
        return out.value.casefold()==path.casefold()
    def volume(self,h):
        fs=C.create_unicode_buffer(49);s=C.c_uint32();flags=C.c_uint32()
        self.check(self.k.GetVolumeInformationByHandleW(h,None,0,C.byref(s),None,C.byref(flags),fs,len(fs)))
        return fs.value,flags.value,s.value
    @staticmethod
    def names(path,limit):
        out=[]
        with os.scandir(path) as items:
            for item in items:
                if len(out)>=limit:raise Refusal('Unexpected additional member')
                out.append(item.name)
        return out
    def digest(self,h,size):
        buf=C.create_string_buffer(1024*1024);n=C.c_uint32();count=0;digest=hashlib.sha256()
        while True:
            request=min(len(buf),size-count+1)
            self.check(self.k.ReadFile(h,buf,request,C.byref(n),None))
            if not n.value:break
            count+=n.value
            if count>size:raise Refusal('Unexpected extra file bytes')
            digest.update(memoryview(buf).cast('B')[:n.value])
        if count!=size:raise Refusal('Short file read')
        return digest.hexdigest()
    def streams(self,path):
        # Keep Windows' zone-of-origin metadata; never strip it or bypass policy.
        # Other hidden streams are not part of the approved ordinary-file data.
        data=self.Stream()
        h=self.k.FindFirstStreamW(path,0,C.byref(data),0)
        self.check(h not in (None,0,C.c_void_p(-1).value))
        names=set()
        try:
            while True:
                name=data.name
                if name not in ('::$DATA',':Zone.Identifier:$DATA') or name in names:
                    raise Refusal('Unexpected alternate data stream')
                names.add(name)
                if not self.k.FindNextStreamW(h,C.byref(data)):
                    self.check(C.get_last_error()==38)
                    break
        finally:self.check(self.k.FindClose(h))
        if '::$DATA' not in names:raise Refusal('Ordinary file stream absent')
    def close(self,h):self.check(self.k.CloseHandle(h))

def verify_extracted(root,inventory,expected):
    record=read_inventory(inventory,expected)
    with TreeLease(WindowsAPI(),root,record['files']) as lease:
        lease.confirm()
        return {'files':len(record['files']),'directories':len(lease.shape),'archive_sha256':record['archive_sha256'],'read_only_tree_check':True,'execution_admitted':False}

def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='command',required=True)
    gen=sub.add_parser('inventory');gen.add_argument('archive');gen.add_argument('archive_sha256');gen.add_argument('destination')
    check=sub.add_parser('verify');check.add_argument('root');check.add_argument('inventory');check.add_argument('inventory_sha256')
    a=p.parse_args()
    if a.command=='inventory':print(create_inventory(a.archive,a.archive_sha256,a.destination))
    else:print(json.dumps(verify_extracted(a.root,a.inventory,a.inventory_sha256),sort_keys=True))
if __name__=='__main__':main()
