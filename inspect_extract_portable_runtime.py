"""Exact portable public CPython release extraction, after separate successful
cryptographic provenance verification. Never invokes the extracted executable.
All links must remain internal to the single approved Python directory.
"""
import hashlib,os,stat,struct,sys,tarfile
from pathlib import Path,PurePosixPath
PIN='f6950575f0de7fd0ef59a93842fbaa104d1261b72c5264e03ca36bd5ffb08b09'
SIZE=68343532;MAX_TOTAL=768*1024**2;MAX_FILE=128*1024**2;MAX_MEMBERS=35000
def sha_file(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def parts(n):
 p=PurePosixPath(n)
 if p.is_absolute() or p.as_posix()!=n or not p.parts or p.parts[0]!='python' or '..' in p.parts or len(n)>320 or '\\' in n or ':' in n or any(x in ('.','..') or not x or len(x)>255 for x in p.parts):raise ValueError('Unsafe portable runtime path')
 return p.parts
def link_dest(n,target):
 q=PurePosixPath(target)
 if not target or q.is_absolute() or '\\' in target or ':' in target or len(target)>320:raise ValueError('Unsafe portable symlink target')
 out=list(parts(n)[:-1])
 for x in q.parts:
  if x=='..':
   if len(out)<=1:raise ValueError('Symlink escapes portable root')
   out.pop()
  elif x!='.':out.append(x)
 s='/'.join(out);parts(s);return s
def extract(archive,dest):
 if dest.exists() or archive.stat().st_size!=SIZE or sha_file(archive)!=PIN:raise ValueError('Exact independently qualified portable source differs')
 with tarfile.open(archive,'r:gz') as z:
  rows={};total=0
  for i in z:
   n=i.name.rstrip('/');pp=parts(n)
   if n in rows or len(rows)>=MAX_MEMBERS or i.mode&0o6000 or not(i.isfile() or i.isdir() or i.issym()):raise ValueError('Unexpected portable member type or permission')
   total+=i.size
   if total>MAX_TOTAL or not 0<=i.size<=MAX_FILE:raise ValueError('Portable runtime extent')
   rows[n]=i
  for n,i in rows.items():
   p=PurePosixPath(n)
   for parent in p.parents:
    q=parent.as_posix()
    if q=='.':continue
    if q in rows and not rows[q].isdir():raise ValueError('Portable file/symlink ancestor collision')
   if i.issym():
    target=link_dest(n,i.linkname);seen={n}
    while target in rows and rows[target].issym():
     if target in seen or len(seen)>16:raise ValueError('Portable symlink cycle')
     seen.add(target);target=link_dest(target,rows[target].linkname)
    if target not in rows:raise ValueError('Portable symlink points outside known archive members')
  dest.mkdir();elf=0;links=0;files=0
  for n,i in rows.items():
   p=dest.joinpath(*parts(n))
   if i.isdir():p.mkdir(parents=True,exist_ok=True);continue
   if i.issym():continue
   p.parent.mkdir(parents=True,exist_ok=True);f=z.extractfile(i)
   if f is None:raise ValueError('Missing portable file data')
   b=f.read(i.size+1)
   if len(b)!=i.size:raise ValueError('Portable member extent differs')
   if b.startswith(b'\x7fELF'):
    if len(b)<64 or b[4:6]!=bytes((2,1)) or struct.unpack_from('<H',b,18)[0]!=62:raise ValueError('Unexpected portable native architecture')
    elf+=1
   with p.open('xb') as out:out.write(b)
   if sha_file(p)!=hashlib.sha256(b).hexdigest():raise ValueError('Portable file readback differs')
   os.chmod(p,0o755 if i.mode&0o111 else 0o644);files+=1
  for n,i in rows.items():
   if not i.issym():continue
   p=dest.joinpath(*parts(n));p.parent.mkdir(parents=True,exist_ok=True);os.symlink(i.linkname,p);links+=1
  interp=dest/'python/bin/python3.14'
  if not interp.exists() or not interp.resolve().is_relative_to(dest/'python'):raise ValueError('Expected portable CP314 interpreter absent')
  print('PUBLIC_PORTABLE_STATIC_READBACK',files,links,elf,total)
if __name__=='__main__':extract(Path(sys.argv[1]),Path(sys.argv[2]))
