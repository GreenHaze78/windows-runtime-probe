"""Held public-only, explicit transfer package; never invoked by default.
Requires successful confined qualification and exact previously reproduced core.
No network/installation; only creates a new bounded ZIP of public output and notices.
"""
import hashlib, json, stat, sys, zipfile
from pathlib import Path, PurePosixPath
PIN={
 'x64':(6092800,'8d8ca2f1b575a226ec7c6e218742ca6db665b9ceda69329efbe5d563f951c3e1'),
 'arm64':(5210112,'cb88ffb37e9bda5ce5a659b648a3615b6a92e4405e46f76ca7b563cea604aa7a'),
}
LOCK='4a27b202e330a4952077f534409edec6cd28e91dc9f195de8ee2e80fe30da43e'
UPSTREAM='1ddf927d1c3788643c4b92a25060ef5bea64d0b081bda7c517193fb531506444'
SRC='1e740886083ff95530d694e6a3f09ed914bcf92a496d16acd307c6c3484fc36d'
BUILD_FILES=('Cargo.lock','Cargo.lock.upstream','exact-public-source-plan.json','exact-upstream-source-tree.json','stage_crates.py','build-pydantic-core.ps1','stage_public_nlp.py','stage-public-nlp.ps1','public-cp314-nlp.yml','export_qualified_core.py','inspect_pe.py','contained_probe.py','outer_job.py','outer_parent.py','sealed_tree.py','public_nlp_demo.py','public-pins.json')
def sha(b):return hashlib.sha256(b).hexdigest()
def safe(n):
 p=PurePosixPath(n)
 if p.as_posix()!=n or p.is_absolute() or not n or '..' in p.parts or '\\' in n or ':' in n or len(n)>240:raise ValueError('Invalid public transfer path')
def read(p):
 s=p.lstat()
 if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or getattr(s,'st_file_attributes',0)&0x400 or p.is_symlink():raise ValueError('Redirected public transfer file')
 if s.st_size>16*1024**2:raise ValueError('Transfer member too large')
 with p.open('rb') as f:
  t=__import__('os').fstat(f.fileno());b=f.read()
 if (s.st_ino,s.st_dev,s.st_size)!=(t.st_ino,t.st_dev,t.st_size) or len(b)!=s.st_size:raise ValueError('Changed transfer input')
 return b
def export(root,code,lane,dest):
 if lane not in PIN or dest.exists():raise ValueError('Wrong lane or existing destination')
 evidence=read(root/'rebuilt-core-evidence.json');e=json.loads(evidence)
 if (e['native_arch']!=lane or e['two_builds_exact'] is not True or e['offline_cargo'] is not True or e['source_sha256']!=SRC or e['cargo_lock_sha256']!=LOCK or e['upstream_cargo_lock_sha256']!=UPSTREAM):raise ValueError('Exact build evidence required')
 b=read(root/'rebuilt-core.pyd')
 if (len(b),sha(b))!=PIN[lane] or (e['bytes'],e['core_sha256'])!=PIN[lane]:raise ValueError('Native bytes differ from reproduced core')
 files={'rebuilt-core-evidence.json':evidence,'public-nlp-manifest.json':read(root/'code/nlp-manifest.json'),'native-import-audit.json':read(root/'native-import-audit.json')}
 full=json.loads(files['public-nlp-manifest.json'])
 if full.get('lane')!=lane or not json.loads(files['native-import-audit.json']).get('all_resolved'):raise ValueError('Wrong public manifest or unresolved dependency')
 nlp=root/'nlp'
 required={'__init__.py','core_schema.py','py.typed','_pydantic_core/__init__.pyi','_pydantic_core/_schema_gather.pyi',
           '_pydantic_core.cp314-'+('win_amd64' if lane=='x64' else 'win_arm64')+'.pyd'}
 pkg=nlp/'pydantic_core'
 if {p.relative_to(pkg).as_posix() for p in pkg.rglob('*') if p.is_file()}!=required:raise ValueError('Wrong exact package files')
 for dirname in ('pydantic_core','pydantic_core-2.50.5.dist-info'):
  for p in sorted((nlp/dirname).rglob('*')):
   if p.is_symlink() or getattr(p.lstat(),'st_file_attributes',0)&0x400:raise ValueError('Redirected package file')
   if p.is_file():files['nlp/'+p.relative_to(nlp).as_posix()]=read(p)
 native_name='nlp/pydantic_core/'+next(n for n in required if n.endswith('.pyd'))
 if files[native_name]!=b:raise ValueError('Projected native core differs')
 dist='nlp/pydantic_core-2.50.5.dist-info/'
 if files[dist+'source-build-evidence.json']!=evidence:raise ValueError('Projected evidence differs')
 import base64,csv,io
 rows=list(csv.reader(io.StringIO(files[dist+'RECORD'].decode())))
 mapped={}
 for n,h,l in rows:
  safe(n)
  if n in mapped or 'nlp/'+n not in files:raise ValueError('Exact projection RECORD invalid')
  data=files['nlp/'+n]
  if n==dist.removeprefix('nlp/')+'RECORD':
   if h or l:raise ValueError('Invalid RECORD self row')
  elif h!='sha256='+base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip('=') or int(l)!=len(data):
   raise ValueError('Projected RECORD digest differs')
  mapped[n]=True
 if set(mapped)!={n.removeprefix('nlp/') for n in files if n.startswith('nlp/')}:raise ValueError('Projection RECORD scope differs')
 for n,data in files.items():
  if n.startswith('nlp/') and full['files'].get(n.removeprefix('nlp/'))!=[len(data),sha(data)]:raise ValueError('Projected file not bound to public native-qualified manifest')
 for n in BUILD_FILES:
  p=code/n
  if n.endswith('.yml'): p=code/'.github/workflows'/n
  files['recipe/'+n]=read(p)
 rows={n:[len(v),sha(v)] for n,v in files.items()}
 if len(files)>512 or sum(len(v) for v in files.values())>16*1024**2 or len({n.casefold() for n in files})!=len(files):raise ValueError('Public-only transfer extent')
 for n in files:safe(n)
 if not any(n.startswith(dist+'licenses/') for n in files):raise ValueError('Missing license notices')
 files['manifest.json']=json.dumps({'format':1,'public_only':True,'lane':lane,'files':rows},sort_keys=True,separators=(',',':')).encode()
 with dest.open('xb') as stream,zipfile.ZipFile(stream,'w',zipfile.ZIP_DEFLATED) as z:
  for n,v in sorted(files.items()):z.writestr(n,v)
 with zipfile.ZipFile(dest) as z:
  if z.testzip() is not None or set(z.namelist())!=set(files) or any(z.read(n)!=v for n,v in files.items()):raise ValueError('Transfer readback differs')
 print(json.dumps({'lane':lane,'bytes':dest.stat().st_size,'sha256':sha(dest.read_bytes()),'members':len(files)}))
if __name__=='__main__':
 if len(sys.argv)!=5:raise SystemExit('usage: export_qualified_core.py STAGE RECIPE LANE NEW_ZIP')
 export(Path(sys.argv[1]),Path(sys.argv[2]),sys.argv[3],Path(sys.argv[4]))
