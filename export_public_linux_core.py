"""Generic public-only exact temporary export, never private files.
Call only following approved transfer and successful strict local test."""
import hashlib,io,json,os,subprocess,sys,zipfile
from pathlib import Path
PIN='791e0ff21c94059bc992d7aaa80bcf28d253b3fff6db77d27aa1eebd2ea1896d';SIZE=5454360
p=Path(sys.argv[1]);d=Path(sys.argv[2])
if os.environ.get('GITHUB_REPOSITORY')!='GreenHaze78/windows-runtime-probe' or os.environ.get('RUNNER_OS')!='Linux' or os.environ.get('RUNNER_ARCH')!='X64':raise ValueError('Generic public runner only')
b=p.read_bytes()
if len(b)!=SIZE or hashlib.sha256(b).hexdigest()!=PIN or p.is_symlink():raise ValueError('Exact owner-approved core differs')
elf=subprocess.run(['/usr/bin/readelf','-Wh','-Wl','-Wd','-WV',str(p)],check=True,capture_output=True,timeout=20)
exports=subprocess.run(['/usr/bin/nm','-D',str(p)],check=True,capture_output=True,timeout=20)
if elf.stderr or exports.stderr or not b'PyInit__pydantic_core' in exports.stdout:raise ValueError('Unexpected public native audit')
notes=elf.stdout+b'\n--- Dynamic exports ---\n'+exports.stdout
public={'format':1,'public_only':True,'native_arch':'x86_64-linux-gnu','run_id':os.environ['GITHUB_RUN_ID'],'commit':os.environ['GITHUB_SHA'],'source_sha256':'1e740886083ff95530d694e6a3f09ed914bcf92a496d16acd307c6c3484fc36d','cargo_lock_sha256':'4a27b202e330a4952077f534409edec6cd28e91dc9f195de8ee2e80fe30da43e','matched_prior_two_builds':{'run':51872138881,'job':160371623878,'commit':'0bf56f2556fa95376a903801b5eadb3be473ef46','sha256':PIN,'bytes':SIZE},'strict_runtime_test_passed':True,'files':{'_pydantic_core.cpython-314-x86_64-linux-gnu.so':[len(b),hashlib.sha256(b).hexdigest()],'public-elf-evidence.txt':[len(notes),hashlib.sha256(notes).hexdigest()]}}
d.mkdir();out=d/'public-linux-core.zip'
with zipfile.ZipFile(out,'x',zipfile.ZIP_DEFLATED) as z:
 z.writestr('_pydantic_core.cpython-314-x86_64-linux-gnu.so',b)
 z.writestr('public-elf-evidence.txt',notes)
 z.writestr('manifest.json',json.dumps(public,sort_keys=True))
if not 0<out.stat().st_size<=16*1024**2:raise ValueError('Exact public transfer archive ceiling')
print('PUBLIC_EXACT_TEMPORARY_CORE_EXPORT',out.stat().st_size,hashlib.sha256(out.read_bytes()).hexdigest(),flush=True)
