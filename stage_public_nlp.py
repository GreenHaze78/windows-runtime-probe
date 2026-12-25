"""Generic public NLP package qualification staging.
No download, installation, subprocess, imports of package code or network.
Reads an already authenticated archive set; creates a disposable explicit root.
"""
import base64,csv,hashlib,io,json,re,stat,sys,tarfile,zipfile
from pathlib import Path,PurePosixPath
sys.path.insert(0,str(Path(__file__).resolve().parent))
MAX_PACKAGE=128*1024**2
MAX_MEMBER=64*1024**2
MAX_STAGE=512*1024**2
MAX_FILES=5000
def sha(x):return hashlib.sha256(x).hexdigest()
def safe(n):
    p=PurePosixPath(n)
    if not n or p.as_posix()!=n or p.is_absolute() or len(n)>210 or any(len(x)>255 or x[-1] in '. ' or x in ('.','..') or re.search(r'[<>:"\\|?*~\x00-\x1f]',x) or re.fullmatch(r'(?i)(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])(?:\..*)?',x) for x in p.parts):
        raise ValueError('Unsafe member path')
    return p
def check_archive(raw,pin):
    if not 0<len(raw)<=MAX_PACKAGE or len(raw)!=pin['size'] or sha(raw)!=pin['sha256']:raise ValueError('Exact archive pin differs')
def zipfiles(raw):
    out={};seen=set();total=0
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        for i in z.infolist():
            if i.is_dir():safe(i.filename.rstrip('/'));continue
            name=i.filename;safe(name);k=name.casefold()
            if k in seen or i.orig_filename!=name or i.flag_bits&1 or stat.S_IFMT(i.external_attr>>16) not in (0,stat.S_IFREG) or not 0<=i.file_size<=MAX_MEMBER:raise ValueError('Unexpected ZIP member')
            seen.add(k);total+=i.file_size
            if total>MAX_PACKAGE or len(seen)>MAX_FILES:raise ValueError('Archive expansion bound')
            b=z.read(i)
            if len(b)!=i.file_size:raise ValueError('ZIP member extent')
            out[name]=b
    return out
def verify_record(files):
    records=[n for n in files if n.count('/')==1 and n.endswith('.dist-info/RECORD')]
    if len(records)!=1:raise ValueError('Missing exact wheel RECORD')
    r=records[0];seen=set()
    for fields in csv.reader(io.StringIO(files[r].decode('utf-8'))):
        if len(fields)!=3:raise ValueError('RECORD row shape')
        n,h,z=fields;safe(n)
        if n in seen or n not in files:raise ValueError('RECORD duplicate or missing file')
        seen.add(n)
        if n==r and not h and not z:continue
        b=files[n];digest='sha256='+base64.urlsafe_b64encode(hashlib.sha256(b).digest()).decode().rstrip('=')
        if h!=digest or z!=str(len(b)):raise ValueError('Wheel RECORD mismatch')
    if seen!=set(files):raise ValueError('Unrecorded wheel member')
def project_wheel(raw,pin):
    check_archive(raw,pin);files=zipfiles(raw);verify_record(files)
    result={};omitted=[]
    for n,b in files.items():
        p=safe(n)
        if p.suffix.lower() in ('.pth','.pyc','.pyo','.lib','.a') or '__pycache__' in p.parts:
            omitted.append(n);continue
        if p.parts[0].endswith('.data'):
            if len(p.parts)<3 or p.parts[1] not in ('purelib','platlib'):omitted.append(n);continue
            p=safe('/'.join(p.parts[2:]))
        if p.suffix.lower()=='.exe' and pin['filename'].startswith('setuptools-') and re.fullmatch(r'setuptools/(?:cli|gui)(?:-32|-64|-arm64)?\.exe',str(p)):
            omitted.append(n);continue
        if p.suffix.lower() in ('.exe','.sys','.so','.dylib') or (pin['kind'].startswith('pure') and p.suffix.lower() in ('.dll','.pyd')):
            raise ValueError('Unexpected native image')
        if str(p) in result:raise ValueError('Projected duplicate')
        result[str(p)]=b
    return result,omitted
def tarfiles(raw):
    if len(raw)>MAX_PACKAGE:raise ValueError('Tar expansion bound')
    out={};seen=set();total=0
    with tarfile.open(fileobj=io.BytesIO(raw),mode='r:') as t:
        for m in t:
            n=m.name.rstrip('/');safe(n);k=n.casefold()
            if k in seen:raise ValueError('Tar duplicate')
            seen.add(k)
            if len(seen)>MAX_FILES or m.size>MAX_MEMBER:raise ValueError('Tar member bound')
            if m.isdir():continue
            if not m.isfile() or m.mode&0o6000:raise ValueError('Nonordinary tar entry')
            f=t.extractfile(m)
            if f is None:raise ValueError('Missing tar member')
            b=f.read(m.size+1);total+=len(b)
            if len(b)!=m.size or total>MAX_PACKAGE:raise ValueError('Tar member extent')
            out[n]=b
    return out
def zstd_bounded(raw):
    # CPython 3.14 stdlib native zstd, already independently authenticated.
    from compression import zstd
    with zstd.ZstdFile(io.BytesIO(raw),'rb') as f:
        b=f.read(MAX_PACKAGE+1)
    if len(b)>MAX_PACKAGE:raise ValueError('Zstd expansion bound')
    return b
def project_conda(raw,pin,lane,unpack=zstd_bounded):
    check_archive(raw,pin);container=zipfiles(raw);stem=pin['filename'].removesuffix('.conda')
    if set(container)!={'metadata.json','info-'+stem+'.tar.zst','pkg-'+stem+'.tar.zst'}:raise ValueError('Conda container shape differs')
    info=tarfiles(unpack(container['info-'+stem+'.tar.zst']));files=tarfiles(unpack(container['pkg-'+stem+'.tar.zst']))
    index=json.loads(info['info/index.json'])
    if index['name']!='pydantic-core' or index['version']!='2.50.5' or index['subdir']!=('win-64' if lane=='x64' else 'win-arm64') or 'python_abi 3.14.* *_cp314' not in index['depends']:
        raise ValueError('Conda lane/ABI mismatch')
    records=json.loads(info['info/paths.json'])['paths'];mapped={r['_path']:r for r in records}
    if len(records)!=len(mapped) or set(mapped)!=set(files):raise ValueError('Conda paths differ')
    result={};omitted=[]
    for n,b in files.items():
        r=mapped[n]
        if r.get('sha256')!=sha(b) or r.get('size_in_bytes')!=len(b) or 'prefix_placeholder' in r or r.get('path_type')!='hardlink':
            raise ValueError('Conda exact path pin/relocation check')
        if not n.startswith('Lib/site-packages/') or n.endswith('.pyc'):
            omitted.append(n);continue
        name=n.removeprefix('Lib/site-packages/');safe(name)
        if name.lower().endswith(('.exe','.sys','.so','.dylib','.pth')):raise ValueError('Unexpected Conda module')
        result[name]=b
    for name in ('info/licenses/LICENSE','info/licenses/THIRDPARTY.yml'):
        if name not in info:raise ValueError('Required Conda license absent')
        result['public-conda-license/'+name.rsplit('/',1)[-1]]=info[name]
    return result,omitted
def project_rebuilt_core(root,lane):
    evidence=json.loads((root/'rebuilt-core-evidence.json').read_text(encoding='utf-8-sig'))
    if (evidence['native_arch']!=lane or evidence['two_builds_exact'] is not True or evidence['offline_cargo'] is not True
        or evidence['source_sha256']!='1e740886083ff95530d694e6a3f09ed914bcf92a496d16acd307c6c3484fc36d'
        or evidence['cargo_lock_sha256']!='4a27b202e330a4952077f534409edec6cd28e91dc9f195de8ee2e80fe30da43e'
        or evidence['upstream_cargo_lock_sha256']!='1ddf927d1c3788643c4b92a25060ef5bea64d0b081bda7c517193fb531506444'):
        raise ValueError('Exact independently rebuilt source evidence required')
    count=evidence.get('builds_this_run');prior=evidence.get('matched_prior_two_builds')
    known={'x64':{'sha256':'8d8ca2f1b575a226ec7c6e218742ca6db665b9ceda69329efbe5d563f951c3e1','bytes':6092800,'run':51851513018,'job':160305237410,'commit':'7b1ae08e542af7ee89e0f3790af1c3cb86551785'}, 'arm64':{'sha256':'cb88ffb37e9bda5ce5a659b648a3615b6a92e4405e46f76ca7b563cea604aa7a','bytes':5210112,'run':51851513018,'job':160306754537,'commit':'7b1ae08e542af7ee89e0f3790af1c3cb86551785'}}
    if count==1:
        if prior!=known.get(lane) or not prior or prior['sha256']!=evidence['core_sha256'] or prior['bytes']!=evidence['bytes']:
            raise ValueError('Fresh build does not match independently verified previous pair')
    elif count!=2 or prior is not None:raise ValueError('Unverified exact reproducibility evidence')
    bin=root/'rebuilt-core.pyd';b=bin.read_bytes()
    if len(b)!=evidence['bytes'] or sha(b)!=evidence['core_sha256']:raise ValueError('Rebuilt native binary identity differs')
    src=root/'rust-source-stage/source';package=src/'python/pydantic_core'
    expected={'__init__.py','core_schema.py','py.typed','_pydantic_core/__init__.pyi','_pydantic_core/_schema_gather.pyi'}
    if {p.relative_to(package).as_posix() for p in package.rglob('*') if p.is_file()}!=expected:
        raise ValueError('Unexpected upstream Python source package')
    files={'pydantic_core/'+n:(package/n).read_bytes() for n in expected}
    tag='win_amd64' if lane=='x64' else 'win_arm64'
    files[f'pydantic_core/_pydantic_core.cp314-{tag}.pyd']=b
    dist='pydantic_core-2.50.5.dist-info/'
    metadata=(src/'PKG-INFO').read_bytes()
    if b'Name: pydantic_core' not in metadata and b'Name: pydantic-core' not in metadata:raise ValueError('Wrong exact source metadata')
    if b'Version: 2.50.5' not in metadata:raise ValueError('Wrong exact source version')
    files[dist+'METADATA']=metadata
    files[dist+'WHEEL']=(f'Wheel-Version: 1.0\nGenerator: exact-reviewed-cargo-source-rebuild\nRoot-Is-Purelib: false\nTag: cp314-cp314-{tag}\n').encode()
    files[dist+'licenses/LICENSE']=(src/'LICENSE').read_bytes()
    files[dist+'source-build-evidence.json']=(root/'rebuilt-core-evidence.json').read_bytes()
    vendor=root/'rust-source-stage/vendor'
    vendor_evidence=(root/'rust-source-stage/source-vendor-evidence.json').read_bytes()
    if sha(vendor_evidence)!=evidence['source_vendor_manifest_sha256']:raise ValueError('Build source license evidence changed')
    files[dist+'licenses/source-vendor-evidence.json']=vendor_evidence
    # Preserve actual notices for all exact vendored source crates. This is
    # a disposable qualification stage, not an install or redistribution.
    for p in sorted(vendor.iterdir()):
        for f in sorted(p.iterdir()):
            if f.is_file() and re.fullmatch(r'(?i)(license|copying|notice|unlicense)(?:[-_.].*)?',f.name):
                name=dist+'licenses/'+p.name+'/'+f.name;safe(name);files[name]=f.read_bytes()
    record=dist+'RECORD';out=io.StringIO();writer=csv.writer(out,lineterminator='\n')
    for n,v in sorted(files.items()):
        writer.writerow((n,'sha256='+base64.urlsafe_b64encode(hashlib.sha256(v).digest()).decode().rstrip('='),len(v)))
    writer.writerow((record,'',''));files[record]=out.getvalue().encode()
    verify_record(files)
    return files,['previous held Conda binary NOT staged; exact source rebuilt']
def merge(stage,package):
    for n,b in package.items():
        p=safe(n);key=str(p).casefold();prev=stage.get(key)
        if prev is not None:raise ValueError('Case-insensitive file collision')
        for pp in p.parents:
            if str(pp).casefold() in stage:raise ValueError('Directory aliases file')
        if any(old.startswith(key+'/') for old in stage):raise ValueError('File aliases directory')
        stage[key]=(n,b)
    if len(stage)>MAX_FILES or sum(len(v[1]) for v in stage.values())>MAX_STAGE:raise ValueError('Stage extent')
def audit_native_dependencies(stage,lane,python,runtime,system):
    from inspect_pe import inspect
    expected={'x64':'0x8664','arm64':'0xaa64'}[lane]
    native=sorted(p for p in stage.rglob('*') if p.is_file() and p.suffix.lower() in ('.pyd','.dll'))
    supplied=[p for folder in (python,runtime) for p in folder.iterdir() if p.is_file() and p.suffix.lower() in ('.dll','.pyd','.exe')]
    index={}
    for p in native+supplied:
        index.setdefault(p.name.casefold(),[]).append(p)
    rows=[]
    for path in native+supplied:
        pe=inspect(path)
        if pe['machine']!=expected:raise ValueError('Exact native PE lane mismatch: '+path.name)
        resolved={}
        for n in sorted(set(pe['imports']+pe['delay_imports'])):
            if lane=='arm64' and n=='vcruntime140_1.dll':raise ValueError('Required quarantined ARM64 hybrid CRT: '+path.name)
            if n.startswith(('api-ms-win-','ext-ms-win-')):
                resolved[n]='Windows API-set mapping; native load still required'
            elif n in index:
                choices=index[n]
                # Never resolve an ambiguous package DLL by basename alone.
                if len(choices)!=1:raise ValueError('Ambiguous candidate dependency: '+path.name+' -> '+n)
                resolved[n]=str(choices[0].relative_to(stage.parent)).replace('\\','/')
            elif (system/n).is_file():
                resolved[n]='Existing Windows System32'
            else:raise ValueError('Unresolved candidate dependency: '+path.name+' -> '+n)
        rows.append({'image':str(path.relative_to(stage.parent)).replace('\\','/'),'deps':resolved})
    return rows

def construct(pins,lane,archives,dest,manifest):
    if lane not in ('x64','arm64') or len(pins)!=48:raise ValueError('Exact lane inventory expected')
    if dest.exists() or manifest.exists():raise ValueError('Refuse existing stage')
    out={};omits={}
    for name,pin in sorted(pins.items()):
        if name=='pydantic-core':
            result,omits[name]=project_rebuilt_core(archives.parent,lane)
            merge(out,result);continue
        f=archives/pin['filename']
        if not f.is_file() or f.is_symlink() or f.stat().st_size!=pin['size']:raise ValueError('Exact public archive absent')
        b=f.read_bytes()
        result,omits[name]=(project_conda(b,pin,lane) if pin['kind']=='conda-held' else project_wheel(b,pin))
        merge(out,result)
    # Complete exact manifest built before creating any staged file.
    dest.mkdir()
    rows={}
    for n,b in sorted(out.values()):
        p=dest.joinpath(*safe(n).parts);p.parent.mkdir(parents=True,exist_ok=True)
        with p.open('xb') as stream:
            if stream.write(b)!=len(b):raise ValueError('Short stage write')
        actual=p.read_bytes()
        if actual!=b:raise ValueError('Stage readback differs')
        rows[n]=[len(b),sha(b)]
        if p.suffix.lower() in ('.pyd','.dll'):
            from inspect_pe import inspect
            if inspect(p)['machine']!=('0x8664' if lane=='x64' else '0xaa64'):raise ValueError('Native architecture differs')
    if sys.platform=='win32':
        import os
        if not os.environ.get('SystemRoot'):raise ValueError('No Windows system directory')
        deps=audit_native_dependencies(dest,lane,dest.parent/'python',dest.parent/'runtime',Path(os.environ['SystemRoot'])/'System32')
        audit=dest.parent/'native-import-audit.json'
        audit.write_text(json.dumps({'images':len(deps),'all_resolved':True,'rows':deps},separators=(',',':')),encoding='utf-8')
    raw=json.dumps({'lane':lane,'files':rows,'omitted':omits},sort_keys=True,separators=(',',':')).encode()
    with manifest.open('xb') as f:f.write(raw)
    return {'files':len(rows),'bytes':sum(x[0] for x in rows.values()),'manifest_sha256':sha(raw)}
if __name__=='__main__':
    if sys.platform!='win32' or sys.version_info[:3]!=(3,14,11):raise PermissionError('Exact native CPython 3.14.11 required for public qualification stage')
    if len(sys.argv)!=5:raise SystemExit('usage: stage_public_nlp.py <lane> <archive-dir> <new-stage-dir> <new-manifest>')
    lane=sys.argv[1]
    pins=json.loads(Path(__file__).with_name('public-pins.json').read_text())[lane]
    print(json.dumps(construct(pins,lane,*(Path(x) for x in sys.argv[2:]))))
