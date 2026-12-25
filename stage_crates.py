"""Public exact source vendoring only (not authorized yet).
No network, process creation, installation, or archive execution.
Reads an independently pinned source archive and 101 exact Cargo.lock crates.
Stages Cargo's standard directory-source checksum format, not a package install.
"""
import hashlib,json,io,tarfile,tomllib,re,stat,sys
from pathlib import Path,PurePosixPath
HERE=Path(__file__).resolve().parent
PLAN_SHA='ec263cd3b2258f0721a9b7d0dffc922508825d79d90119a48bde643cab0568c1'
MAX_ARCHIVE=128*1024**2
MAX_MEMBER=64*1024**2
MAX_TOTAL=1024**3
MAX_MEMBERS=50000
BINARY_SUFFIX={'.exe','.pyd','.dll','.sys','.so','.dylib','.lib','.a','.o','.obj'}
# Exact two WebAssembly-only artifacts in the already authenticated WASI
# runtime crate. Never stage, execute or link them in this native build.
# Original archive remains byte-preserved. All other binary members refuse.
QUARANTINE={
 ('wit-bindgen-rt-0.39.0','src/cabi_realloc.o'):(261,'174c31f5cf1136305232c0b83db0aaa422e8428ae84973e85116d799325850df',b'\0asm'),
 ('wit-bindgen-rt-0.39.0','src/libwit_bindgen_cabi_realloc.a'):(412,'b7b6a5fec27dd1abf3d888d387cb3e02dc66772fab86f5543cef301140a99fd6',b'!<arch>\n')}
quarantined={}

def sha(x):return hashlib.sha256(x).hexdigest()
def read_exact(path,pin,limit=MAX_ARCHIVE):
    with path.open('rb') as f:b=f.read(limit+1)
    if not 0<len(b)<=limit or sha(b)!=pin:raise ValueError('Exact public source/archive identity differs')
    return b
def path_parts(name):
    p=PurePosixPath(name)
    if (not name or p.is_absolute() or p.as_posix()!=name or len(name)>260 or
        any(x in ('.','..') or len(x)>255 or x[-1] in ' .' or re.search(r'[<>:"\\|?*~\x00-\x1f]',x) or re.fullmatch(r'(?i)(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])(?:\..*)?',x) for x in p.parts)):
        raise ValueError('Unsafe source archive path')
    return p.parts
def project(raw,root):
    out={};seen={};total=0
    with tarfile.open(fileobj=io.BytesIO(raw),mode='r:gz') as t:
        for item in t:
            n=item.name.rstrip('/');path=path_parts(n)
            if not path or path[0]!=root:raise ValueError('Unexpected top-level source archive root')
            if item.mode&0o6000 or not (item.isdir() or item.isfile()):raise ValueError('Unexpected source link/device/nonordinary member')
            for i in range(1,len(path)+1):
                key='/'.join(path[:i]).casefold()
                canonical='/'.join(path[:i]);directory=i<len(path) or item.isdir()
                if key in seen and (seen[key][0]!=canonical or seen[key][1]!=directory):raise ValueError('Source path alias or file-directory conflict')
                if i==len(path) and key in seen and not directory:raise ValueError('Duplicate source file')
                seen[key]=(canonical,directory)
            if len(seen)>MAX_MEMBERS or item.size>MAX_MEMBER or item.size<0:raise ValueError('Source archive extent')
            if item.isdir():continue
            n='/'.join(path[1:])
            if not n or n=='.cargo-checksum.json':raise ValueError('Unexpected source-control member')
            if Path(n).suffix.lower() in BINARY_SUFFIX and (root,n) not in QUARANTINE:raise ValueError('Unexpected compiled member: '+root+'/'+n)
            f=t.extractfile(item)
            if f is None:raise ValueError('Missing source archive data')
            b=f.read(item.size+1);total+=len(b)
            if len(b)!=item.size or total>MAX_TOTAL:raise ValueError('Source archive expansion exceeds bound')
            if (root,n) in QUARANTINE:
                expected_size,expected_sha,magic=QUARANTINE[(root,n)]
                if len(b)!=expected_size or sha(b)!=expected_sha or not b.startswith(magic):
                    raise ValueError('Exact Wasm-only excluded member differs')
                quarantined[root+'/'+n]={'bytes':len(b),'sha256':sha(b),'staged':False}
                continue
            out[n]=b
    if 'Cargo.toml' not in out:raise ValueError('Expected exact Rust package metadata')
    return out
def write_source(dest,files):
    if dest.exists() or dest.is_symlink():raise ValueError('Fresh source directory required')
    dest.mkdir(parents=True)
    for n,b in files.items():
        p=dest.joinpath(*path_parts(n));p.parent.mkdir(parents=True,exist_ok=True)
        with p.open('xb') as f:f.write(b)
        assert sha(p.read_bytes())==sha(b)
def load_plan():
    raw=read_exact(HERE/'exact-public-source-plan.json',PLAN_SHA)
    plan=json.loads(raw);lock=read_exact(HERE/'Cargo.lock',plan['cargo_lock_sha256']);upstream=read_exact(HERE/'Cargo.lock.upstream',plan['upstream_cargo_lock_sha256'])
    if len(plan['crates'])!=101 or plan['production_admitted'] is not False or plan['execution_authorized'] is not True or plan.get('exact_six_update_authorized') is not True or plan['total_crates']!=101:
        raise ValueError('Exact 101 public crate scope required')
    source=tomllib.loads(lock.decode())['package']
    actual={(x['name'],x['version']):x['checksum'] for x in source if x.get('source')=='registry+https://github.com/rust-lang/crates.io-index'}
    expected={(x['name'],x['version']):x['sha256'] for x in plan['crates']}
    if actual!=expected or len(expected)!=101:raise ValueError('Exact locked sources differ')
    old=tomllib.loads(upstream.decode())['package']
    oldmap={(x['name'],x['version']):x for x in old}
    newmap={(x['name'],x['version']):x for x in source}
    changes={x['name']:x for x in plan['changes']}
    names={'serde','serde_core','serde_derive','serde_json','url','form_urlencoded'}
    if set(changes)!=names or len(oldmap)!=len(newmap):raise ValueError('Unexpected exact security pin scope')
    for key,row in oldmap.items():
        if key[0] not in names:
            if newmap.get(key)!=row:raise ValueError('Unapproved unchanged lock record differs')
        else:
            q=changes[key[0]]
            if key[1]!=q['old_version'] or row['checksum']!=q['old_sha256'] or newmap.get((key[0],q['version']))!={**row,'version':q['version'],'checksum':q['sha256']}:
                raise ValueError('Unapproved replacement lock change')
    return plan,lock,upstream
def stage(archives,destination):
    plan,lock,upstream=load_plan()
    if destination.exists() or destination.is_symlink():raise ValueError('Choose fresh vendor stage')
    expected={plan['source']['name']}|{f"{x['name']}-{x['version']}.crate" for x in plan['crates']}
    if {p.name for p in archives.iterdir()}!=expected:raise ValueError('Archive inventory differs from exact authorization')
    source=project(read_exact(archives/plan['source']['name'],plan['source']['sha256']),'pydantic_core-2.50.5')
    if source.get('Cargo.lock')!=upstream:raise ValueError('Authenticated PyPI source lock differs from identified upstream release')
    tree=json.loads(read_exact(HERE/'exact-upstream-source-tree.json','9c0869a7f9beab6ed0fed1975f0be2bf8f5f8e3fbe8452807d8ad217a29b44fc'))
    significant={n for n in tree if n in ('Cargo.toml','Cargo.lock','build.rs','pyproject.toml','LICENSE') or n.startswith(('src/','python/pydantic_core/','.cargo/'))}
    if not significant<=set(source):raise ValueError('Source archive omitted exact upstream build files')
    for n in significant:
        data=source[n]
        if hashlib.sha1(('blob '+str(len(data))+'\0').encode()+data).hexdigest()!=tree[n]:
            raise ValueError('Exact upstream source blob differs from published sdist: '+n)
    meta=tomllib.loads(source['Cargo.toml'].decode())
    if meta['package']['name']!='pydantic-core' or meta['package']['version']!='2.50.5':raise ValueError('Wrong source package')
    # Authenticate all original source blobs before applying the six exact
    # owner-approved package-lock substitutions; no source is rewritten.
    source['Cargo.lock']=lock
    write_source(destination/'source',source)
    vendor=destination/'vendor';vendor.mkdir()
    total=sum(len(b) for b in source.values());manifest=[]
    for x in plan['crates']:
        stem=x['name']+'-'+x['version'];raw=read_exact(archives/(stem+'.crate'),x['sha256'])
        files=project(raw,stem)
        meta=tomllib.loads(files['Cargo.toml'].decode())
        if meta['package']['name']!=x['name'] or meta['package']['version']!=x['version']:
            raise ValueError('Unexpected exact crate identity')
        if x['name'] in {'serde','serde_core','serde_derive','serde_json','url','form_urlencoded'}:
            # Match actual published archive metadata to independently signed
            # upstream release commit (not merely the source index checksum).
            if '.cargo_vcs_info.json' not in files:raise ValueError('Replacement crate missing source revision')
            vcs=json.loads(files['.cargo_vcs_info.json'])
            key='serde_commit' if x['name'] in {'serde','serde_core','serde_derive'} else 'serde_json_commit' if x['name']=='serde_json' else 'rust_url_commit'
            actual=vcs.get('git',{}).get('sha1')
            if vcs.get('git',{}).get('dirty') or actual!=plan['upstream_release_evidence'][key]:
                raise ValueError('Replacement crate source revision differs: '+x['name']+' '+str(actual))
            if not meta['package'].get('license'):raise ValueError('Replacement crate license missing')
        total+=sum(map(len,files.values()))
        if total>MAX_TOTAL:raise ValueError('Total vendor source expansion exceeds bound')
        all_hashes={n:sha(b) for n,b in files.items()}
        files['.cargo-checksum.json']=json.dumps({'files':all_hashes,'package':x['sha256']},sort_keys=True,separators=(',',':')).encode()
        write_source(vendor/stem,files)
        manifest.append({'crate':stem,'archive_sha256':x['sha256'],'files':len(all_hashes),'license':meta['package'].get('license'),'license_file':meta['package'].get('license-file')})
    if set(quarantined)!={root+'/'+name for root,name in QUARANTINE}:
        raise ValueError('Expected exact unused WASM member quarantine set differs')
    (destination/'source-vendor-evidence.json').write_text(json.dumps({'source_sha256':plan['source']['sha256'],'cargo_lock_sha256':plan['cargo_lock_sha256'],'upstream_cargo_lock_sha256':plan['upstream_cargo_lock_sha256'],'vendor_crates':manifest,'total_source_bytes':total,'quarantined_wasm_only_members':quarantined},sort_keys=True,indent=2))
    # Directory-source substitution is explicit, only the exact locked source
    # directories staged above. Cargo invocation must use --offline --locked.
    # Build scripts are not run by this parser.
    print(json.dumps({'staged':len(manifest),'bytes':total,'source':'pydantic-core2.50.5','no_execution':True}))
if __name__=='__main__':
    if len(sys.argv)!=3:raise SystemExit('stage_crates.py <exact-source-archives> <fresh-staging-directory>')
    stage(*map(Path,sys.argv[1:]))
