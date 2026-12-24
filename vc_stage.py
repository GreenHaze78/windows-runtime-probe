"""Plan app-local redistributables from a reviewed MSVC redist tree; never copy system files."""
import json, re, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from inspect_pe import inspect

# Only redistributable release VC runtime classes; Windows API-sets/UCRT are OS assets.
VC = re.compile(r'^(?:vcruntime140(?:_1|_threads)?|msvcp140(?:_[12]|_atomic_wait|_codecvt_ids)?|concrt140|vcomp140|vccorlib140)\.dll$', re.I)
GROUP = re.compile(r'^Microsoft\.VC[0-9]+\.(CRT|OpenMP)$', re.I)
VERSION = re.compile(r'^[0-9]+(?:\.[0-9]+){1,3}$')

def version_key(p):
    return tuple(map(int,p.name.split('.')))

def local_images(root):
    for folder in (root/'python',root/'runtime'):
        for f in sorted(folder.iterdir()):
            if f.is_file() and f.suffix.lower() in ('.exe','.dll','.pyd'):
                yield f

def vc_deps(path):
    pe=inspect(path)
    return {n.lower() for n in pe['imports']+pe['delay_imports'] if VC.fullmatch(n)}

def plan(root,arch,redist_root):
    expected={'x64':'0x8664','arm64':'0xaa64'}[arch]
    staged={}
    required=set()
    for f in local_images(root):
        if inspect(f)['machine']!=expected: raise ValueError(f'wrong staged architecture: {f.name}')
        required.update(vc_deps(f))
        if VC.fullmatch(f.name):
            name=f.name.lower()
            if name in staged and staged[name].read_bytes()!=f.read_bytes():
                raise ValueError(f'conflicting staged VC libraries: {name}')
            staged[name]=f
    # Never replace a publisher-bundled runtime; copy only missing files.
    missing=required-set(staged)
    if not missing:
        return {'mode':'already_app_local','required':sorted(required),'files':[],'version':None}
    versions=sorted((p for p in redist_root.iterdir() if p.is_dir() and not p.is_symlink() and VERSION.fullmatch(p.name)),key=version_key,reverse=True) if redist_root and redist_root.is_dir() else []
    for v in versions:
        arch_dir=v/arch
        if not arch_dir.is_dir() or arch_dir.is_symlink(): continue
        candidates={}
        for group in arch_dir.iterdir():
            if not group.is_dir() or group.is_symlink() or not GROUP.fullmatch(group.name): continue
            for f in group.iterdir():
                if f.is_file() and not f.is_symlink() and VC.fullmatch(f.name):
                    if f.name.lower() in candidates: raise ValueError('duplicate VC candidate')
                    candidates[f.name.lower()]=f
        todo=set(missing); picked={}
        while todo:
            name=todo.pop()
            if name in staged or name in picked: continue
            f=candidates.get(name)
            if f is None or inspect(f)['machine']!=expected: break
            picked[name]=f
            todo.update(vc_deps(f)-set(staged)-set(picked))
        else:
            return {'mode':'licensed_redist_plan','required':sorted(required),'version':v.name,'files':[str(picked[n]) for n in sorted(picked)]}
    return {'mode':'host_runtime_only','required':sorted(required),'version':None,'files':[],'missing_local':sorted(missing)}

if __name__=='__main__':
    if len(sys.argv)!=4: raise SystemExit('usage: vc_stage.py <stage> <arch> <MSVC Redist root or empty>')
    print(json.dumps(plan(Path(sys.argv[1]),sys.argv[2],Path(sys.argv[3]) if sys.argv[3]!='-' else None)),flush=True)
