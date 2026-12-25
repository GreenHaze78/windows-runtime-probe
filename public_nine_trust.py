"""Public-only signature tests for official CPython, ONNX and VC redistributable images."""
import hashlib,json,sys,tempfile,shutil
from pathlib import Path,PureWindowsPath
sys.path.insert(0,str(Path(__file__).absolute().parent))
from sealed_tree import TreeLease,WindowsAPI
from offline_authenticode import verify_held_file

def main():
    stage=Path(sys.argv[1])
    if not sys.flags.isolated:raise RuntimeError('Isolated CLI required')
    images={'python':('python.exe','pythonw.exe','python314.dll'),
            'runtime':('onnxruntime.dll','onnxruntime-genai.dll','onnxruntime_providers_shared.dll','msvcp140.dll','msvcp140_1.dll','msvcp140_atomic_wait.dll')}
    results={}
    with tempfile.TemporaryDirectory(prefix='public-nine-',dir=stage) as temp:
        root=Path(temp)
        pins={}
        for dirname,names in images.items():
            for name in names:
                source=stage/dirname/name
                # Files reached this point only after package, architecture and
                # publisher verification by the already qualified public stager.
                target=root/dirname/name
                target.parent.mkdir(parents=True,exist_ok=True)
                shutil.copyfile(source,target)
                with source.open('rb') as f: digest=hashlib.file_digest(f,'sha256').hexdigest()
                pins[dirname+'/'+name]=[source.stat().st_size,digest]
        with TreeLease(WindowsAPI(),str(root),pins) as lease:
            lease.confirm()
            for name,pin in sorted(pins.items()):
                key=lease.api.join(lease.base,tuple(name.split('/')))
                rows=[r for r in lease.rows if not r[2] and r[1].casefold()==key.casefold()]
                if len(rows)!=1:raise RuntimeError('Canonical image not held')
                result=verify_held_file(key,rows[0][0])
                results[name]={'sha256':pin[1],**result}
            lease.confirm()
        print('PUBLIC_NINE_IMAGE_CANONICAL_TRUST '+json.dumps(results,sort_keys=True),flush=True)
        if len(results)!=9 or not all(r['trusted_by_native_provider'] for r in results.values()):
            raise RuntimeError('At least one public image did not pass cache-only chain trust')
if __name__=='__main__':main()
