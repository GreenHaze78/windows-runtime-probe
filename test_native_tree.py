"""Synthetic native source-custody qualification with no actual application data."""
import ctypes as C
import hashlib,json,os,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).absolute().parent))
from sealed_tree import TreeLease, WindowsAPI,Refusal
def check(x,message):
    if not x:raise RuntimeError(message)
def reject(label,call):
    try:call()
    except (Refusal,OSError) as exc:print('PUBLIC_REFUSED '+label+' '+type(exc).__name__,flush=True)
    else:raise RuntimeError('Expected refusal: '+label)
def main():
    k=C.WinDLL('kernel32.dll',winmode=0x800,use_last_error=True)
    current=k.GetCurrentProcess;current.restype=C.c_void_p;current.argtypes=[]
    query=k.IsWow64Process2;query.restype=C.c_int32;query.argtypes=[C.c_void_p,C.POINTER(C.c_ushort),C.POINTER(C.c_ushort)]
    process,native=C.c_ushort(),C.c_ushort()
    check(query(current(),C.byref(process),C.byref(native)) and not process.value and native.value=={'x64':0x8664,'arm64':0xaa64}[sys.argv[2]],'Native architecture mismatch')
    with tempfile.TemporaryDirectory(prefix='tree-',dir=sys.argv[1]) as t:
        root=Path(t)/'tree';root.mkdir()
        files={}
        for i in range(800):
            relative=f'group-{i//80:02d}/sub-{i//40:02d}/asset-{i:04d}.txt'
            path=root/relative;path.parent.mkdir(parents=True,exist_ok=True)
            data=b'' if i==0 else f'synthetic bytes {i}'.encode()
            path.write_bytes(data);files[relative]=[len(data),hashlib.sha256(data).hexdigest()]
        first=root/next(iter(files));other=root/list(files)[1];good=other.read_bytes()
        # Preserve mark of the web: it is allowed metadata, never stripped.
        zone=str(other)+':Zone.Identifier'
        with open(zone,'wb') as f:f.write(b'[ZoneTransfer]\r\nZoneId=3\r\n')
        api=WindowsAPI()
        with TreeLease(api,str(root),files) as lease:
            lease.confirm()
            reject('write_while_held',lambda:other.write_bytes(b'changed'))
            reject('rename_while_held',lambda:other.rename(other.with_suffix('.moved')))
            try:
                (root/'surprise.txt').write_bytes(b'extra')
            except OSError:
                print('PUBLIC_ADDITION_BLOCKED_BY_SHARING',flush=True)
            else:
                reject('added_file_after_lease',lease.confirm)
            print('PUBLIC_EXACT_TREE '+json.dumps({'files':len(files),'directories':len(lease.shape),'held_handles':len(lease.live),'filesystem':lease.volume[0],'persistent_acls':bool(lease.volume[1]&8)}),flush=True)
        check(not lease.live and other.read_bytes()==good,'Lease cleanup or file safety failed')
        if (root/'surprise.txt').exists():(root/'surprise.txt').unlink()
        check(Path(zone).read_bytes()==b'[ZoneTransfer]\r\nZoneId=3\r\n','Origin mark changed')
        other.write_bytes(b'X'*len(good));reject('same_length_tamper',lambda:TreeLease(api,str(root),files));other.write_bytes(good)
        alias=other.with_suffix('.link');os.link(other,alias)
        # Hardlink outside expected root, no membership change.
        outside=root.parent/'hardlink';alias.rename(outside)
        reject('multiple_hardlinks',lambda:TreeLease(api,str(root),files));outside.unlink()
        with open(str(other)+':unexpected','wb') as f:f.write(b'not approved')
        reject('unknown_alternate_stream',lambda:TreeLease(api,str(root),files))
        os.unlink(str(other)+':unexpected')
        with TreeLease(api,str(root),files) as lease:lease.confirm()
        check(not lease.live,'Final handle cleanup failed')
        print('PUBLIC_TREE_LEASE_CLEAN_SHUTDOWN',flush=True)
if __name__=='__main__':main()
