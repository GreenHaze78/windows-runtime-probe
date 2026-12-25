"""Public synthetic CPython Windows filesystem/SQLite compatibility probe.

No private assets, user files, native compilation, network requests, or ACL changes.
"""
import ctypes as C
import hashlib,json,os,sqlite3,stat,sys
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import closing

def native_architecture():
    if sys.platform!='win32' or C.sizeof(C.c_void_p)!=8:raise RuntimeError('Native Windows required')
    k=C.WinDLL('kernel32.dll',winmode=0x800,use_last_error=True)
    cur=k.GetCurrentProcess;cur.argtypes=[];cur.restype=C.c_void_p
    q=k.IsWow64Process2;q.argtypes=[C.c_void_p,C.POINTER(C.c_ushort),C.POINTER(C.c_ushort)];q.restype=C.c_int32
    process,native=C.c_ushort(),C.c_ushort()
    if not q(cur(),C.byref(process),C.byref(native)) or process.value or native.value not in (0x8664,0xaa64):raise RuntimeError('Native lane unavailable')
    return 'x64' if native.value==0x8664 else 'arm64'

def ident(info,kind,links=1):
    regular=stat.S_ISDIR if kind=='dir' else stat.S_ISREG
    if not regular(info.st_mode) or getattr(info,'st_file_attributes',0)&0x400 or not info.st_ino or (kind=='file' and info.st_nlink!=links):
        raise RuntimeError('Ordinary file identity unavailable on this native filesystem')
    return info.st_dev,info.st_ino

def digest(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def exercise(root):
    root=Path(root).absolute()
    ancestors=[(str(p),ident(p.lstat(),'dir')) for p in (root,*root.parents)]
    src=root/'input.sqlite';target=root/'new.sqlite';snapshot=root/'snapshot.sqlite';copy=root/'copy.sqlite'
    with closing(sqlite3.connect(src)) as db, db:
        db.execute('CREATE TABLE sample (id INTEGER PRIMARY KEY, body TEXT)')
        db.executemany('INSERT INTO sample VALUES (?,?)',[(1,'Synthetic α'),(2,'Synthetic β')])
    flags=os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_BINARY',0)
    fd=os.open(target,flags,0o600)
    try:first=ident(os.fstat(fd),'file')
    finally:os.close(fd)
    assert ident(target.lstat(),'file')==first
    with closing(sqlite3.connect(src.as_uri()+'?mode=ro',uri=True)) as original:
        with closing(sqlite3.connect(target.as_uri()+'?mode=rw',uri=True)) as out:
            original.backup(out,pages=16)
            assert out.execute('PRAGMA quick_check').fetchone()==('ok',)
    assert ident(target.lstat(),'file')==first
    with target.open('r+b') as f:
        assert ident(os.fstat(f.fileno()),'file')==first
        os.fsync(f.fileno())
    before=target.lstat()
    with closing(sqlite3.connect(target.as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('BEGIN')
        assert db.execute('SELECT * FROM sample ORDER BY id').fetchall()==[(1,'Synthetic α'),(2,'Synthetic β')]
        assert db.execute('PRAGMA quick_check').fetchone()==('ok',)
    after=target.lstat()
    assert (ident(before,'file'),before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(ident(after,'file'),after.st_size,after.st_mtime_ns,after.st_ctime_ns)
    expected=digest(target)
    # Exact NTFS hardlink publication and independent conventional copy path.
    os.link(target,snapshot)
    assert ident(snapshot.lstat(),'file',links=2)==ident(target.lstat(),'file',links=2)
    assert digest(snapshot)==expected
    with target.open('rb') as inp,copy.open('xb') as out:
        new_id=ident(os.fstat(out.fileno()),'file')
        while chunk:=inp.read(8192):out.write(chunk)
        out.flush();os.fsync(out.fileno())
    assert ident(copy.lstat(),'file')==new_id and digest(copy)==expected
    target.unlink()
    assert ident(snapshot.lstat(),'file')==first and digest(snapshot)==expected
    # After all handles close, substitute an ordinary synthetic directory
    # and verify that its identity is distinguishable from the original.
    folder=root/'folder';folder.mkdir();old=ident(folder.lstat(),'dir')
    moved=root/'moved';folder.rename(moved);folder.mkdir()
    assert ident(folder.lstat(),'dir')!=old and ident(moved.lstat(),'dir')==old
    assert [(str(p),ident(p.lstat(),'dir')) for p in (root,*root.parents)]==ancestors
    return {'directory_ancestry_identity':True,'exclusive_create_identity':True,'sqlite_uri_readwrite_and_readonly':True,
            'sqlite_snapshot_consistent':True,'file_flush_verified':True,'read_only_fingerprint_stable':True,
            'ntfs_hardlink_counts_verified':True,'exclusive_copy_digest_verified':True,
            'changed_directory_identity_detected':True,'ancestor_depth':len(ancestors),
            'filesystem_physical_usb_verified':False,'acl_changes':False,'private_material':False}

if __name__=='__main__':
    lane=native_architecture()
    if lane!=os.environ.get('PROBE_ARCH'):raise RuntimeError('Actual native architecture mismatch')
    with TemporaryDirectory(dir=Path(sys.argv[1]),prefix='public-storage-') as temp:
        result=exercise(temp)
        print('PUBLIC_STORAGE_PRE_CLEANUP '+json.dumps(result),flush=True)
    print('PUBLIC_STORAGE_COMPATIBILITY '+json.dumps(result|{'native_lane':lane,'cleanup':not Path(temp).exists(),'python':sys.version.split()[0],'sqlite':sqlite3.sqlite_version}),flush=True)
