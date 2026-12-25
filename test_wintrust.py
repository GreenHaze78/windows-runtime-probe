"""Public native cache-only Authenticode probe; never execute modified PE."""
import hashlib,json,struct,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).absolute().parent))
from sealed_tree import TreeLease,WindowsAPI
from offline_authenticode import verify_held_file
def main():
    stage=Path(sys.argv[1]);exe=stage/'python/python.exe';original=exe.read_bytes()
    with tempfile.TemporaryDirectory(prefix='wintrust-',dir=stage) as temp:
        root=Path(temp);file=root/'public.exe';file.write_bytes(original)
        def check():
            raw=file.read_bytes();pins={'public.exe':[len(raw),hashlib.sha256(raw).hexdigest()]}
            with TreeLease(WindowsAPI(),str(root),pins) as lease:
                row=next(r for r in lease.rows if not r[2])
                result=verify_held_file(str(file),row[0]);lease.confirm();return result
        good=check()
        # Change a byte within the first backed PE section, not appended
        # certificate padding. Never attempt to execute this altered copy.
        data=bytearray(original);pe=struct.unpack_from('<I',data,0x3c)[0];opt=struct.unpack_from('<H',data,pe+20)[0]
        first=pe+24+opt;rawsize,offset=struct.unpack_from('<II',data,first+16)
        if rawsize<32 or offset+32>=len(data):raise RuntimeError('Invalid synthetic PE section')
        data[offset+16]^=1;file.write_bytes(data)
        bad=check()
        if bad['trusted_by_native_provider']:raise RuntimeError('Altered PE unexpectedly verified')
        print('PUBLIC_CACHE_ONLY_WINTRUST '+json.dumps({'exact_signed_image':good,'modified_image':bad,'host_application_control_not_tested':True}),flush=True)
if __name__=='__main__':main()
