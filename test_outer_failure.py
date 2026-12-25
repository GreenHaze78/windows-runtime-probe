"""Public generic proof of cleanup after parent failure with active descendant."""
import ctypes as C
import hashlib,json,os,sys,tempfile,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).absolute().parent))
from sealed_tree import WindowsAPI,TreeLease
from outer_job import OuterJob,bind,require,P,D,B
from supervisor_lifecycle import CustodiedJob
def main():
    stage=Path(sys.argv[1]).absolute();exe=stage/'python/python.exe'
    source=Path(__file__).absolute().parent
    with tempfile.TemporaryDirectory(prefix='failure-',dir=stage) as temp:
        base=Path(temp);tree=base/'source';tree.mkdir();data=b'public synthetic source';(tree/'file.txt').write_bytes(data)
        pins={'file.txt':[len(data),hashlib.sha256(data).hexdigest()]}
        lease=TreeLease(WindowsAPI(),str(tree),pins)
        child=None;observed={}
        env={n:os.environ[n] for n in ('SystemRoot','SystemDrive','USERPROFILE','LOCALAPPDATA','APPDATA','TEMP','TMP') if n in os.environ}
        env['PATH']=str(Path(env['SystemRoot'])/'System32')
        k=C.WinDLL('kernel32.dll',winmode=0x800,use_last_error=True)
        def start(job):
            nonlocal child
            job.start(exe,['-I','-B',source/'orphan_parent.py',base],base,env)
            end=time.monotonic()+20
            while not (base/'pid').exists():
                if (base/'failure').is_file():raise RuntimeError('Explicit descendant fixture failed '+(base/'failure').read_text(encoding='ascii'))
                if job.wait(job.pi.process,0)==0:raise RuntimeError('Fixture parent exited before descendant witness')
                if time.monotonic()>end:raise TimeoutError('Descendant did not start')
                time.sleep(.05)
            pid=int((base/'pid').read_text(encoding='ascii'))
            child=require(bind(k,'OpenProcess',P,D,B,D)(0x100000,False,pid),'observe descendant')
            if bind(k,'WaitForSingleObject',D,P,D)(child,0)!=258 or job.stats().active!=2:raise RuntimeError('Expected active descendant')
            observed['prior_active']=int(job.stats().active)
            (base/'exit-now').write_bytes(b'x')
        owner=CustodiedJob([lease],OuterJob)
        try:
            try:owner.run(start,20)
            except RuntimeError as exc:
                if 'Outer parent failed or descendant remains: 23/' not in str(exc):raise
            else:raise RuntimeError('Unexpected successful failed-parent fixture')
            if not child or bind(k,'WaitForSingleObject',D,P,D)(child,0)!=0 or owner.job is not None or owner.leases or lease.live:
                raise RuntimeError('Failed-parent descendant or custody remained')
            print('PUBLIC_OUTER_FAILURE_REAPED_DESCENDANT '+json.dumps(observed|{'descendant_signaled':True,'source_lease_closed':True}),flush=True)
        finally:
            if child:require(bind(k,'CloseHandle',B,P)(child),'close descendant witness')
            owner.close()
if __name__=='__main__':main()
