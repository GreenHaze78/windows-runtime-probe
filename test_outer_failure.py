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
        base=Path(temp);tree=base/'source';tree.mkdir();state=base/'state';state.mkdir();data=b'public synthetic source';(tree/'file.txt').write_bytes(data)
        pins={'file.txt':[len(data),hashlib.sha256(data).hexdigest()]}
        lease=TreeLease(WindowsAPI(),str(tree),pins)
        import sqlite3
        db=state/'state.sqlite3'
        conn=sqlite3.connect(db)
        try:
            conn.execute('CREATE TABLE witness (value TEXT)')
            conn.execute('INSERT INTO witness VALUES (?)',('public synthetic',))
            conn.commit()
        finally:conn.close()
        (state/'atomic.tmp').write_bytes(b'public')
        (state/'atomic.tmp').rename(state/'atomic.done')
        lease.confirm()
        print('PUBLIC_MUTABLE_SIBLING_UNDER_SOURCE_CUSTODY_OK',flush=True)
        child=None;observed={}
        env={n:os.environ[n] for n in ('SystemRoot','SystemDrive','USERPROFILE','LOCALAPPDATA','APPDATA','TEMP','TMP') if n in os.environ}
        env['PATH']=str(Path(env['SystemRoot'])/'System32')
        k=C.WinDLL('kernel32.dll',winmode=0x800,use_last_error=True)
        def start(job):
            nonlocal child
            # Inline minimal parent eliminates imports from the checked-out
            # script directory before the first witness. All data is public.
            program = r'''
import sys, os, pathlib, subprocess, time, traceback
root=pathlib.Path(sys.argv[1])
with (root/'parent.log').open('w',encoding='utf-8') as log:
    try:
        log.write('parent started\n');log.flush()
        child=subprocess.Popen([sys.argv[2],'-I','-B','-c','import time;time.sleep(120)'],
              stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
              shell=False,close_fds=True,creationflags=subprocess.CREATE_NO_WINDOW)
        with (root/'pid').open('x',encoding='ascii') as marker:
            marker.write(str(child.pid)+'\n');marker.flush();os.fsync(marker.fileno())
        end=time.monotonic()+20
        while not (root/'exit-now').exists():
            if time.monotonic()>end:raise TimeoutError('handshake')
            time.sleep(.05)
    except BaseException:
        traceback.print_exc(file=log);log.flush();os._exit(24)
os._exit(23)
'''
            job.start(exe,['-I','-B','-c',program,state,exe],stage,env)
            end=time.monotonic()+20
            while True:
                if (state/'pid').is_file():
                    marker=(state/'pid').read_text(encoding='ascii')
                    if marker.endswith('\n') and marker.strip().isdigit():break
                if job.wait(job.pi.process,0)==0:
                    code=D();require(bind(k,'GetExitCodeProcess',B,P,C.POINTER(D))(job.pi.process,C.byref(code)),'parent early exit')
                    diagnostic=(state/'parent.log').read_text(encoding='utf-8') if (state/'parent.log').exists() else 'parent log absent'
                    raise RuntimeError(f'Fixture parent early exit 0x{code.value:08x}: '+diagnostic)
                if time.monotonic()>end:raise TimeoutError('Descendant did not start')
                time.sleep(.05)
            pid=int((state/'pid').read_text(encoding='ascii'))
            child=require(bind(k,'OpenProcess',P,D,B,D)(0x101000,False,pid),'observe descendant')
            wait_status=bind(k,'WaitForSingleObject',D,P,D)(child,0);account=job.stats();in_job=B()
            require(bind(k,'IsProcessInJob',B,P,P,C.POINTER(B))(child,job.job,C.byref(in_job)),'descendant membership')
            exit_code=D();require(bind(k,'GetExitCodeProcess',B,P,C.POINTER(D))(child,C.byref(exit_code)),'descendant exit status')
            observed.update({'prior_active':int(account.active),'prior_total':int(account.total),'child_wait':int(wait_status),'child_exit':int(exit_code.value),'explicit_child_in_outer_job':bool(in_job.value)})
            print('PUBLIC_DESCENDANT_STATUS '+json.dumps(observed),flush=True)
            if wait_status!=258 or account.active<2 or not in_job.value:
                raise RuntimeError('Expected active descendant inside exact outer Job')
            (state/'exit-now').write_bytes(b'x')
        actual_close=lease.close
        def checked_close():
            if child and bind(k,'WaitForSingleObject',D,P,D)(child,0)!=0:
                raise RuntimeError('Source release attempted before descendant signaled')
            actual_close()
            if child:print('PUBLIC_DESCENDANT_SIGNALED_BEFORE_SOURCE_RELEASE',flush=True)
        lease.close=checked_close
        owner=CustodiedJob([lease],OuterJob)
        try:
            try:owner.run(start,20)
            except RuntimeError as exc:
                if 'Outer parent failed or descendant remains: 23/' not in str(exc):raise
            else:raise RuntimeError('Unexpected successful failed-parent fixture')
            if not child:raise RuntimeError('Descendant witness absent')
            code=D();wait_after=bind(k,'WaitForSingleObject',D,P,D)(child,10000)
            require(bind(k,'GetExitCodeProcess',B,P,C.POINTER(D))(child,C.byref(code)),'descendant final exit code')
            result={'child_wait_after':int(wait_after),'child_exit_after':int(code.value),
                    'outer_job_closed':owner.job is None,'remaining_leases':len(owner.leases),'remaining_source_handles':len(lease.live)}
            print('PUBLIC_DESCENDANT_POST_CLEANUP '+json.dumps(result),flush=True)
            if wait_after!=0 or owner.job is not None or owner.leases or lease.live:
                raise RuntimeError('Failed-parent descendant or custody remained')
            print('PUBLIC_OUTER_FAILURE_REAPED_DESCENDANT '+json.dumps(observed|{'descendant_signaled':True,'source_lease_closed':True}),flush=True)
        finally:
            if child:require(bind(k,'CloseHandle',B,P)(child),'close descendant witness')
            owner.close()
if __name__=='__main__':main()
