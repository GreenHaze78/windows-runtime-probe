"""Public-only strict prior model probe, now inside independently retained
detached outer Job. Tests aggregate commit and nested worker lifecycle with
actual public model. No private source/assets, no cache or artifact upload.
The existing public probe owns its profile transaction; this test qualifies
new aggregate memory/job compatibility, not hard-crash ACL recovery.
"""
import ctypes as C,os,sys,time,threading,subprocess,json,hashlib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from outer_public_helpers import API,Pipes,PI,P,D,B,W,S,LIMIT,bind,ok
def main(script,stage):
    a=API();script=Path(script);stage=Path(stage)
    if script!=stage/'code'/'contained_probe.py' or Path(sys.executable)!=stage/'python'/'python.exe':raise PermissionError('exact public stage path')
    outer=a.job(2,True);pipes=Pipes(a.k);pi=PI();created=False;assigned=False;results=[bytearray(),bytearray()];errors=[]
    try:
        cmd=C.create_unicode_buffer(subprocess.list2cmdline([sys.executable,'-I','-B',str(script),str(stage)]))
        ok(a.create(sys.executable,cmd,None,None,True,0x00080000|4|8,None,str(stage/'code'),C.byref(pipes.si),C.byref(pi)),'suspended detached public model controller')
        created=True;pipes.after_create()
        ok(bind(a.k,'AssignProcessToJobObject',B,P,P)(outer,pi.process),'assign exact outer Job');assigned=True
        if not a.contains(pi.process,outer) or a.counts(outer)!=1 or a.pids(outer)!={pi.pid}:raise RuntimeError('initial exact controller membership')
        def drain(h,dest,limit):
            try:
                read=bind(a.k,'ReadFile',B,P,P,D,C.POINTER(D),P);buf=C.create_string_buffer(8192)
                while True:
                    n=D();rc=read(h,buf,len(buf),C.byref(n),None)
                    if not rc:
                        if C.get_last_error()==109:break
                        raise OSError(C.get_last_error(),'pipe drain')
                    if not n.value:break
                    if len(dest)+n.value>limit:raise ValueError('public output limit')
                    dest.extend(buf.raw[:n.value])
            except BaseException as exc:errors.append(type(exc).__name__)
        threads=[threading.Thread(target=drain,args=(h,dest,limit),daemon=True) for h,dest,limit in zip(pipes.parent[1:],results,(512*1024,128*1024))]
        for t in threads:t.start()
        pipes.release(pipes.parent[0])
        if bind(a.k,'ResumeThread',D,P)(pi.thread)==0xffffffff:raise OSError(C.get_last_error(),'resume controller')
        peak=0;max_active=0;two_seen=False;deadline=time.monotonic()+600
        while True:
            if time.monotonic()>deadline:raise TimeoutError('bounded public model lifecycle')
            active=a.counts(outer);max_active=max(max_active,active);two_seen|=active==2
            if active>2:raise RuntimeError('unexpected active process count')
            limits=LIMIT();ok(a.query(outer,9,C.byref(limits),C.sizeof(limits),None),'outer commit readback')
            if limits.basic.active_limit!=2 or limits.jobmem!=7*1024**3 or limits.basic.flags!=0x2000|0x8|0x200:raise RuntimeError('outer cap changed')
            peak=max(peak,limits.peakjobmem)
            if a.wait(pi.process,50)==0:break
        code=D();ok(bind(a.k,'GetExitCodeProcess',B,P,C.POINTER(D))(pi.process,C.byref(code)),'public controller exit')
        a.reap(pi,already_terminated=True);created=False
        for t in threads:t.join(10)
        if any(t.is_alive() for t in threads) or errors:raise RuntimeError('bounded public drain failure')
        for content in results:
            print(content.decode('utf-8','replace'),flush=True)
        for _ in range(100):
            if a.counts(outer)==0 and not a.pids(outer):break
            time.sleep(.05)
        if code.value or a.counts(outer)!=0 or a.pids(outer) or not two_seen or not 0<peak<=7*1024**3:raise RuntimeError(f'outer qualification incomplete: exit={code.value}, peak={peak}, active={a.counts(outer)}')
        print(json.dumps({'result':'PASS_PUBLIC_MODEL_NESTED_AGGREGATE_COMMIT','native_machine':hex(a.arch),'aggregate_limit_bytes':7*1024**3,'peak_aggregate_commit_bytes':peak,'max_active_processes':max_active,'outer_zero':True,'old_public_model_controller_exit':code.value,'production_admitted':False},sort_keys=True),flush=True)
    finally:
        if a.counts(outer):ok(a.term(outer,75),'retire outer Job')
        if created:a.reap(pi,already_terminated=assigned)
        pipes.finish();ok(a.close(outer),'close exact outer job')
if __name__=='__main__':main(sys.argv[1],sys.argv[2])
