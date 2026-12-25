"""Synthetic descendant recovery probe; explicit Win32 process creation."""
import ctypes as C,os,subprocess,sys,time,json
from pathlib import Path
sys.path.insert(0,str(Path(__file__).absolute().parent))
from outer_job import PI,SI,P,D,W,B,bind
root=Path(sys.argv[1]);k=C.WinDLL('kernel32.dll',winmode=0x800,use_last_error=True)
try:
    (root/'parent-started').write_bytes(b'1')
    exe=str(Path(sys.executable).absolute())
    cmd=C.create_unicode_buffer(subprocess.list2cmdline([exe,'-I','-B','-c','import time; time.sleep(120)']))
    si=SI();si.cb=C.sizeof(si);pi=PI()
    create=bind(k,'CreateProcessW',B,W,W,P,P,B,D,P,W,C.POINTER(SI),C.POINTER(PI))
    if not create(exe,cmd,None,None,False,0x08000000,None,str(root),C.byref(si),C.byref(pi)):
        raise OSError(C.get_last_error(),'synthetic direct descendant')
    close=bind(k,'CloseHandle',B,P)
    if not close(pi.thread) or not close(pi.process):raise OSError(C.get_last_error(),'close parent copy')
    (root/'pid.tmp').write_text(str(pi.pid),encoding='ascii');(root/'pid.tmp').rename(root/'pid')
    end=time.monotonic()+20
    while not (root/'exit-now').exists():
        if time.monotonic()>end:raise TimeoutError('Supervisor handshake timeout')
        time.sleep(.05)
except BaseException as exc:
    (root/'failure.tmp').write_text(json.dumps({'kind':type(exc).__name__,'winerror':getattr(exc,'winerror',None),'errno':getattr(exc,'errno',None)}),encoding='ascii')
    (root/'failure.tmp').rename(root/'failure')
    os._exit(24)
os._exit(23)
