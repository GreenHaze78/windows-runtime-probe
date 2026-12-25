"""Disposable public failure fixture. Descendant must never outlive supervisor."""
import os,subprocess,sys,time
from pathlib import Path
root=Path(sys.argv[1])
child=subprocess.Popen([sys.executable,'-I','-B','-c','import time; time.sleep(120)'])
(root/'pid.tmp').write_text(str(child.pid),encoding='ascii')
(root/'pid.tmp').rename(root/'pid')
end=time.monotonic()+10
while not (root/'exit-now').exists():
    if time.monotonic()>end:raise SystemExit(24)
    time.sleep(.05)
# Deliberately fail while the outer Job still owns the descendant.
os._exit(23)
