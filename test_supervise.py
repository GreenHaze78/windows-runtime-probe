import sys, tempfile, unittest, subprocess
from pathlib import Path
from supervise import supervise, GATE, Basic, Extended, Accounting, C
class FixtureJob:
    def __init__(self,cap,root,deny=False):
        self.root=root;self.deny=deny;self.pid=None;self.closed=False
    def assign(self,pid):
        self.pid=pid
        if self.deny:raise OSError('fixture membership refusal')
        (self.root/'assigned').write_text(str(pid))
    def evidence(self):
        return dict(job_confirmed=True,processes=1,active=0,cpu_seconds=1,peak_commit_bytes=1)
    def terminate(self):
        # Linux fixture implements only terminating a spawned owned test child.
        import os,signal
        os.kill(self.pid,signal.SIGKILL)
    def close(self):self.closed=True

class GateTests(unittest.TestCase):
    def test_layout(self):
        self.assertEqual((C.sizeof(Basic),C.sizeof(Extended),C.sizeof(Accounting)),(64,144,48))
    def run_case(self,mode):
        with tempfile.TemporaryDirectory() as temp:
            r=Path(temp);job=FixtureJob(6*1024**3,r,deny=mode=='denied')
            child=r/'child.py'
            child.write_text('import sys,time\nfrom pathlib import Path\nr=Path(sys.argv[1])\nassert sys.stdin.buffer.readline(5)==b"RUN\\n"\nassert (r/"assigned").exists()\n(r/"ran").write_text("yes")\n'+('time.sleep(30)\n' if mode=='timeout' else 'print("clean exit")\n'))
            args=([sys.executable,str(child),str(r)],r/'out.log',6*1024**3)
            if mode=='denied':
                with self.assertRaisesRegex(OSError,'membership refusal'):supervise(*args,job_factory=lambda _:job,timeout=1)
                self.assertFalse((r/'ran').exists())
            elif mode=='timeout':
                with self.assertRaises(subprocess.TimeoutExpired):supervise(*args,job_factory=lambda _:job,timeout=.2)
                self.assertTrue((r/'ran').exists())
            else:
                result=supervise(*args,job_factory=lambda _:job,timeout=2)
                self.assertTrue(result['gate_released_after_job'])
                self.assertEqual((r/'out.log').read_text(),'clean exit\n')
            self.assertTrue(job.closed)
    def test_gate(self):self.run_case('success')
    def test_membership_refusal(self):self.run_case('denied')
    def test_timeout_reaps(self):self.run_case('timeout')
if __name__=='__main__':unittest.main()
