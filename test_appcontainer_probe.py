import ctypes as C, unittest, inspect
import appcontainer_probe as p
class ProbeTests(unittest.TestCase):
    def test_x64_abi_sizes(self):
        self.assertEqual(C.sizeof(p.SI),104)
        self.assertEqual(C.sizeof(p.SIEX),112)
        self.assertEqual(C.sizeof(p.PI),24)
        self.assertEqual(C.sizeof(p.CAP),24)
        self.assertEqual(C.sizeof(p.BASIC_LIMIT),64)
        self.assertEqual(C.sizeof(p.EXT_LIMIT),144)
        self.assertEqual(C.sizeof(p.ACCOUNTING),48)
    def test_readonly_mapping_and_no_capability_source(self):
        s=inspect.getsource(p.parent)
        self.assertIn('CAP(sid,None,0,0)',s)
        self.assertIn('current,C.byref(rh),4,True,0',s)
        self.assertIn('0x2000|0x8',s)
        self.assertIn("token_info(a,k,pi.process,sid)",s)
        self.assertLess(s.index("AssignProcessToJobObject"),s.index("ResumeThread"))
        self.assertIn('delete(profile)',s)
        self.assertIn('0x0002000e',s)
        self.assertIn('IsProcessInJob',s)
        self.assertIn("app/'pythonw.exe'",s)
        self.assertIn('WriteFile',inspect.getsource(p.child_output))
    def test_environment_is_exact_and_sorted(self):
        # Path syntax on Linux fixture is POSIX; Windows runner uses native Path.
        result=p.profile_environment('SYSTEM','/sandbox/AC')
        self.assertEqual(result.split('\0'),['LOCALAPPDATA=/sandbox/AC','SystemRoot=SYSTEM','TEMP=/sandbox/AC/Temp','TMP=/sandbox/AC/Temp','WINDIR=SYSTEM','',''])
        with self.assertRaises(RuntimeError):p.profile_environment('SYSTEM','relative')
        seed=p.profile_environment('SYSTEM','/sandbox/AC','/public-user/local')
        self.assertIn('LOCALAPPDATA=/public-user/local\0',seed)
        self.assertIn('TEMP=/sandbox/AC/Temp\0',seed)
    def test_explicit_posix_denial_is_not_timeout_or_missing(self):
        import errno
        for code in (errno.EACCES,errno.EPERM):
            self.assertEqual(p.permission_witness(PermissionError(code,'denied'),(5,10013))['errno'],code)
        with self.assertRaises(PermissionError):p.permission_witness(PermissionError(99,'unexpected'),(5,10013))
        with self.assertRaises(RuntimeError):p.permission_witness(FileNotFoundError(2,'missing'),(5,))
        with self.assertRaises(RuntimeError):p.permission_witness(TimeoutError(110,'timeout'),(5,10013))
if __name__=='__main__':unittest.main()
