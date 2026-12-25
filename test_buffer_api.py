"""Pure Python fixture for memory map lifetime; never calls Windows on Linux."""
import ctypes as C
from pathlib import Path
from unittest import TestCase, main
from unittest.mock import patch
from probe import ReadOnlyMapping

class Function:
    def __init__(self, fn): self.fn=fn
    def __call__(self,*a): return self.fn(*a)

class FakeKernel:
    def __init__(self, actual_size=20, map_result=300):
        self.calls=[]
        def note(name,val):
            def fn(*a):
                self.calls.append((name,a))
                return val
            return Function(fn)
        def size(h,out):
            self.calls.append(('size',(h,)));out._obj.value=actual_size;return 1
        self.CreateFileW=note('open',100)
        self.GetFileSizeEx=Function(size)
        self.CreateFileMappingW=note('map_file',200)
        self.MapViewOfFile=note('view',map_result)
        self.UnmapViewOfFile=note('unmap',1)
        self.CloseHandle=note('close',1)

class MappingTests(TestCase):
    def test_exact_read_only_and_ordered_cleanup(self):
        k=FakeKernel()
        m=ReadOnlyMapping(k,Path('public.bin'),20)
        self.assertEqual(m.address,300)
        self.assertEqual(k.calls[0][1][1:3],(0x80000000,1))
        self.assertEqual(k.calls[2][1][2],2)
        self.assertEqual(k.calls[3][1][1],4)
        m.close(); m.close()
        self.assertEqual(k.calls[-3:],[('unmap',(300,)),('close',(200,)),('close',(100,))])
    def test_wrong_size_closes_without_mapping(self):
        k=FakeKernel(actual_size=21)
        with self.assertRaisesRegex(RuntimeError,'length'):
            ReadOnlyMapping(k,Path('public.bin'),20)
        self.assertEqual(k.calls[-1],('close',(100,)))
        self.assertNotIn('map_file',[n for n,_ in k.calls])
    def test_view_failure_releases_both_handles(self):
        k=FakeKernel(map_result=None)
        with patch.object(C,'get_last_error',lambda:5,create=True),patch.object(C,'WinError',lambda error:OSError(error,'fixture'),create=True):
            with self.assertRaises(OSError):
                ReadOnlyMapping(k,Path('public.bin'),20)
        self.assertEqual(k.calls[-2:],[('close',(200,)),('close',(100,))])

if __name__=='__main__': main()
