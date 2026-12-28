"""Public generic Windows process memory API probe, no model or private data."""
import ctypes as C,json,sys,gc
D=C.c_uint32; S=C.c_size_t; P=C.c_void_p; B=C.c_int32
class PMC(C.Structure):
    _fields_=[('cb',D),('PageFaultCount',D)]+[(n,S) for n in ('PeakWorkingSetSize','WorkingSetSize','QuotaPeakPagedPoolUsage','QuotaPagedPoolUsage','QuotaPeakNonPagedPoolUsage','QuotaNonPagedPoolUsage','PagefileUsage','PeakPagefileUsage','PrivateUsage')]
class MEM(C.Structure):
    _fields_=[('length',D),('load',D)]+[(n,C.c_uint64) for n in ('total','available','total_page','available_page','total_virtual','available_virtual','available_ext')]
def bind(k,n,ret,*args):
    f=getattr(k,n);f.restype=ret;f.argtypes=args;return f
def require(v,msg):
    if not v:raise RuntimeError(msg)
def main():
    k=C.WinDLL('kernel32.dll',winmode=0x800,use_last_error=True)
    p=bind(k,'GetCurrentProcess',P)()
    process=C.c_ushort();native=C.c_ushort()
    require(bind(k,'IsWow64Process2',B,P,C.POINTER(C.c_ushort),C.POINTER(C.c_ushort))(p,C.byref(process),C.byref(native)),'architecture API')
    require(process.value==0 and native.value==int(sys.argv[1],16) and C.sizeof(PMC)==80,'exact native architecture/structure')
    query=bind(k,'K32GetProcessMemoryInfo',B,P,C.POINTER(PMC),D)
    memory=bind(k,'GlobalMemoryStatusEx',B,C.POINTER(MEM))
    def sample():
        m=PMC();m.cb=C.sizeof(m)
        require(query(p,C.byref(m),m.cb),'memory counter query')
        n=MEM();n.length=C.sizeof(n)
        require(memory(C.byref(n)),'physical RAM query')
        require(m.PrivateUsage>0 and m.PeakPagefileUsage>=m.PrivateUsage and m.PeakWorkingSetSize>=m.WorkingSetSize and m.PagefileUsage==m.PrivateUsage and 0<=n.available<=n.total and 0<=n.load<=100,'memory counter invariants')
        return dict(private_commit=int(m.PrivateUsage),peak_commit=int(m.PeakPagefileUsage),working_set=int(m.WorkingSetSize),peak_working_set=int(m.PeakWorkingSetSize),physical_total=int(n.total),physical_available=int(n.available),physical_load=int(n.load))
    before=sample()
    # Bounded generic allocation only; touch each page to exercise committed
    # and resident accounting, never induce OS pressure.
    block=bytearray(24*1024**2)
    for i in range(0,len(block),4096):block[i]=1
    during=sample()
    require(during['private_commit']>=before['private_commit']+20*1024**2,'private commit did not reflect bounded allocation')
    del block;gc.collect()
    after=sample()
    require(after['private_commit']<during['private_commit'] and after['peak_commit']>=during['peak_commit'] and after['physical_total']==before['physical_total'],'commit retirement/peak witness')
    print(json.dumps({'result':'PASS_PUBLIC_PROCESS_MEMORY_COUNTERS','native_machine':hex(native.value),'struct_bytes':C.sizeof(PMC),'before':before,'during':during,'after':after},sort_keys=True))
if __name__=='__main__':main()
