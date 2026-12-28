"""Public read-only Windows boot-event evidence availability.
No reboot, no event log changes, no process/ACL/registry mutations.
Two direct event queries plus kernel uptime. Not proof of previous boot ending.
"""
import ctypes as C,sys,hashlib,json,datetime,time,xml.etree.ElementTree as ET
P=C.c_void_p;D=C.c_uint32;B=C.c_int32;W=C.c_wchar_p
def bind(lib,n,r,*t):
    f=getattr(lib,n);f.restype=r;f.argtypes=t;return f
def ck(v,n):
    if not v:raise OSError(C.get_last_error(),n)
    return v
def read_event(w,provider,event):
    q=ck(bind(w,'EvtQuery',P,P,W,W,D)(None,'System',f"*[System[Provider[@Name='{provider}'] and EventID={event}]]",1|0x200),'query selected built-in event')
    close=bind(w,'EvtClose',B,P);h=(P*1)();ret=D()
    try:
        ck(bind(w,'EvtNext',B,P,D,P,D,D,C.POINTER(D))(q,1,h,5000,0,C.byref(ret)),'next bounded event')
        if ret.value!=1 or not h[0]:raise RuntimeError('missing exact event')
        try:
            render=bind(w,'EvtRender',B,P,P,D,D,P,C.POINTER(D),C.POINTER(D))
            size=D();props=D();render(None,h[0],1,0,None,C.byref(size),C.byref(props))
            if not 2<=size.value<=65536 or size.value%2:raise ValueError('bounded UTF-16 event extent')
            buf=C.create_unicode_buffer(size.value//2)
            ck(render(None,h[0],1,size.value,buf,C.byref(size),C.byref(props)),'render selected event XML')
            raw=buf.value
        finally:ck(close(h[0]),'close event')
        ns={'e':'http://schemas.microsoft.com/win/2004/08/events/event'};root=ET.fromstring(raw)
        s=root.find('e:System',ns)
        if s is None or s.find('e:Provider',ns).attrib.get('Name')!=provider or int(s.findtext('e:EventID',namespaces=ns))!=event or s.findtext('e:Channel',namespaces=ns)!='System':raise RuntimeError('exact provider/event/channel mismatch')
        rec=int(s.findtext('e:EventRecordID',namespaces=ns));t=s.find('e:TimeCreated',ns).attrib['SystemTime']
        if rec<=0 or not t.endswith('Z'):raise RuntimeError('event record/time mismatch')
        data={}
        for e in root.findall('e:EventData/e:Data',ns):
            key=e.attrib.get('Name')
            if key in ('BootType','StartTime'):
                if key in data:raise RuntimeError('duplicate expected event data')
                data[key]=e.text
        return {'provider':provider,'event_id':event,'record_id':rec,'system_time':t,'selected_fields':data,'xml_sha256':hashlib.sha256(raw.encode('utf-8')).hexdigest()}
    finally:ck(close(q),'close query')
def snapshot(k,w):
    began=bind(k,'GetTickCount64',C.c_uint64)()
    events=[read_event(w,'Microsoft-Windows-Kernel-General',12),read_event(w,'Microsoft-Windows-Kernel-Boot',27)]
    end=bind(k,'GetTickCount64',C.c_uint64)()
    if end<began:raise RuntimeError('uptime not monotonic')
    now=datetime.datetime.now(datetime.timezone.utc)
    estimated=now-datetime.timedelta(milliseconds=end)
    startup=datetime.datetime.fromisoformat(events[0]['system_time'].replace('Z','+00:00'))
    return {'events':events,'uptime_ms':end,'estimated_boot_utc':estimated.isoformat(),'startup_event_vs_estimated_seconds':abs((startup-estimated).total_seconds())}
def main(expected):
    if sys.platform!='win32' or C.sizeof(P)!=8:raise RuntimeError('native Windows only')
    k=C.WinDLL('kernel32.dll',winmode=0x800,use_last_error=True);current=bind(k,'GetCurrentProcess',P)()
    pm=C.c_ushort();nm=C.c_ushort();ck(bind(k,'IsWow64Process2',B,P,C.POINTER(C.c_ushort),C.POINTER(C.c_ushort))(current,C.byref(pm),C.byref(nm)),'native architecture')
    if pm.value or nm.value!=int(expected,16):raise RuntimeError('wrong native architecture')
    w=C.WinDLL('wevtapi.dll',winmode=0x800,use_last_error=True)
    a=snapshot(k,w);time.sleep(.2);b=snapshot(k,w)
    if a['events']!=b['events'] or b['uptime_ms']<a['uptime_ms']:raise RuntimeError('independent repeated read not stable')
    # Report only selected public event evidence; no machine name, other
    # system records, log contents, or identifiers beyond record/hash.
    print(json.dumps({'result':'PASS_PUBLIC_BOOT_EVIDENCE_AVAILABILITY','native_machine':hex(nm.value),'snapshot':b,'repeated_event_identity_stable':True,'reboot_performed':False,'previous_boot_ended_verified':False,'no_restart_verified':False},sort_keys=True),flush=True)
if __name__=='__main__':main(sys.argv[1])
