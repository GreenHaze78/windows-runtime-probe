"""Held native, no-UI Authenticode cache-only verification for pinned PE files.
No PowerShell, external verifier or network retrieval requested. This is not
Windows application-control admission or independent whole-system isolation.
"""
import ctypes as C
import sys,uuid
P=C.c_void_p;D=C.c_uint32;W=C.c_wchar_p;L=C.c_int32;B=C.c_int32
class Guid(C.Structure):
    _fields_=[('bytes',C.c_ubyte*16)]
ACTION=Guid.from_buffer_copy(uuid.UUID('00aac56b-cd44-11d0-8cc2-00c04fc295ee').bytes_le)
class FileInfo(C.Structure):
    _fields_=[('cb',D),('path',W),('file',P),('known_subject',P)]
class TrustData(C.Structure):
    _fields_=[('cb',D),('policy_data',P),('sip_data',P),('ui',D),('revocation',D),
              ('choice',D),('info',P),('action',D),('state',P),('url',W),
              ('flags',D),('ui_context',D),('signature_settings',P)]
# Microsoft WINTRUST_DATA documented values. Chain revocation required,
# local URL cache only, reject obsolete MD2/MD4, respect internet-origin policy.
FLAGS=0x80|0x1000|0x2000|0x4000

def _request(path,handle):
    if type(path) is not str or not path or '\0' in path or not handle:raise ValueError('Exact held file identity required')
    info=FileInfo(C.sizeof(FileInfo),path,handle,None)
    data=TrustData();data.cb=C.sizeof(TrustData);data.ui=2;data.revocation=1;data.choice=1
    data.info=C.cast(C.pointer(info),P);data.action=1;data.flags=FLAGS;data.ui_context=0
    return info,data

def verify_held_file(path,handle,*,api=None):
    """Return exact status, close provider state on success and failure.
    A nonzero result is a refusal, including revocation cache absence; no
    retry with weaker flags, UI, internet retrieval or alternative policy.
    """
    if api is None:
        if sys.platform!='win32' or C.sizeof(P)!=8:raise OSError('Native 64-bit Windows required')
        dll=C.WinDLL('wintrust.dll',winmode=0x800,use_last_error=True)
        api=dll.WinVerifyTrust;api.argtypes=[P,C.POINTER(Guid),P];api.restype=L
    info,data=_request(path,handle)
    try:
        result=int(api(P(-1),C.byref(ACTION),C.byref(data)))&0xffffffff
    finally:
        data.action=2
        close=int(api(P(-1),C.byref(ACTION),C.byref(data)))&0xffffffff
        if close!=0:raise OSError(f'WinVerifyTrust state release failed 0x{close:08x}')
    return {'status':f'0x{result:08x}','cache_only':True,'chain_revocation_required':True,
            'trusted_by_native_provider':result==0,'application_control_admitted':False}
