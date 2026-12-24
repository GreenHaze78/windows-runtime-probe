# Public-only demonstration. Not a production security launcher.
# Run with matching native CPython embedded distribution.
import ctypes as C
import json
import os
import sys
import time
from pathlib import Path

P = C.c_void_p
P_OUT = C.POINTER(P)
SZ = C.c_size_t
TOKEN = C.c_int32
TOKEN_PTR = C.POINTER(TOKEN)
KIB = 1024
GIB = KIB ** 3
SYSTEM32 = 0x800
DLL_LOAD_DIR = 0x100
DLL_SEARCH_USER_DIRS = 0x400

class Memory(C.Structure):
    _fields_ = [('length', C.c_ulong), ('load', C.c_ulong)] + [
        (n, C.c_ulonglong) for n in
        ('totalphys','availphys','totalpage','availpage','totalvirt','availvirt','avextvirt')
    ]

class Counters(C.Structure):
    _fields_ = [('cb', C.c_ulong), ('faults', C.c_ulong)] + [
        (n, SZ) for n in ('peakws','ws','peakpaged','paged','peaknonpaged',
                          'nonpaged','pagefile','peakpagefile')
    ]

def bind(lib, name, ret, *args):
    f = getattr(lib, name)
    f.argtypes = args
    f.restype = ret
    return f

def main(root, arch, prompt):
    if sys.platform != 'win32' or C.sizeof(P) != 8:
        raise RuntimeError('native 64-bit Windows required')
    k = C.WinDLL('kernel32.dll', winmode=SYSTEM32, use_last_error=True)
    proc = bind(k,'GetCurrentProcess',P)()
    native_machine = C.c_ushort()
    process_machine = C.c_ushort()
    if not bind(k,'IsWow64Process2',C.c_int,P,C.POINTER(C.c_ushort),C.POINTER(C.c_ushort))(proc,C.byref(process_machine),C.byref(native_machine)):
        raise C.WinError(C.get_last_error())
    expected = {'x64': 0x8664, 'arm64': 0xaa64}[arch]
    if process_machine.value != 0 or native_machine.value != expected:
        raise RuntimeError('native process architecture mismatch')
    mem = Memory()
    mem.length = C.sizeof(mem)
    if not bind(k,'GlobalMemoryStatusEx',C.c_int,C.POINTER(Memory))(C.byref(mem)):
        raise C.WinError(C.get_last_error())
    print(json.dumps({'arch':arch,'total_ram':mem.totalphys,'available_ram':mem.availphys}),flush=True)
    if mem.availphys < 8 * GIB:
        raise RuntimeError('insufficient available RAM')
    os.environ['ORT_DISABLE_TELEMETRY'] = '1'
    native = root / 'runtime'
    # The outer staging step verifies every exact file, dependency and signature.
    # Native library search stays in this verified directory and Windows System32.
    with os.add_dll_directory(str(root/'python')), os.add_dll_directory(str(native)):
        flags = DLL_LOAD_DIR | DLL_SEARCH_USER_DIRS | SYSTEM32
        ort = C.WinDLL(str(native/'onnxruntime.dll'),winmode=flags)
        g = C.WinDLL(str(native/'onnxruntime-genai.dll'),winmode=flags)
        b = lambda name, ret, *args: bind(g,name,ret,*args)
        error = b('OgaResultGetError',C.c_char_p,P)
        destroy_error = b('OgaDestroyResult',None,P)
        destroy_string = b('OgaDestroyString',None,P)
        shutdown = b('OgaShutdown',None)
        b('OgaSetTelemetryEnabled',None,C.c_bool)(False)
        def check(result):
            if result:
                try:
                    detail = error(result)
                    raise RuntimeError(detail.decode('utf-8','replace') if detail else 'GenAI error')
                finally:
                    destroy_error(result)
        cleanup = []
        def create(name, destroy, *params):
            out = P()
            deleter = b(destroy,None,P)
            fn = b(name,P,*(t for t,_ in params),P_OUT)
            check(fn(*(v for _,v in params),C.byref(out)))
            if not out.value:
                raise RuntimeError('null handle from '+name)
            cleanup.append((deleter,out))
            return out
        def take_string(call):
            out = P()
            check(call(C.byref(out)))
            if not out.value:
                raise RuntimeError('null string')
            try:
                return C.string_at(out).decode('utf-8','replace')
            finally:
                destroy_string(out)
        try:
            t0 = time.perf_counter()
            model = create('OgaCreateModel','OgaDestroyModel',(C.c_char_p,str(root/'model').encode('utf-8')))
            model_load = time.perf_counter() - t0
            device_fn = b('OgaModelGetDeviceType',P,P,P_OUT)
            device = take_string(lambda out: device_fn(model,out))
            if device.lower() != 'cpu':
                raise RuntimeError('CPU provider required, got '+device)
            tok = create('OgaCreateTokenizer','OgaDestroyTokenizer',(P,model))
            seq = create('OgaCreateSequences','OgaDestroySequences')
            template = b('OgaTokenizerApplyChatTemplate',P,P,C.c_char_p,C.c_char_p,C.c_char_p,C.c_bool,P_OUT)
            messages = json.dumps([{'role':'user','content':prompt}]).encode('utf-8')
            token_start=time.perf_counter()
            formatted = take_string(lambda out: template(tok,None,messages,None,True,out))
            check(b('OgaTokenizerEncode',P,P,C.c_char_p,P)(tok,formatted.encode('utf-8'),seq))
            tokenize_seconds=time.perf_counter()-token_start
            n = b('OgaSequencesGetSequenceCount',SZ,P,SZ)(seq,0)
            if not (0 < n <= 512):
                raise RuntimeError('unexpected input token count')
            parms = create('OgaCreateGeneratorParams','OgaDestroyGeneratorParams',(P,model))
            check(b('OgaGeneratorParamsSetSearchNumber',P,P,C.c_char_p,C.c_double)(parms,b'max_length',float(n+32)))
            check(b('OgaGeneratorParamsSetSearchBool',P,P,C.c_char_p,C.c_bool)(parms,b'do_sample',False))
            gen = create('OgaCreateGenerator','OgaDestroyGenerator',(P,model),(P,parms))
            start = time.perf_counter()
            check(b('OgaGenerator_AppendTokenSequences',P,P,P)(gen,seq))
            done = b('OgaGenerator_IsDone',C.c_bool,P)
            next_token = b('OgaGenerator_GenerateNextToken',P,P)
            count_fn = b('OgaGenerator_GetSequenceCount',SZ,P,SZ)
            get_data = b('OgaGenerator_GetSequenceData',TOKEN_PTR,P,SZ)
            first = None
            for _ in range(32):
                if done(gen):
                    break
                check(next_token(gen))
                if first is None:
                    first = time.perf_counter() - start
            elapsed = time.perf_counter()-start
            total = count_fn(gen,0)
            if not (n < total <= n+32):
                raise RuntimeError('unexpected generated token count')
            data = get_data(gen,0)
            if not data:
                raise RuntimeError('null output tokens')
            generated = (TOKEN*(total-n))(*[data[i] for i in range(n,total)])
            decode = b('OgaTokenizerDecode',P,P,TOKEN_PTR,SZ,P_OUT)
            answer = take_string(lambda out: decode(tok,generated,len(generated),out))
            if not answer.strip():
                raise RuntimeError('empty decoded response')
            cnt = Counters()
            cnt.cb = C.sizeof(cnt)
            if not bind(k,'K32GetProcessMemoryInfo',C.c_int,P,C.POINTER(Counters),C.c_ulong)(proc,C.byref(cnt),cnt.cb):
                raise C.WinError(C.get_last_error())
            print(json.dumps({'device':device,'prompt':prompt,'answer':answer,
                'tokens':total-n,'input_tokens':n,'load_seconds':model_load,'tokenize_seconds':tokenize_seconds,
                'tokens_per_second_including_prefill':(total-n)/elapsed,
                'first_token_seconds':first,'generation_seconds':elapsed,
                'peak_working_set':cnt.peakws,'finished':bool(done(gen))}),flush=True)
        finally:
            # Reverse creation order. Shutdown only after all opaque handles destroyed.
            for destroy, obj in reversed(cleanup):
                destroy(obj)
            shutdown()
        print('GENAI_SHUTDOWN_OK',flush=True)

if __name__ == '__main__':
    if len(sys.argv) != 4:
        raise SystemExit('usage: probe.py <absolute-stage-directory> <x64|arm64> <public-prompt>')
    if sys.stdin.buffer.readline(5) != b'RUN\n':
        raise SystemExit('Public probe must start under the reviewed supervisor gate')
    main(Path(sys.argv[1]).resolve(strict=True),sys.argv[2],sys.argv[3])

