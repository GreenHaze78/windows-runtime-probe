# Public-only demonstration. Not a production security launcher.
# Run with matching native CPython embedded distribution.
import ctypes as C
import json
import hashlib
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

class ReadOnlyMapping:
    """Public model file mapping; lifetime must outlive all GenAI objects."""
    def __init__(self, k, path, expected_size):
        self.k=k
        self.file=self.mapping=self.address=None
        close=bind(k,'CloseHandle',C.c_int,P)
        open_=bind(k,'CreateFileW',P,C.c_wchar_p,C.c_uint32,C.c_uint32,P,C.c_uint32,C.c_uint32,P)
        size=bind(k,'GetFileSizeEx',C.c_int,P,C.POINTER(C.c_int64))
        make=bind(k,'CreateFileMappingW',P,P,P,C.c_uint32,C.c_uint32,C.c_uint32,C.c_wchar_p)
        view=bind(k,'MapViewOfFile',P,P,C.c_uint32,C.c_uint32,C.c_uint32,SZ)
        try:
            h=open_(str(path),0x80000000,1,None,3,0x08000000,None)
            if h in (None,C.c_void_p(-1).value):
                raise C.WinError(C.get_last_error())
            self.file=h
            n=C.c_int64()
            if not size(h,C.byref(n)) or n.value!=expected_size:
                raise RuntimeError('Unexpected pinned public model file length')
            self.size=n.value
            self.mapping=make(h,None,2,0,0,None)
            if not self.mapping: raise C.WinError(C.get_last_error())
            self.address=view(self.mapping,4,0,0,0)
            if not self.address: raise C.WinError(C.get_last_error())
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.address:
            if not bind(self.k,'UnmapViewOfFile',C.c_int,P)(self.address):
                raise C.WinError(C.get_last_error())
            self.address=None
        for attr in ('mapping','file'):
            h=getattr(self,attr)
            if h:
                if not bind(self.k,'CloseHandle',C.c_int,P)(h):
                    raise C.WinError(C.get_last_error())
                setattr(self,attr,None)

def main(root, arch, prompt, sections, print, identity_check):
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
        def verify_loaded_paths():
            find=bind(k,'GetModuleHandleW',P,C.c_wchar_p)
            filename=bind(k,'GetModuleFileNameW',C.c_uint32,P,C.c_wchar_p,C.c_uint32)
            expected_paths={n:native/n for n in ('onnxruntime.dll','onnxruntime-genai.dll',
              'msvcp140.dll','msvcp140_1.dll','msvcp140_atomic_wait.dll')}
            expected_paths.update({n:root/'python'/n for n in ('python314.dll','vcruntime140.dll')})
            if arch=='x64': expected_paths['vcruntime140_1.dll']=root/'python'/'vcruntime140_1.dll'
            for name,path in expected_paths.items():
                module=find(name)
                buf=C.create_unicode_buffer(1024)
                if not module or not 0<filename(module,buf,len(buf))<len(buf):
                    raise RuntimeError('Missing expected loaded module: '+name)
                if not os.path.samefile(buf.value,path):
                    raise RuntimeError('Unexpected loaded module location: '+name)
            identity_check()
            print('PUBLIC_LOADED_PATHS_MATCH',flush=True)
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
            # The exact official public graph uses a single external data file.
            # All assets were independently hash-checked by the staging job.
            cfg=sections['genai_config.json'].bytes()
            if len(cfg)!=1262 or hashlib.sha256(cfg).hexdigest()!='e21f605faa6cbd0f7c22f399475dba015d8a8d365aa4f686df83d91e2ee7e70d':
                raise RuntimeError('Unexpected original public GenAI config')
            bounded=json.loads(cfg)
            if bounded['search']['max_length']!=384:raise RuntimeError('Wrong mapped source config context')
            bounded['search']['max_length']=768
            cfg=(json.dumps(bounded,sort_keys=True,indent=2)+'\n').encode('ascii')
            config_pin=hashlib.sha256(cfg).hexdigest()
            if config_pin!='d50954648c7fd00ac3b7de550bcbf17478dd338c81c0d2b18fcf70101d27d6df':
                raise RuntimeError('Unexpected derived bounded public config')
            print('PUBLIC_BOUNDED_CONFIG_768 '+config_pin,flush=True)
            tok_cfg=sections['tokenizer_config.json'].bytes()
            tok_json=sections['tokenizer.json'].bytes()
            if not (0<len(cfg)<=1024**2 and 0<len(tok_cfg)<=1024**2 and 0<len(tok_json)<=64*1024**2):
                raise RuntimeError('Unexpected public model metadata dimensions')
            # Public native custody demonstration: a dedicated private page,
            # never an executable page or a heap page shared with other state.
            class MBI(C.Structure):
                _fields_=[('base',P),('allocation',P),('initial',C.c_uint32),('partition',C.c_uint16),('extent',SZ),('state',C.c_uint32),('protection',C.c_uint32),('kind',C.c_uint32)]
            if C.sizeof(MBI)!=48:raise RuntimeError('Unexpected 64-bit virtual page layout')
            allocate=bind(k,'VirtualAlloc',P,P,SZ,C.c_uint32,C.c_uint32)
            protect=bind(k,'VirtualProtect',C.c_int,P,SZ,C.c_uint32,C.POINTER(C.c_uint32))
            query=bind(k,'VirtualQuery',SZ,P,C.POINTER(MBI),SZ)
            free=bind(k,'VirtualFree',C.c_int,P,SZ,C.c_uint32)
            config_address=allocate(None,len(cfg),0x3000,4)
            if not config_address:raise RuntimeError('Dedicated config page allocation refused')
            def confirm_page(permission):
                m=MBI()
                if query(config_address,C.byref(m),C.sizeof(m))!=C.sizeof(m) or m.base!=config_address or m.allocation!=config_address or m.initial!=4 or not len(cfg)<=m.extent<=65536 or m.state!=0x1000 or m.protection!=permission or m.kind!=0x20000:raise RuntimeError('Unexpected dedicated configuration page protection')
            confirm_page(4)
            C.memmove(config_address,cfg,len(cfg));prior=C.c_uint32()
            if not protect(config_address,len(cfg),2,C.byref(prior)) or prior.value!=4:raise RuntimeError('Read-only effective configuration transition refused')
            def confirm_config():
                confirm_page(2)
                if hashlib.sha256(C.string_at(config_address,len(cfg))).hexdigest()!=config_pin or hashlib.sha256(sections['genai_config.json'].bytes()).hexdigest()!='e21f605faa6cbd0f7c22f399475dba015d8a8d365aa4f686df83d91e2ee7e70d':raise RuntimeError('Configuration custody changed')
            confirm_config()
            print('PUBLIC_EFFECTIVE_CONFIG_PAGE_READONLY',flush=True)
            config=create('OgaCreateConfigFromBuffer','OgaDestroyConfig',(P,config_address),(SZ,len(cfg)))
            m=sections['public-split.onnx']
            check(b('OgaConfigAddModelData',P,P,C.c_char_p,P,SZ)(config,b'model.onnx',m.address,m.size))
            for name in ('public-part-00.bin','public-part-01.bin'):
                m=sections[name]
                check(b('OgaConfigAddExternalInitializerData',P,P,C.c_char_p,P,SZ)(config,name.encode('ascii'),m.address,m.size))
            print('PUBLIC_TWO_INITIALIZER_BUFFERS_BOUND',flush=True)
            check(b('OgaConfigSetTokenizerData',P,P,C.c_char_p,SZ,C.c_char_p,SZ)(
                config,tok_cfg,len(tok_cfg),tok_json,len(tok_json)))
            model=create('OgaCreateModelFromConfig','OgaDestroyModel',(P,config))
            print('PUBLIC_MEMORY_CONFIG_MODEL_CREATED',flush=True)
            verify_loaded_paths()
            confirm_config()
            model_load = time.perf_counter() - t0
            device_fn = b('OgaModelGetDeviceType',P,P,P_OUT)
            device = take_string(lambda out: device_fn(model,out))
            if device.lower() != 'cpu':
                raise RuntimeError('CPU provider required, got '+device)
            tok = create('OgaCreateTokenizer','OgaDestroyTokenizer',(P,model))
            if type(prompt) is not list or len(prompt)!=8 or any(type(p) is not list or not 1<=len(p)<=3 or any(type(m) is not dict or set(m)!={'role','content'} or m['role'] not in ('system','user','assistant') or type(m['content']) is not str or not 0<len(m['content'])<=3200 for m in p) for p in prompt):
                raise RuntimeError('Unexpected bounded public test prompts')
            prompts=tuple(prompt)
            base_handles=len(cleanup)
            for case_index,prompt in enumerate(prompts):
                requested=192
                minimum=128
                budget=requested
                stage="tokenize"
                print("PUBLIC_CASE_STAGE "+json.dumps({"case_index":case_index,"stage":stage,"budget":budget}),flush=True)
                try:
                    seq = create('OgaCreateSequences','OgaDestroySequences')
                    template = b('OgaTokenizerApplyChatTemplate',P,P,C.c_char_p,C.c_char_p,C.c_char_p,C.c_bool,P_OUT)
                    messages = json.dumps(prompt).encode('utf-8')
                    token_start=time.perf_counter()
                    formatted = take_string(lambda out: template(tok,None,messages,None,True,out))
                    check(b('OgaTokenizerEncode',P,P,C.c_char_p,P)(tok,formatted.encode('utf-8'),seq))
                    tokenize_seconds=time.perf_counter()-token_start
                    n = b('OgaSequencesGetSequenceCount',SZ,P,SZ)(seq,0)
                    if not 0<n<768 or 768-n<minimum:raise RuntimeError('unexpected input token count for selected public budget')
                    budget=min(requested,768-n)
                    stage='create-generator'
                    print('PUBLIC_CASE_STAGE '+json.dumps({'case_index':case_index,'stage':stage,'input_tokens':n}),flush=True)
                    parms = create('OgaCreateGeneratorParams','OgaDestroyGeneratorParams',(P,model))
                    check(b('OgaGeneratorParamsSetSearchNumber',P,P,C.c_char_p,C.c_double)(parms,b'max_length',float(n+budget)))
                    check(b('OgaGeneratorParamsSetSearchBool',P,P,C.c_char_p,C.c_bool)(parms,b'do_sample',False))
                    gen = create('OgaCreateGenerator','OgaDestroyGenerator',(P,model),(P,parms))
                    start = time.perf_counter()
                    stage='prefill'
                    check(b('OgaGenerator_AppendTokenSequences',P,P,P)(gen,seq))
                    done = b('OgaGenerator_IsDone',C.c_bool,P)
                    terminated=b('OgaGenerator_IsSessionTerminated',C.c_bool,P)
                    next_token=b('OgaGenerator_GenerateNextToken',P,P)
                    actual_next=b('OgaGenerator_GetNextTokens',P,P,C.POINTER(TOKEN_PTR),C.POINTER(SZ))
                    count_fn=b('OgaGenerator_GetSequenceCount',SZ,P,SZ)
                    get_data=b('OgaGenerator_GetSequenceData',TOKEN_PTR,P,SZ)
                    first=None;last_step=None;growth=None;steps=0
                    eos=False;unexpected=False
                    stage='generate'
                    for _ in range(budget):
                        if done(gen):break
                        before=count_fn(gen,0)
                        check(next_token(gen))
                        steps+=1
                        if first is None:first=time.perf_counter()-start
                        # The official v0.20 API supplies the generated token
                        # separately from the possibly trimmed visible sequence.
                        raw=TOKEN_PTR();size=SZ()
                        check(actual_next(gen,C.byref(raw),C.byref(size)))
                        if size.value!=1 or not raw:raise RuntimeError('Invalid actual next-token batch')
                        last_step=int(raw[0]) # copy before any next generator call
                        after=count_fn(gen,0);growth=after-before
                        finished=bool(done(gen))
                        if terminated(gen):raise RuntimeError('Unexpected native session termination')
                        if last_step in (199999,200020):
                            eos=True
                            if not finished or growth not in (0,1):raise RuntimeError('Invalid EOS sequence growth')
                            if growth and int(get_data(gen,0)[after-1])!=last_step:raise RuntimeError('EOS consistency mismatch')
                            break
                        if growth!=1 or int(get_data(gen,0)[after-1])!=last_step:
                            unexpected=True;break
                        if finished and after<n+budget:
                            unexpected=True;break
                    elapsed=time.perf_counter()-start
                    total=count_fn(gen,0)
                    if not (n<total<=n+budget):raise RuntimeError('unexpected generated token count')
                    data=get_data(gen,0)
                    if not data:raise RuntimeError('null output tokens')
                    final_token=int(data[total-1])
                    stage='completion'
                    count=total-n
                    visible=[int(data[i]) for i in range(n,total)]
                    if visible and visible[-1] in (199999,200020):visible.pop()
                    generated=(TOKEN*len(visible))(*visible)
                    if not generated:raise RuntimeError('empty visible completion')
                    decode = b('OgaTokenizerDecode',P,P,TOKEN_PTR,SZ,P_OUT)
                    answer = take_string(lambda out: decode(tok,generated,len(generated),out))
                    if not answer.strip():
                        raise RuntimeError('empty decoded response')
                    verify_loaded_paths()
                    confirm_config()
                    cnt = Counters()
                    cnt.cb = C.sizeof(cnt)
                    if not bind(k,'K32GetProcessMemoryInfo',C.c_int,P,C.POINTER(Counters),C.c_ulong)(proc,C.byref(cnt),cnt.cb):
                        raise C.WinError(C.get_last_error())
                    print(json.dumps({'device':device,'prompt':prompt,'answer':answer,
                        'tokens':total-n,'input_tokens':n,'load_seconds':model_load,'tokenize_seconds':tokenize_seconds,
                        'tokens_per_second_including_prefill':(total-n)/elapsed,
                        'first_token_seconds':first,'generation_seconds':elapsed,
                        'peak_working_set':cnt.peakws,'peak_committed_bytes':cnt.peakpagefile,'current_committed_bytes':cnt.pagefile,'finished':bool(done(gen)),'token_cap_reached':not eos and count==budget,'eos_step_observed':eos,'sequence_last_token':final_token,'actual_last_step_token':last_step,'last_step_growth':growth,'generation_steps':steps,'session_terminated':bool(terminated(gen)),'unexpected_finish':unexpected,'budget':budget,'case_index':case_index}),flush=True)
                except Exception as exc:
                    message=str(exc).lower()
                    reason=('memory' if any(x in message for x in ('memory','alloc','0x8007000e')) else
                            'sequence' if any(x in message for x in ('sequence','token','decoder','eos')) else
                            'other')
                    print('PUBLIC_CASE_FAILURE '+json.dumps({'case_index':case_index,'stage':stage,'reason':reason,'kind':type(exc).__name__}),flush=True)
                    raise
                finally:
                    # Each case has a fresh independent sequence, parameters
                    # and generator. Do not reuse context or KV between cases.
                    while len(cleanup)>base_handles:
                        destroy,obj=cleanup.pop()
                        destroy(obj)
        finally:
            # Reverse creation order. Shutdown only after all opaque handles destroyed.
            for destroy, obj in reversed(cleanup):
                destroy(obj)
            shutdown()
            if 'config_address' in locals() and config_address:
                confirm_config()
                print('PUBLIC_EFFECTIVE_CONFIG_RECHECK_AFTER_NATIVE_DESTROY',flush=True)
                if not free(config_address,0,0x8000):raise RuntimeError('Effective config page release refused')
                print('PUBLIC_EFFECTIVE_CONFIG_PAGE_RELEASED',flush=True)
        print('GENAI_SHUTDOWN_OK',flush=True)

