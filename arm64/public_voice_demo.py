"""Generic public Kokoro compatibility demonstration, not a production engine.
Only the two specific public release artifacts are accepted.
"""
import ast,ctypes as C,hashlib,io,json,math,os,struct,time,zipfile
from contextlib import ExitStack
from pathlib import Path

P=C.c_void_p;D=C.c_uint32;I=C.c_int32;S=C.c_size_t;L=C.c_int64
PP=C.POINTER(P);PI=C.POINTER(I);PS=C.POINTER(S);PL=C.POINTER(L);A=C.c_char_p;PA=C.POINTER(A)
MODEL_SIZE=325505369;VOICE_SIZE=28214398
MODEL_SHA='beb0d1848dee9a49da392cc3df26958d46cfa35d321edf434f52949153f0df3a'
VOICE_SHA='bca610b8308e8d99f32e6fe4197e7ec01679264efed0cac9140fe9c29f1fbf7d'
# Generic opset-17 model inspection, no external tensor data or custom domain.
# This does not certify all ONNX semantics. Native runtime is used only after
# exact authorized public publisher bytes and these structural checks.
def var(d,i):
    v=0
    for n in range(10):
        if i>=len(d):raise ValueError('truncated wire')
        b=d[i];i+=1
        if n==9 and b>1:raise ValueError('invalid varint')
        v|=(b&127)<<(7*n)
        if b<128:return v,i
    raise ValueError('overlong varint')
def fields(d):
    i=0
    while i<len(d):
        k,i=var(d,i);f,w=k>>3,k&7
        if not 1<=f<2**29 or w not in (0,1,2,5):raise ValueError('wire kind')
        if w==0:v,i=var(d,i)
        else:
            if w==2:n,i=var(d,i)
            else:n=8 if w==1 else 4
            if n>len(d)-i:raise ValueError('wire extent')
            v=d[i:i+n];i+=n
        yield f,w,v
def text(x):return bytes(x).decode('utf-8')
def scan_public_graph(raw):
    ops=set();counts={'nodes':0,'tensors':0,'fields':0}
    def linked(data):
        for f,w,v in fields(data):
            counts['fields']+=1
            if counts['fields']>2_000_000:raise ValueError('graph field bound')
            yield f,w,v
    def tensor(d):
        counts['tensors']+=1
        for k,w,v in linked(d):
            if k in (3,6,13) or k==14 and (w!=0 or v!=0):raise ValueError('external/string/segmented tensor')
            if k not in (1,2,4,5,7,8,9,10,11,12,14,16):raise ValueError('unknown tensor field')
    def attr(d,depth):
        for k,w,v in linked(d):
            if k in (5,10):
                if w!=2:raise ValueError('tensor wire')
                tensor(v)
            elif k in (6,11):
                if w!=2:raise ValueError('graph wire')
                graph(v,depth+1)
            elif k in (14,15,21,22,23):raise ValueError('nonstandard attribute')
            elif k not in (1,2,3,4,7,8,9,13,20):raise ValueError('unknown attribute field')
    def graph(d,depth=0):
        if depth>12:raise ValueError('nested graph depth')
        names={11:[],12:[]}
        for k,w,v in linked(d):
            if k==1:
                counts['nodes']+=1
                if counts['nodes']>100000:raise ValueError('node bound')
                node=list(linked(v));op=[text(x) for f,t,x in node if f==4 and t==2];domain=[text(x) for f,t,x in node if f==7 and t==2]
                if len(op)!=1 or any(x not in ('','ai.onnx') for x in domain) or len(domain)>1:raise ValueError('custom/malformed domain')
                if any(f not in (1,2,3,4,5,6,7,9) for f,t,x in node):raise ValueError('unexpected node field')
                ops.add(op[0])
                for f,t,x in node:
                    if f==5:attr(x,depth)
            elif k==5:tensor(v)
            elif k in names:
                n=[text(x) for f,t,x in linked(v) if f==1 and t==2]
                if len(n)!=1:raise ValueError('tensor identity')
                names[k]+=n
            elif k not in (2,10,13,14,16):raise ValueError('unsupported graph field')
        return names
    config=None;top=None;opsets=[]
    for k,w,v in linked(raw):
        if k==7:
            if top is not None:raise ValueError('multiple graphs')
            top=graph(v)
        elif k==8:
            row=list(linked(v));domain=[text(x) for f,t,x in row if f==1];versions=[x for f,t,x in row if f==2]
            if domain not in ([],[''],['ai.onnx']) or versions!=[17]:raise ValueError('unexpected public opset')
            opsets.append(17)
        elif k==14:
            row=list(linked(v));key=[text(x) for f,t,x in row if f==1];val=[x for f,t,x in row if f==2]
            if key==['kokoro_config']:
                if config is not None or len(val)!=1 or len(val[0])>100000:raise ValueError('metadata shape')
                config=json.loads(bytes(val[0]))
        elif k not in (1,2,3,4,5,6):raise ValueError('training/function/unknown model field')
    if top is None or opsets!=[17] or not counts['nodes'] or not isinstance(config,dict):raise ValueError('public model metadata missing')
    if top[11]!=['input_ids','style','speed'] or top[12]!=['waveform','duration']:raise ValueError('public model contract mismatch')
    vocab=config.get('vocab')
    if not isinstance(vocab,dict) or not 1<=len(vocab)<=256 or any(not isinstance(k,str) or len(k)!=1 or type(v) is not int or not 1<=v<=500 for k,v in vocab.items()):raise ValueError('public vocabulary shape')
    return vocab,counts|{'opset':17,'operators':sorted(ops)}
def voice_row(raw,voice,length):
    # Stock public pack, ZIP/NPY only; never unpickle or execute data.
    if voice!='am_adam' or not 1<=length<=510:raise ValueError('public voice selection')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        seen=set();total=0
        for f in z.infolist():
            n=f.filename
            if n in seen or not n.endswith('.npy') or any(c in n for c in '/\\:\0') or f.flag_bits&1 or ((f.external_attr>>16)&0xf000) not in (0,0x8000):raise ValueError('unsafe voice pack member')
            seen.add(n);total+=f.file_size
            if f.file_size>2*1024**2 or total>128*1024**2 or len(seen)>128:raise ValueError('voice pack size bound')
        b=z.read(voice+'.npy')
    if b[:6]!=b'\x93NUMPY':raise ValueError('NPY magic')
    major=b[6];start=10 if major==1 else 12 if major in (2,3) else 0
    if not start:raise ValueError('NPY version')
    size=int.from_bytes(b[8:start],'little')
    if not 1<=size<=4096:raise ValueError('NPY header bound')
    h=ast.literal_eval(b[start:start+size].decode('ascii' if major!=3 else 'utf-8'))
    if set(h)!={'descr','fortran_order','shape'} or h['descr'] not in ('<f4','|f4') or h['fortran_order'] is not False:raise ValueError('voice dtype')
    shape=h['shape']
    if not isinstance(shape,tuple) or len(shape) not in (2,3) or not 1<=shape[0]<=512 or math.prod(shape[1:])!=256 or any(type(n) is not int or n<=0 for n in shape):raise ValueError('voice shape')
    data=b[start+size:]
    if len(data)!=math.prod(shape)*4 or length>shape[0]:raise ValueError('voice extent')
    off=(length-1)*1024;row=data[off:off+1024]
    if len(row)!=1024 or any(not math.isfinite(v[0]) for v in struct.iter_unpack('<f',row)):raise ValueError('voice row nonfinite')
    return row,shape,len(seen)
def entry(api,i,result,*args):
    addr=api[i]
    if not addr:raise RuntimeError('missing public ORT API function')
    return C.WINFUNCTYPE(result,*args)(addr)
def main(root,arch,sections,emit,identity_check):
    model=sections['kokoro-v1.0.onnx'];voice=sections['voices-v1.0.bin']
    if model.size!=MODEL_SIZE or voice.size!=VOICE_SIZE:raise RuntimeError('public asset extent')
    # The parent and child independently hash the exact read-only sections.
    view=memoryview((C.c_ubyte*model.size).from_address(model.address)).cast('B')
    vocab,graph=scan_public_graph(view);del view
    voice_bytes=voice.bytes()
    emit('PUBLIC_VOICE_GRAPH_INSPECTED '+json.dumps(graph))
    packets=[]
    for phrase in ('hɛloʊ','tɛst hɛloʊ'):
        if any(c not in vocab for c in phrase):raise RuntimeError('public vocabulary mismatch')
        raw_ids=[0,*[vocab[c] for c in phrase],0]
        style,shape,count=voice_row(voice_bytes,'am_adam',len(phrase))
        packets.append((raw_ids,style,shape,count))
    del voice_bytes
    emit('PUBLIC_VOICE_PACK_INSPECTED '+json.dumps({'voice':'am_adam','shape':packets[0][2],'members':packets[0][3]}))
    # Use the exact public Microsoft runtime already qualified by the
    # same staging infrastructure; no GenAI session or primary model.
    native=Path(root)/'runtime';flags=0x100|0x400|0x800
    k=C.WinDLL('kernel32.dll',winmode=0x800,use_last_error=True)
    proc=k.GetCurrentProcess;proc.restype=P;proc.argtypes=[];current=proc()
    class Memory(C.Structure):
        _fields_=[('length',D),('load',D)]+[(n,C.c_uint64) for n in ('total','available','totalpage','availpage','totalvirt','availvirt','avextvirt')]
    class Counters(C.Structure):
        _fields_=[('cb',D),('faults',D)]+[(n,S) for n in ('peakws','ws','peakpaged','paged','peaknonpaged','nonpaged','pagefile','peakpagefile')]
    ms=k.GlobalMemoryStatusEx;ms.restype=I;ms.argtypes=[C.POINTER(Memory)]
    memstatus=Memory();memstatus.length=C.sizeof(memstatus)
    if not ms(C.byref(memstatus)) or memstatus.available<8*1024**3:raise RuntimeError('insufficient available RAM')
    pm=k.K32GetProcessMemoryInfo;pm.restype=I;pm.argtypes=[P,C.POINTER(Counters),D]
    def memory():
        c=Counters();c.cb=C.sizeof(c)
        if not pm(current,C.byref(c),c.cb):raise RuntimeError('process memory counters unavailable')
        return {'peak_working_set':c.peakws,'peak_committed_bytes':c.peakpagefile}
    emit('PUBLIC_VOICE_RESOURCE_FLOOR '+json.dumps({'arch':arch,'total_ram':memstatus.total,'available_ram':memstatus.available}))
    with os.add_dll_directory(str(Path(root)/'python')),os.add_dll_directory(str(native)):
        dll=C.WinDLL(str(native/'onnxruntime.dll'),winmode=flags)
        identity_check('runtime-loaded')
        get=dll.OrtGetApiBase;get.restype=P;get.argtypes=[]
        base_addr=get()
        if not base_addr:raise RuntimeError('missing API base')
        base=C.cast(base_addr,PP)
        if C.WINFUNCTYPE(A)(base[1])()!=b'1.32.0':raise RuntimeError('ORT version mismatch')
        addr=C.WINFUNCTYPE(P,C.c_uint32)(base[0])(32)
        if not addr:raise RuntimeError('ORT API32 unavailable')
        t=C.cast(addr,PP)
        fn=lambda i,*a:entry(t,i,P,*a)
        release=lambda i:entry(t,i,None,P)
        def ok(status):
            if status:
                try:code=entry(t,1,I,P)(status)
                finally:release(93)(status)
                raise RuntimeError('Public ORT operation failed code '+str(code))
        def create(i,rel,scope,args,types):
            p=P()
            try:ok(fn(i,*types,PP)(*args,C.byref(p)))
            except BaseException:
                if p:release(rel)(p)
                raise
            if not p:raise RuntimeError('null ORT object')
            scope.callback(release(rel),p);return p
        def scalar(i,p,typ):
            out=typ();ok(fn(i,P,C.POINTER(typ))(p,C.byref(out)));return out.value
        def cpu(info):
            value=I(-1);entry(t,225,None,P,PI)(info,C.byref(value))
            if value.value!=0:raise RuntimeError('non-CPU tensor')
        def get_output(val,expected_name):
            if not val or scalar(50,val,I)!=1:raise RuntimeError('missing tensor output')
            mi=P();ok(fn(194,P,PP)(val,C.byref(mi)));cpu(mi)
            with ExitStack() as scope:
                info=create(65,99,scope,(val,),(P,))
                kind=scalar(60,info,I);rank=scalar(61,info,S);count=scalar(64,info,S)
                if not 1<=rank<=3 or not 1<=count<=720000:raise RuntimeError('bounded output shape')
                dims=(L*rank)();ok(fn(62,P,PL,S)(info,dims,rank))
                if any(n<=0 for n in dims) or math.prod(dims)!=count:raise RuntimeError('inconsistent output size')
                if expected_name=='waveform' and kind!=1 or expected_name=='duration' and kind not in (1,6,7):raise RuntimeError('unexpected output type')
                size=4 if kind in (1,6) else 8
                data=P();ok(fn(51,P,PP)(val,C.byref(data)))
                if not data:raise RuntimeError('missing output bytes')
                raw=C.string_at(data,count*size)
                fmt={1:'<f',6:'<i',7:'<q'}[kind]
                vals=[x[0] for x in struct.iter_unpack(fmt,raw)]
                if any(not math.isfinite(v) for v in vals):raise RuntimeError('nonfinite public output')
                return raw,vals,list(dims),kind
        with ExitStack() as state:
            env=create(3,92,state,(3,b'public-voice'),(I,A));ok(fn(6,P)(env))
            opt=create(10,100,state,(),())
            for i,val in ((13,0),(22,3),(24,2),(25,1)):ok(fn(i,P,I)(opt,val))
            # Keep source view alive through session and stop; no external file path.
            start=time.perf_counter()
            sess=create(8,95,state,(env,model.address,model.size,opt),(P,P,S,P))
            load_seconds=time.perf_counter()-start
            mem=create(69,94,state,(0,0),(I,I));cpu(mem)
            alloc=P();ok(fn(78,PP)(C.byref(alloc)))
            in_names=['input_ids','style','speed'];out_names=['waveform','duration']
            for group,count_slot,name_slot in ((in_names,30,36),(out_names,31,37)):
                if scalar(count_slot,sess,S)!=len(group):raise RuntimeError('unexpected session count')
                for i,expected in enumerate(group):
                    p=P()
                    try:
                        ok(fn(name_slot,P,S,P,PP)(sess,i,alloc,C.byref(p)))
                        if not p or C.cast(p,A).value!=expected.encode():raise RuntimeError('unexpected session name')
                    finally:
                        if p:ok(fn(76,P,P)(alloc,p))
            identity_check('session-created');emit('PUBLIC_VOICE_CPU_SESSION_READY '+json.dumps({'load_seconds':load_seconds,'inputs':in_names,'outputs':out_names}))
            results=[]
            # Two lengths plus repeat first for stochastic behavior evidence.
            for i,packet in enumerate((packets[0],packets[1],packets[0])):
                ids,style,_,_=packet
                specs=((struct.pack('<'+'q'*len(ids),*ids),(1,len(ids)),7),(style,(1,256),1),(struct.pack('<f',1.),(1,),1))
                input_ptrs=(P*3)();out_ptrs=(P*2)();buffers=[]
                with ExitStack() as run_scope:
                    for j,(raw,shape,kind) in enumerate(specs):
                        buf=C.create_string_buffer(raw,len(raw));dim=(L*len(shape))(*shape);buffers.extend((buf,dim))
                        input_ptrs[j]=create(49,96,run_scope,(mem,C.cast(buf,P),len(raw),dim,len(shape),kind),(P,P,S,PL,S,I))
                    t0=time.perf_counter()
                    try:
                        ok(fn(9,P,P,PA,PP,S,PA,S,PP)(sess,None,(A*3)(*(n.encode() for n in in_names)),input_ptrs,3,(A*2)(*(n.encode() for n in out_names)),2,out_ptrs))
                        elapsed=time.perf_counter()-t0
                        identity_check('synthesis-'+str(i))
                        wave_raw,wave,wave_shape,wave_kind=get_output(out_ptrs[0],'waveform')
                        dur_raw,dur,dur_shape,dur_kind=get_output(out_ptrs[1],'duration')
                        if len(dur)!=len(ids) or any(v<1 or v!=int(v) for v in dur) or len(wave)!=sum(dur)*600 or len(wave)>720000 or max(abs(x) for x in wave)>8:
                            raise RuntimeError('waveform/duration contract failed')
                        # Keep only small numeric evidence, no audio artifact.
                        result={'case':i,'token_count':len(ids),'duration_count':len(dur),'duration_frames':sum(dur),'samples':len(wave),'wave_sha256':hashlib.sha256(wave_raw).hexdigest(),'duration_sha256':hashlib.sha256(dur_raw).hexdigest(),'wave_shape':wave_shape,'duration_shape':dur_shape,'wave_kind':wave_kind,'duration_kind':dur_kind,'seconds':elapsed,'rms':math.sqrt(sum(v*v for v in wave)/len(wave)),**memory()}
                        if result['rms']<1e-6:raise RuntimeError('silent public synthesis')
                        results.append(result);emit('PUBLIC_VOICE_CASE '+json.dumps(result))
                    finally:
                        for p in set(out_ptrs)-set(input_ptrs):
                            if p:release(96)(p)
            if results[0]['duration_sha256']!=results[2]['duration_sha256'] or results[0]['samples']!=results[2]['samples']:
                raise RuntimeError('public duration repeatability failed')
            emit('PUBLIC_VOICE_REPEAT '+json.dumps({'duration_exact':True,'waveform_exact':results[0]['wave_sha256']==results[2]['wave_sha256']}))
        identity_check('shutdown-complete')
        emit('PUBLIC_VOICE_SESSION_CLEAN_SHUTDOWN')
