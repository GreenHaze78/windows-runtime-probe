"""Public publisher ONNX graph external-data transport probe; standard library only.
Schema: https://github.com/onnx/onnx/blob/main/onnx/onnx.proto3
This is intentionally restricted to the pinned public Phi-4 CPU graph.
"""
import hashlib, json, sys
from pathlib import Path
GRAPH_SHA='701aa5d185b6a782bc27104a990dd5b634fa507840b7c42f7ee6f1fb812d0b83'
DATA_SHA='cb0267fa60befa1a4ade8c98b6d32a3d67f51abbd307c7f793f132e8d9092131'
TOTAL=4856573952
CAP=3*1024**3
SRC=b'model.onnx.data'
def varint(b,p):
    n=0
    for i in range(10):
        if p>=len(b):raise ValueError('truncated varint')
        v=b[p];p+=1;n|=(v&127)<<(7*i)
        if v<128:
            if n>=2**64:raise ValueError('varint overflow')
            return n,p
    raise ValueError('overlong varint')
def vint(n):
    if not 0<=n<2**64:raise ValueError('invalid varint')
    out=bytearray()
    while n>=128:out.append((n&127)|128);n>>=7
    out.append(n);return bytes(out)
def fields(buf):
    # Preserve exact original wire bytes for every unmodified field.
    p=0
    while p<len(buf):
        start=p;tag,p=varint(buf,p);num=tag>>3;wire=tag&7
        if not 1<=num<2**29:raise ValueError('invalid field')
        if wire==0:val,p=varint(buf,p)
        elif wire in (1,5):
            end=p+(8 if wire==1 else 4)
            if end>len(buf):raise ValueError('truncated field')
            val=buf[p:end];p=end
        elif wire==2:
            n,p=varint(buf,p);end=p+n
            if end>len(buf):raise ValueError('truncated message')
            val=buf[p:end];p=end
        else:raise ValueError('unsupported wire type')
        yield num,wire,val,buf[start:p]
def ld(n,b):return vint(n*8+2)+vint(len(b))+b
def entry(b):
    rows=list(fields(b))
    if [(n,w) for n,w,_,_ in rows]!=[(1,2),(2,2)]:raise ValueError('unsupported external key record')
    return rows[0][2],rows[1][2]
def tensor_info(b):
    rows=list(fields(b)); ext=[entry(v) for n,w,v,_ in rows if n==13 and w==2]
    loc=[v for n,w,v,_ in rows if n==14 and w==0]
    if not ext:
        if loc and loc!=[0]:raise ValueError('unsupported tensor location')
        return None
    if loc!=[1] or len(ext)!=3 or set(k for k,v in ext)!={b'location',b'offset',b'length'}:raise ValueError('unexpected external tensor metadata')
    d=dict(ext)
    if d[b'location']!=SRC:raise ValueError('unexpected external filename')
    nums=[d[k] for k in (b'offset',b'length')]
    if any(not x.isdigit() or len(x)>12 for x in nums):raise ValueError('unexpected external extent')
    off,length=map(int,nums)
    if not 0<=off<TOTAL or not 0<length<=CAP or off+length>TOTAL:raise ValueError('external extent out of range')
    if any(n in (4,5,6,7,9,10,11) for n,w,v,_ in rows):raise ValueError('external tensor also stores data')
    return off,length
def graph_transform(raw):
    if len(raw)!=52118230 or hashlib.sha256(raw).hexdigest()!=GRAPH_SHA:raise ValueError('only exact public graph accepted')
    model=list(fields(raw))
    gs=[v for n,w,v,_ in model if (n,w)==(7,2)]
    if len(gs)!=1:raise ValueError('expected single graph')
    graph=list(fields(gs[0]));extents=[]
    for n,w,v,original in graph:
        if (n,w)==(5,2):
            info=tensor_info(v)
            if info is not None:extents.append(info)
    if len(extents)!=raw.count(SRC):raise ValueError('unaccounted external references')
    if not extents:raise ValueError('no external tensors')
    # Split contiguous physical data at actual tensor boundaries, preserving
    # original bytes including gaps/padding. Reject overlapping extents.
    extents.sort()
    for (a,l),(b,m) in zip(extents,extents[1:]):
        if a+l>b:raise ValueError('overlapping tensor extents')
    starts=[0];end=0
    for off,length in extents:
        if off+length-starts[-1]>CAP:
            if off-starts[-1]>CAP or off<=starts[-1] or off<end:raise ValueError('cannot form bounded shard')
            starts.append(off)
        end=off+length
    if TOTAL-starts[-1]>CAP:raise ValueError('tail exceeds shard cap')
    bounds=list(zip(starts,starts[1:]+[TOTAL]))
    if not 2<=len(bounds)<=8:raise ValueError('unexpected shard count')
    names=[f'public-part-{i:02d}.bin' for i in range(len(bounds))]
    output=[];changed=0
    for n,w,v,original in graph:
        if (n,w)!=(5,2) or (info:=tensor_info(v)) is None:
            output.append(original);continue
        off,length=info
        candidates=[(name,a) for name,(a,z) in zip(names,bounds) if a<=off and off+length<=z]
        if len(candidates)!=1:raise ValueError('straddling tensor extent')
        name,base=candidates[0];new=[]
        for t,tw,tv,tr in fields(v):
            if (t,tw)!=(13,2):new.append(tr);continue
            key,value=entry(tv)
            if key==b'location':value=name.encode('ascii')
            elif key==b'offset':value=str(off-base).encode('ascii')
            new.append(ld(13,ld(1,key)+ld(2,value)))
        rewritten=b''.join(new)
        # Prove preservation of every non-external-data wire field and length.
        if [r for n,w,v,r in fields(rewritten) if n!=13]!=[r for n,w,v,r in fields(v) if n!=13]:
            raise ValueError('unexpected tensor alteration')
        meta=dict(entry(v) for n,w,v,r in fields(rewritten) if (n,w)==(13,2))
        if meta!={b'location':name.encode('ascii'),b'offset':str(off-base).encode('ascii'),b'length':str(length).encode('ascii')}:
            raise ValueError('transformed metadata mismatch')
        output.append(ld(5,rewritten));changed+=1
    graph_new=b''.join(output)
    transformed=b''.join(ld(7,graph_new) if (n,w)==(7,2) else orig for n,w,v,orig in model)
    if changed!=len(extents) or SRC in transformed:raise ValueError('incomplete transformation')
    if hashlib.sha256(transformed).hexdigest()!='948cff63a701eaa6bf682a510b1cf2a090211a821fa3b9121eaf2fcf50ddddc4':raise ValueError('independent pinned graph transformation mismatch')
    return transformed,list(zip(names,bounds)),changed
def main(root):
    root=Path(root);src=root/'model.onnx';data=root/'model.onnx.data'
    graph,bounds,count=graph_transform(src.read_bytes())
    with data.open('rb') as f:
        if data.stat().st_size!=TOTAL or hashlib.file_digest(f,'sha256').hexdigest()!=DATA_SHA:raise ValueError('wrong public initializer data')
    sums={};whole=hashlib.sha256()
    with data.open('rb') as f:
        for name,(a,z) in bounds:
            if f.tell()!=a:raise ValueError('non-contiguous split')
            h=hashlib.sha256();remaining=z-a
            with (root/name).open('xb') as dest:
                while remaining:
                    b=f.read(min(8*1024**2,remaining))
                    if not b:raise ValueError('unexpected EOF')
                    if dest.write(b)!=len(b):raise ValueError('short write')
                    whole.update(b);h.update(b);remaining-=len(b)
            with (root/name).open('rb') as check:
                if hashlib.file_digest(check,'sha256').hexdigest()!=h.hexdigest():raise ValueError('split file verification failed')
            sums[name]=[z-a,h.hexdigest()]
        if f.read(1) or whole.hexdigest()!=DATA_SHA:raise ValueError('concatenated data differs')
    out=root/'public-split.onnx'
    with out.open('xb') as f:f.write(graph)
    sums[out.name]=[len(graph),hashlib.sha256(graph).hexdigest()]
    print('PUBLIC_SPLIT_GRAPH '+json.dumps({'tensors':count,'shards':sums,'concat_sha256':whole.hexdigest(),'source_graph_sha256':GRAPH_SHA}),flush=True)
    return sums
if __name__=='__main__':main(sys.argv[1])
