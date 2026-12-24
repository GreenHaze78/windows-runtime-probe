"""Read-only PE32+ dependency inventory for the public test."""
import json, struct, sys
from pathlib import Path

def inspect(path):
    data=path.read_bytes()
    def u16(off): return struct.unpack_from('<H',data,off)[0]
    def u32(off): return struct.unpack_from('<I',data,off)[0]
    if data[:2]!=b'MZ': raise ValueError('missing MZ')
    pe=u32(0x3c)
    if data[pe:pe+4]!=b'PE\0\0': raise ValueError('missing PE signature')
    machine=u16(pe+4)
    nsec=u16(pe+6)
    opt=pe+24
    optlen=u16(pe+20)
    if u16(opt)!=0x20b or optlen<112: raise ValueError('not PE32+')
    sections=[]
    for i in range(nsec):
        s=opt+optlen+i*40
        vs,va,rawsize,rawptr=struct.unpack_from('<IIII',data,s+8)
        sections.append((va,vs,rawptr,rawsize))
    def offset(rva,count=1):
        for va,vs,rawptr,rawsize in sections:
            if rva>=va and rva-va+count<=rawsize:
                off=rawptr+rva-va
                if off+count<=len(data): return off
        raise ValueError('unbacked RVA')
    def string(rva):
        off=offset(rva)
        end=data.find(b'\0',off,min(off+512,len(data)))
        if end<0: raise ValueError('unterminated import name')
        val=data[off:end].decode('ascii')
        if not val or any(c in val for c in '/\\:'): raise ValueError('invalid import name')
        return val.lower()
    def directory(i):
        if i>=u32(opt+108) or 112+8*(i+1)>optlen: return (0,0)
        return struct.unpack_from('<II',data,opt+112+i*8)
    def names(index,step,name_offset,delay=False):
        rva,size=directory(index)
        if not rva and not size: return []
        if not rva or size<step: raise ValueError('malformed import directory')
        result=[]
        for i in range(0,size-step+1,step):
            p=offset(rva+i,step)
            if not any(data[p:p+step]): return result
            name=u32(p+name_offset)
            if delay and not u32(p)&1: raise ValueError('unsupported VA delay import')
            result.append(string(name))
        raise ValueError('unterminated import directory')
    return {'file':path.name,'machine':hex(machine),'imports':names(1,20,12),
            'delay_imports':names(13,32,4,True),'dll_characteristics':hex(u16(opt+70))}

def inventory(root,arch,system):
    expected={'x64':'0x8664','arm64':'0xaa64'}[arch]
    Py=root/'python'; rt=root/'runtime'
    records=[]
    for folder in (Py,rt):
        for f in sorted(folder.iterdir()):
            if f.suffix.lower() not in ('.dll','.exe','.pyd'): continue
            r=inspect(f)
            if r['machine']!=expected: raise ValueError(f'architecture mismatch {f.name}')
            r['location']=folder.name
            r['imports_resolved']={}
            for name in sorted(set(r['imports']+r['delay_imports'])):
                if arch=='arm64' and name=='vcruntime140_1.dll':
                    raise ValueError(f'ARM64 image imports quarantined hybrid companion: {f.name}')
                if name.startswith(('api-ms-win-','ext-ms-win-')):
                    r['imports_resolved'][name]='Windows API set (mapping not proven)'
                elif (folder/name).is_file(): r['imports_resolved'][name]=folder.name
                elif (rt/name).is_file(): r['imports_resolved'][name]='runtime'
                elif (Py/name).is_file(): r['imports_resolved'][name]='python'
                elif (system/name).is_file(): r['imports_resolved'][name]='System32'
                else: r['imports_resolved'][name]='UNRESOLVED'
            print(json.dumps(r),flush=True)
            records.append(r)
    # Report missing imports, including optional delay imports, before runtime execution.
    missing=[(r['file'],n) for r in records for n,t in r['imports_resolved'].items() if t=='UNRESOLVED']
    if missing: raise ValueError(f'Unresolved PE imports: {missing}')
    if not records: raise ValueError('empty PE inventory')
    print('PE_INVENTORY_OK')

if __name__=='__main__':
    if len(sys.argv)!=4: raise SystemExit('usage: inspect_pe.py <stage> <arch> <system32>')
    inventory(Path(sys.argv[1]),sys.argv[2],Path(sys.argv[3]))
