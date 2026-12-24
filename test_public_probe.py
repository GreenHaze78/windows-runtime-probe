import json, struct, tempfile, unittest
from pathlib import Path
from vc_stage import plan
from inspect_pe import inventory
from qualify_results import evaluate

def pe(path,machine,imports):
    path.parent.mkdir(parents=True,exist_ok=True)
    b=bytearray(2048);b[:2]=b'MZ';struct.pack_into('<I',b,0x3c,0x80)
    b[0x80:0x84]=b'PE\0\0';struct.pack_into('<HH',b,0x84,machine,1)
    struct.pack_into('<H',b,0x94,240);opt=0x98
    struct.pack_into('<H',b,opt,0x20b);struct.pack_into('<I',b,opt+108,16)
    struct.pack_into('<II',b,opt+120,0x1000,20*(len(imports)+1))
    struct.pack_into('<IIII',b,opt+240+8,1536,0x1000,1536,512)
    for i,n in enumerate(imports):
        off=1024+80*i;name=n.encode('ascii')+b'\0';b[off:off+len(name)]=name
        struct.pack_into('<I',b,512+20*i+12,0x1000+off-512)
    path.write_bytes(b)

class Plan(unittest.TestCase):
    def test_both_architectures_and_transitive_dependency(self):
        for arch,machine in [('x64',0x8664),('arm64',0xaa64)]:
            with tempfile.TemporaryDirectory() as tmp:
                r=Path(tmp);(r/'python').mkdir();(r/'runtime').mkdir()
                pe(r/'python/python.exe',machine,['vcruntime140.dll'])
                pe(r/'python/vcruntime140.dll',machine,[])
                pe(r/'runtime/onnxruntime.dll',machine,['MSVCP140.DLL'])
                redist=r/'redist'
                newer=redist/'14.52.1'/arch/'Microsoft.VC145.CRT'
                pe(newer/'msvcp140.dll',machine,['msvcp140_atomic_wait.dll'])
                older=redist/'14.51.1'/arch/'Microsoft.VC145.CRT'
                pe(older/'msvcp140.dll',machine,['msvcp140_atomic_wait.dll'])
                pe(older/'msvcp140_atomic_wait.dll',machine,[])
                result=plan(r,arch,redist)
                self.assertEqual(result['version'],'14.51.1')
                self.assertEqual({Path(x).name for x in result['files']},{'msvcp140.dll','msvcp140_atomic_wait.dll'})
                self.assertEqual(plan(r,arch,None)['mode'],'host_runtime_only')
                self.assertFalse((r/'python/msvcp140.dll').exists())
                # Wrong-architecture transitive candidate cannot be selected.
                pe(older/'msvcp140_atomic_wait.dll',0xaa64 if arch=='x64' else 0x8664,[])
                self.assertEqual(plan(r,arch,redist)['mode'],'host_runtime_only')
    def test_conflicting_bundled_libraries_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            r=Path(tmp)
            pe(r/'python/vcruntime140.dll',0x8664,[])
            pe(r/'runtime/vcruntime140.dll',0x8664,['kernel32.dll'])
            with self.assertRaisesRegex(ValueError,'conflicting'):plan(r,'x64',None)
    def test_prepackaged_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            r=Path(tmp);(r/'runtime').mkdir()
            pe(r/'python/python.exe',0x8664,['vcruntime140.dll'])
            pe(r/'python/vcruntime140.dll',0x8664,[])
            self.assertEqual(plan(r,'x64',None)['mode'],'already_app_local')

class HybridQuarantine(unittest.TestCase):
    def test_arm64_quarantine_not_admitted_and_import_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            r=Path(tmp)
            (r/'runtime').mkdir()
            (r/'system').mkdir()
            pe(r/'python/python.exe',0xaa64,[])
            pe(r/'vcruntime140_1.dll.quarantined',0x8664,[])
            inventory(r,'arm64',r/'system')
            pe(r/'runtime/onnxruntime.dll',0xaa64,['vcruntime140_1.dll'])
            pe(r/'system/vcruntime140_1.dll',0xaa64,[])
            with self.assertRaisesRegex(ValueError,'quarantined hybrid'):
                inventory(r,'arm64',r/'system')
    def test_x64_import_still_admitted(self):
        with tempfile.TemporaryDirectory() as tmp:
            r=Path(tmp)
            (r/'runtime').mkdir()
            (r/'system').mkdir()
            pe(r/'python/python.exe',0x8664,['vcruntime140_1.dll'])
            pe(r/'python/vcruntime140_1.dll',0x8664,[])
            inventory(r,'x64',r/'system')

class Results(unittest.TestCase):
    def test_pass_wrong_and_missing_shutdown(self):
        with tempfile.TemporaryDirectory() as tmp:
            r=Path(tmp);prompts=['Name the color of a clear daytime sky. Answer with one word.','What is 7 plus 5? Answer with a number.','Name the color of a clear daytime sky. Answer with one word.']
            def write(i,answer,shutdown=True):
                v=dict(prompt=prompts[i],answer=answer,device='CPU',tokens=2,load_seconds=9,tokenize_seconds=.1,first_token_seconds=1,generation_seconds=2,tokens_per_second_including_prefill=1,peak_working_set=2000,finished=True)
                (r/f'probe-{i}.log').write_text(json.dumps(v)+'\n'+('GENAI_SHUTDOWN_OK\n' if shutdown else ''))
            for i,a in enumerate(['Blue','12','Blue']):
                write(i,a)
                (r/f'probe-{i}.supervisor.json').write_text(json.dumps(dict(job_confirmed=True,gate_released_after_job=True,exit_code=0,processes=1,active=0,wall_seconds=13,cpu_seconds=5,peak_commit_bytes=1024,memory_cap_bytes=6*1024**3)))
            self.assertEqual(evaluate(r)['prompt_quality'],'passed')
            write(1,'13')
            v=evaluate(r);self.assertEqual(v['runtime_execution'],'passed');self.assertEqual(v['prompt_quality'],'not_passed')
            write(2,'Blue',False)
            with self.assertRaisesRegex(ValueError,'shutdown'):evaluate(r)
if __name__=='__main__':unittest.main()
