import sys,json
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from stage_public_nlp import project_wheel
a,d=map(Path,sys.argv[1:]);p=json.loads(Path(__file__).with_name('public-pins.json').read_text())['x64']['typing-extensions']
files,_=project_wheel((a/p['filename']).read_bytes(),p)
for n,b in files.items():
 q=d/n;q.parent.mkdir(parents=True,exist_ok=True)
 with q.open('xb') as f:f.write(b)
