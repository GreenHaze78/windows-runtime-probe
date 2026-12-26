"""Public source/archive downloader for exact already reviewed source scope."""
import json,hashlib,urllib.request,re,sys
from pathlib import Path
PLAN='ec263cd3b2258f0721a9b7d0dffc922508825d79d90119a48bde643cab0568c1'
def sha(b):return hashlib.sha256(b).hexdigest()
class Redirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,req,fp,code,msg,headers,newurl):
  from urllib.parse import urlparse
  u=urlparse(newurl)
  if u.scheme!='https' or u.hostname not in ('pypi.org','files.pythonhosted.org','static.crates.io','index.crates.io'):raise ValueError('Unexpected public redirect host')
  return super().redirect_request(req,fp,code,msg,headers,newurl)
OP=urllib.request.build_opener(Redirect)
def get(url,cap):
 from urllib.parse import urlparse
 u=urlparse(url)
 if u.scheme!='https' or u.hostname not in ('pypi.org','files.pythonhosted.org','static.crates.io','index.crates.io'):raise ValueError('Unexpected public source host')
 for attempt in range(2):
  try:
   with OP.open(url,timeout=45) as f:b=f.read(cap+1)
   if not 0<len(b)<=cap:raise ValueError('Public source extent')
   return b
  except (OSError,TimeoutError) as e:
   if attempt:raise
def fetch(url,dst,digest,cap):
 b=get(url,cap)
 if sha(b)!=digest:raise ValueError('Exact source digest differs')
 with dst.open('xb') as f:f.write(b)
 return len(b)
def main(root,typing):
 here=Path(__file__).resolve().parent;raw=(here/'exact-public-source-plan.json').read_bytes()
 if sha(raw)!=PLAN:raise ValueError('Exact reviewed source plan differs')
 plan=json.loads(raw);assert len(plan['crates'])==101
 root.mkdir()
 total=fetch(plan['source']['url'],root/plan['source']['name'],plan['source']['sha256'],128*1024**2)
 for q in plan['crates']:
  name,version=q['name'],q['version']
  if not re.fullmatch('[a-z0-9_-]+',name) or not re.fullmatch('[0-9A-Za-z.+-]+',version):raise ValueError('Unexpected source name')
  idx='1/'+name if len(name)==1 else '2/'+name if len(name)==2 else '3/'+name[0]+'/'+name if len(name)==3 else name[:2]+'/'+name[2:4]+'/'+name
  rows=[json.loads(l) for l in get('https://index.crates.io/'+idx,8*1024**2).splitlines() if l]
  exact=[r for r in rows if r['vers']==version]
  if len(exact)!=1 or exact[0]['cksum']!=q['sha256'] or exact[0].get('yanked'):raise ValueError('Registry lock/yanked status differs')
  total+=fetch(q['url'],root/(name+'-'+version+'.crate'),q['sha256'],128*1024**2)
  if total>256*1024**2:raise ValueError('Public source ceiling')
  print('PUBLIC_LOCKED_CRATE',name,version,q['sha256'],flush=True)
 p=json.loads((here/'public-pins.json').read_text())['x64']['typing-extensions']
 typing.mkdir()
 fetch(p['url'],typing/p['filename'],p['sha256'],int(p['size']))
 print('PUBLIC_ALL_EXACT_SOURCE_ARCHIVES',total,flush=True)
if __name__=='__main__':main(Path(sys.argv[1]),Path(sys.argv[2]))
