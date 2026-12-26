"""Generic public artifact provenance qualification only. No private files,
model, voice, installation, or artifact output. Stop on any verification error."""
import hashlib,json,sys,subprocess,urllib.request,base64,re,os,shutil
from pathlib import Path
HERE=Path(__file__).resolve().parent
def sha(b):return hashlib.sha256(b).hexdigest()
def file_sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
class PublicRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,req,fp,code,msg,headers,newurl):
  from urllib.parse import urlparse
  u=urlparse(newurl)
  if u.scheme!='https' or u.hostname not in ('github.com','release-assets.githubusercontent.com','objects.githubusercontent.com','files.pythonhosted.org'):raise ValueError('Unexpected release redirect host')
  return super().redirect_request(req,fp,code,msg,headers,newurl)
op=urllib.request.build_opener(PublicRedirect)
def fetch(p,root):
 from urllib.parse import urlparse
 u=urlparse(p['url'])
 if u.scheme!='https' or u.hostname not in ('github.com','files.pythonhosted.org') or not 0<p['bytes']<=160*1024**2:raise ValueError('Public download scope')
 dest=root/p['filename']
 with op.open(p['url'],timeout=90) as src,dest.open('xb') as f:
  count=0;h=hashlib.sha256()
  while True:
   b=src.read(1024*1024)
   if not b:break
   count+=len(b)
   if count>p['bytes']:raise ValueError('Exact download size exceeds pin')
   h.update(b);f.write(b)
 if (count,h.hexdigest())!=(p['bytes'],p['sha256']):raise ValueError('Exact public artifact digest differs')
 print('PUBLIC_EXACT_ARTIFACT',p['filename'],count,h.hexdigest(),flush=True)
 return dest
def run(args,env=None):
 subprocess.run([str(x) for x in args],check=True,timeout=180,env=env)
def verify_bundle(path,p,bundle,cosign,identity,predicate,env):
 raw=bundle.read_bytes()
 if sha(raw)!=p['bundle_sha256']:raise ValueError('Exact attestation bundle differs')
 b=json.loads(raw)
 if b['mediaType']!='application/vnd.dev.sigstore.bundle.v0.3+json' or not b['verificationMaterial'].get('certificate') or not b['verificationMaterial'].get('tlogEntries'):raise ValueError('Require modern cert/transparency bundle')
 stmt=json.loads(base64.b64decode(b['dsseEnvelope']['payload']))
 if stmt['predicateType']!=predicate or not any(s.get('digest',{}).get('sha256')==p['sha256'] for s in stmt['subject']):raise ValueError('Exact subject/predicate mismatch')
 if predicate=='https://docs.pypi.org/attestations/publish/v1' and not any(s['name']==p['filename'] and s['digest'].get('sha256')==p['sha256'] for s in stmt['subject']):raise ValueError('PyPI exact filename mismatch')
 run([cosign,'verify-blob-attestation','--bundle',bundle,'--check-claims=true','--type',predicate,'--certificate-identity',identity,'--certificate-oidc-issuer','https://token.actions.githubusercontent.com',path],env=env)
 print('PUBLIC_CRYPTOGRAPHIC_PROVENANCE_PASS',p['filename'],p['sha256'],flush=True)
def main(root):
 root.mkdir();pins=json.loads((HERE/'exact-linux-runtime-public-pins.json').read_bytes())
 cos=fetch(pins['cosign'],root)
 # Verify immutable release asset cryptographically using runner-preinstalled
 # GitHub CLI, independently BEFORE this downloaded verifier is executed.
 gh=shutil.which('gh')
 if gh not in ('/usr/bin/gh','/usr/local/bin/gh') or not Path(gh).is_file():raise ValueError('Existing GitHub CLI absent')
 run([gh,'--version'])
 run([gh,'release','verify-asset','v'+pins['cosign']['version'],cos,'--repo','sigstore/cosign'])
 os.chmod(cos,0o500);home=root/'verifier-home';home.mkdir()
 env={'PATH':'/usr/bin:/bin','HOME':str(home),'LANG':'C.UTF-8'}
 run([cos,'version'],env=env)
 rt=fetch(pins['portable_runtime'],root);run([gh,'release','verify-asset',pins['portable_runtime']['tag'],rt,'--repo','astral-sh/python-build-standalone'])
 verify_bundle(rt,pins['portable_runtime'],HERE/'public-attestations/portable-runtime.slsa.sigstore.json',cos,pins['portable_runtime']['expected_slsa_cert_identity'],'https://slsa.dev/provenance/v1',env)
 for n,p in sorted(pins['wheels'].items()):
  path=fetch(p,root)
  verify_bundle(path,p,HERE/'public-attestations'/(n+'.sigstore.json'),cos,p['identity'],p['predicate'],env)
 print('PUBLIC_ALL_12_RUNTIME_PACKAGE_PROVENANCE_PASSED',flush=True)
if __name__=='__main__':main(Path(sys.argv[1]))
